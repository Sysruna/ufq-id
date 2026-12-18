"""Official UFQ-ID resilient HTTP client & `ufq-fetch` CLI.

Eliminates ad-hoc agent workarounds by providing built-in:
- Inter-process file locking (`fcntl.flock`) to prevent concurrent counter races
- Pre-request `pending` journal + automatic `X-UFQ-Idempotency-Key` / `/v1/resync` recovery
- Header-first rotation commit (rotates immediately on `X-UFQ-Rotated: 1` or non-401/422/5xx
  headers BEFORE reading large/compressed response bodies, surviving mid-body IncompleteRead)
- Atomic `0600` state file persistence and strict secret/token masking
"""

from __future__ import annotations

import argparse
import fcntl
import gzip
import http.client
import json
import os
import re
import sys
import tempfile
import time
import urllib.parse
import uuid
import zlib
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Dict, Iterator, Optional, Tuple

from . import (
    DEFAULT_BUCKET_SECONDS,
    derive_resync_proof,
    derive_step,
)

_SECRET_RE = re.compile(r"(ufq1_[A-Za-z0-9_-]{27}|[0-9a-fA-F]{64})")


def mask_secrets(text: str) -> str:
    """Masks raw ufq1_ tokens and 64-char hex seeds/keys from logs and errors."""
    return _SECRET_RE.sub("[REDACTED]", text)


@dataclass
class UfqResponse:
    status: int
    headers: Dict[str, str]
    body: bytes
    recovered_from_stream_loss: bool = False


def _atomic_write_0600(path: str, data: Dict[str, Any]) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".ufq_state_", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _decode_body(raw: bytes, encoding: str) -> bytes:
    enc = (encoding or "").lower().strip()
    if enc == "gzip":
        return gzip.decompress(raw)
    if enc == "deflate":
        return zlib.decompress(raw)
    return raw


class UfqClient:
    """Thread- and process-safe UFQ-ID HTTP client with automatic recovery."""

    def __init__(
        self,
        state_path: str,
        *,
        resync_path: str = "/v1/resync",
        timeout: float = 30.0,
        bucket_seconds: int = DEFAULT_BUCKET_SECONDS,
        now_fn=time.time,
    ) -> None:
        self.state_path = os.path.abspath(state_path)
        self.lock_path = f"{self.state_path}.lock"
        self.resync_path = resync_path
        self.timeout = timeout
        self.bucket_seconds = bucket_seconds
        self.now_fn = now_fn

    @contextmanager
    def _file_lock(self) -> Iterator[None]:
        os.makedirs(os.path.dirname(self.lock_path), exist_ok=True)
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _load_state(self) -> Dict[str, Any]:
        with open(self.state_path, "r", encoding="utf-8") as f:
            return json.load(f)

    def _save_state(self, state: Dict[str, Any]) -> None:
        _atomic_write_0600(self.state_path, state)

    def _current_tb(self) -> int:
        return int(self.now_fn() // self.bucket_seconds)

    def _raw_http(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes],
    ) -> Tuple[int, Dict[str, str], http.client.HTTPResponse, http.client.HTTPConnection]:
        parsed = urllib.parse.urlsplit(url)
        is_https = parsed.scheme == "https"
        conn_cls = http.client.HTTPSConnection if is_https else http.client.HTTPConnection
        conn = conn_cls(parsed.hostname, parsed.port, timeout=self.timeout)
        target = parsed.path or "/"
        if parsed.query:
            target = f"{target}?{parsed.query}"
        req_headers = {"Accept-Encoding": "gzip, deflate", **headers}
        conn.request(method.upper(), target, body=body, headers=req_headers)
        resp = conn.getresponse()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, resp, conn

    def _resync_locked(self, base_url: str, state: Dict[str, Any], seed_hex: str, new_counter: int) -> None:
        new_tb = self._current_tb()
        proof = derive_resync_proof(bytes.fromhex(seed_hex), new_tb, new_counter)
        payload = json.dumps(
            {
                "session_id": state["session_id"],
                "new_tb": new_tb,
                "new_counter": new_counter,
                "proof": proof,
            }
        ).encode("utf-8")
        resync_url = urllib.parse.urljoin(base_url, self.resync_path)
        status, _, resp, conn = self._raw_http(
            "POST", resync_url, {"Content-Type": "application/json"}, payload
        )
        try:
            resp.read()
        finally:
            conn.close()
        if status != 200:
            raise RuntimeError(f"UFQ-ID auto-resync failed with HTTP {status}")
        state["seed_hex"] = seed_hex
        state["counter"] = new_counter
        state["last_tb"] = new_tb
        state.pop("pending", None)
        self._save_state(state)

    def _resolve_pending_locked(self, base_url: str, state: Dict[str, Any]) -> None:
        pending = state.get("pending")
        if not pending:
            return
        # Prefer next_seed (server likely rotated); fall back to current seed if server never received it
        next_counter = int(pending["counter"]) + 1
        try:
            self._resync_locked(base_url, state, pending["next_seed_hex"], next_counter)
            return
        except RuntimeError:
            self._resync_locked(base_url, state, state["seed_hex"], int(pending["counter"]) + 1)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[bytes] = None,
        max_retries: int = 2,
    ) -> UfqResponse:
        parsed = urllib.parse.urlsplit(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

        with self._file_lock():
            state = self._load_state()
            if state.get("pending"):
                self._resolve_pending_locked(base_url, state)

            idempotency_key = uuid.uuid4().hex
            recovered = False

            for attempt in range(max_retries + 1):
                seed_bytes = bytes.fromhex(state["seed_hex"])
                tb = self._current_tb()
                counter = int(state["counter"])
                candidate_id, next_seed = derive_step(seed_bytes, tb, counter)
                next_seed_hex = next_seed.hex()

                # Pre-request pending journal committed atomically before network I/O
                state["pending"] = {
                    "tb": tb,
                    "counter": counter,
                    "next_seed_hex": next_seed_hex,
                    "idempotency_key": idempotency_key,
                    "candidate_id": candidate_id,
                }
                self._save_state(state)

                req_headers = {
                    **(headers or {}),
                    "X-UFQ-Session": state["session_id"],
                    "X-UFQ-ID": candidate_id,
                    "X-UFQ-Idempotency-Key": idempotency_key,
                }

                try:
                    status, resp_headers, resp, conn = self._raw_http(method, url, req_headers, body)
                except (OSError, http.client.HTTPException):
                    # Network drop before headers: keep pending & retry or resolve
                    if attempt < max_retries:
                        self._resolve_pending_locked(base_url, state)
                        recovered = True
                        continue
                    raise

                # CRITICAL: Commit rotation IMMEDIATELY on headers BEFORE reading body!
                rotated_on_server = (
                    resp_headers.get("x-ufq-rotated") == "1"
                    or bool(resp_headers.get("x-ufq-next-hint"))
                    or (status not in (401, 422) and status < 500)
                )
                if rotated_on_server:
                    state["prev_seed_hex"] = state["seed_hex"]
                    state["seed_hex"] = next_seed_hex
                    state["counter"] = counter + 1
                    state["last_tb"] = tb
                    state.pop("pending", None)
                    self._save_state(state)

                try:
                    raw_body = resp.read()
                except (http.client.IncompleteRead, OSError, http.client.HTTPException):
                    conn.close()
                    if attempt < max_retries:
                        # Body truncated mid-stream (e.g. >100KB /api/analyses):
                        # Retry once using the exact same candidate_id + idempotency_key!
                        recovered = True
                        retry_headers = {
                            **(headers or {}),
                            "X-UFQ-Session": state["session_id"],
                            "X-UFQ-ID": candidate_id,
                            "X-UFQ-Idempotency-Key": idempotency_key,
                        }
                        r_status, r_headers, r_resp, r_conn = self._raw_http(
                            method, url, retry_headers, body
                        )
                        try:
                            r_raw = r_resp.read()
                        finally:
                            r_conn.close()
                        return UfqResponse(
                            status=r_status,
                            headers=r_headers,
                            body=_decode_body(r_raw, r_headers.get("content-encoding", "")),
                            recovered_from_stream_loss=True,
                        )
                    raise
                finally:
                    conn.close()

                decoded = _decode_body(raw_body, resp_headers.get("content-encoding", ""))

                if status == 422 and attempt < max_retries:
                    state.pop("pending", None)
                    self._resync_locked(base_url, state, state["seed_hex"], counter + 1)
                    idempotency_key = uuid.uuid4().hex
                    recovered = True
                    continue

                if status == 401 and attempt < max_retries:
                    try:
                        err_code = json.loads(decoded.decode("utf-8", errors="ignore")).get("code")
                    except Exception:
                        err_code = None
                    if err_code == "pending_resync_required":
                        self._resolve_pending_locked(base_url, state)
                        idempotency_key = uuid.uuid4().hex
                        recovered = True
                        continue
                    state.pop("pending", None)
                    self._save_state(state)

                return UfqResponse(
                    status=status,
                    headers=resp_headers,
                    body=decoded,
                    recovered_from_stream_loss=recovered,
                )

            raise RuntimeError("UFQ-ID request exhausted retries")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="ufq-fetch", description="Resilient UFQ-ID HTTP client CLI")
    parser.add_argument("url", help="Target URL")
    parser.add_argument("-X", "--method", default="GET", help="HTTP method (default: GET)")
    parser.add_argument("--state", required=True, help="Path to 0600 UFQ-ID state JSON file")
    parser.add_argument("--resync-path", default="/v1/resync", help="Resync endpoint path")
    parser.add_argument("-H", "--header", action="append", default=[], help="Extra header 'Key: Value'")
    parser.add_argument("-d", "--data", default=None, help="UTF-8 request body")
    args = parser.parse_args(argv)

    extra_headers: Dict[str, str] = {}
    for item in args.header:
        if ":" in item:
            k, v = item.split(":", 1)
            extra_headers[k.strip()] = v.strip()

    client = UfqClient(args.state, resync_path=args.resync_path)
    try:
        resp = client.request(
            args.method,
            args.url,
            headers=extra_headers,
            body=args.data.encode("utf-8") if args.data is not None else None,
        )
        sys.stdout.buffer.write(resp.body)
        return 0 if resp.status < 400 else 1
    except Exception as exc:
        sys.stderr.write(f"ufq-fetch error: {mask_secrets(str(exc))}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
