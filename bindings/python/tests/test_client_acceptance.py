"""Acceptance tests for UFQ-ID resilient client & server recovery protocol.

Covers all 3 production acceptance criteria:
1. 403 Forbidden immediately followed by 200 OK (header-first rotation on 403)
2. >100KB response truncated mid-body (IncompleteRead) -> automatic recovery via
   X-UFQ-Idempotency-Key without re-issuing k_init, next request succeeds 200
3. 2 concurrent calls/processes colliding -> flock serializes so BOTH succeed 200
"""

from __future__ import annotations

import concurrent.futures
import http.server
import json
import os
import stat
import threading
import time
from typing import Any, Dict

from ufq_id import derive_resync_proof, derive_step
from ufq_id.client import UfqClient, mask_secrets


class _MockUfqServer:
    """Minimal HTTP server implementing X-UFQ-Rotated, 403 rotation, idempotent >100KB drop, and resync."""

    def __init__(self, session_id: str, s0_hex: str) -> None:
        self.lock = threading.Lock()
        self.session_id = session_id
        self.seed_hex = s0_hex
        self.prev_seed_hex = ""
        self.counter = -1
        self.last_tb = 0
        self.last_idem_key = ""
        self.last_candidate_id = ""
        self.drop_next_large = True
        self.large_payload = ("A" * 120_000).encode("utf-8")

        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                pass

            def _verify(self) -> Dict[str, Any]:
                sid = self.headers.get("X-UFQ-Session", "")
                cid = self.headers.get("X-UFQ-ID", "")
                idem = self.headers.get("X-UFQ-Idempotency-Key", "")
                server_tb = int(time.time() // 30)

                with outer.lock:
                    if sid != outer.session_id:
                        return {"status": 401, "code": "invalid_signature"}
                    if idem and idem == outer.last_idem_key and cid == outer.last_candidate_id:
                        return {
                            "status": 200,
                            "counter": outer.counter,
                            "next_hint": f"tb={outer.last_tb};n={outer.counter + 1}",
                            "idempotent": True,
                        }
                    seed = bytes.fromhex(outer.seed_hex)
                    for tb in (server_tb, server_tb - 1, server_tb + 1):
                        for ctr in range(outer.counter + 1, outer.counter + 10):
                            cand, nxt = derive_step(seed, tb, ctr)
                            if cand == cid:
                                outer.prev_seed_hex = outer.seed_hex
                                outer.seed_hex = nxt.hex()
                                outer.counter = ctr
                                outer.last_tb = tb
                                outer.last_idem_key = idem
                                outer.last_candidate_id = cid
                                return {
                                    "status": 200,
                                    "counter": ctr,
                                    "next_hint": f"tb={tb};n={ctr + 1}",
                                    "idempotent": False,
                                }
                    return {"status": 401, "code": "replayed"}

            def do_GET(self) -> None:
                v = self._verify()
                if v["status"] != 200:
                    body = json.dumps({"code": v["code"]}).encode()
                    self.send_response(v["status"])
                    self.send_header("Content-Type", "application/problem+json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path == "/api/forbidden":
                    body = json.dumps({"error": "forbidden"}).encode()
                    self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("X-UFQ-Rotated", "1")
                    self.send_header("X-UFQ-Counter", str(v["counter"]))
                    self.send_header("X-UFQ-Next-Hint", v["next_hint"])
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path == "/api/analyses":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("X-UFQ-Rotated", "1")
                    self.send_header("X-UFQ-Counter", str(v["counter"]))
                    self.send_header("X-UFQ-Next-Hint", v["next_hint"])
                    self.send_header("Content-Length", str(len(outer.large_payload)))
                    self.end_headers()
                    with outer.lock:
                        should_drop = outer.drop_next_large
                        outer.drop_next_large = False
                    if should_drop:
                        # Simulate IncompleteRead mid-body after 64KB of >100KB payload!
                        self.wfile.write(outer.large_payload[:65536])
                        self.wfile.flush()
                        self.close_connection = True
                        return
                    self.wfile.write(outer.large_payload)
                    return

                # Normal 200 OK (small artificial delay to verify concurrent flock serialization)
                time.sleep(0.05)
                body = json.dumps({"ok": True, "counter": v["counter"]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("X-UFQ-Rotated", "1")
                self.send_header("X-UFQ-Counter", str(v["counter"]))
                self.send_header("X-UFQ-Next-Hint", v["next_hint"])
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def test_acceptance_403_large_stream_loss_and_concurrent_flock(tmp_path) -> None:
    s0_hex = "11" * 32
    session_id = "ufqs_test_acceptance"
    state_file = tmp_path / "ufq_state.json"
    state_file.write_text(
        json.dumps({"session_id": session_id, "seed_hex": s0_hex, "counter": 0}),
        encoding="utf-8",
    )
    os.chmod(state_file, 0o600)

    srv = _MockUfqServer(session_id, s0_hex)
    try:
        client = UfqClient(str(state_file))

        # 1) 403 Forbidden immediately followed by 200 OK (no desync!)
        r403 = client.request("GET", f"{srv.base_url}/api/forbidden")
        assert r403.status == 403
        assert r403.headers.get("x-ufq-rotated") == "1"

        r_after_403 = client.request("GET", f"{srv.base_url}/api/ok")
        assert r_after_403.status == 200
        assert json.loads(r_after_403.body)["counter"] == 1

        # 2) >100KB response (/api/analyses) forcibly dropped mid-body -> auto-recovers without k_init!
        r_large = client.request("GET", f"{srv.base_url}/api/analyses")
        assert r_large.status == 200
        assert len(r_large.body) == 120_000
        assert r_large.recovered_from_stream_loss is True

        # Next normal call after recovery still succeeds 200
        r_after_large = client.request("GET", f"{srv.base_url}/api/ok")
        assert r_after_large.status == 200

        # 3) 2 concurrent calls colliding -> flock serializes so BOTH return 200!
        def call_worker() -> int:
            c = UfqClient(str(state_file))
            return c.request("GET", f"{srv.base_url}/api/ok").status

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(call_worker)
            f2 = pool.submit(call_worker)
            assert f1.result() == 200
            assert f2.result() == 200

        # Verify 0600 permissions preserved and secret masking works
        mode = stat.S_IMODE(os.stat(state_file).st_mode)
        assert mode == 0o600
        assert s0_hex not in mask_secrets(f"seed={s0_hex} id=ufq1_ABCDEFGHIJKLMNOPQRSTUVWXYZ1")
    finally:
        srv.close()
