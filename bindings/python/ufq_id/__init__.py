import base64
import fcntl
import json
import os
import struct
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, Mapping, Optional, Tuple
import blake3

CTX_ROOT_SEED = "ufq-id v0.1.0 root_seed"
CTX_ID = "ufq-id v0.1.0 id"
CTX_NEXT_SEED = "ufq-id v0.1.0 next_seed"
CTX_RESYNC = "ufq-id v0.1.0 resync"
ID_PREFIX = "ufq1_"
DEFAULT_BUCKET_SECONDS = 30
DEFAULT_MAX_COUNTER_DRIFT = 64


def derive_root_seed(shared_secret: bytes, k_init: bytes) -> bytes:
    return blake3.blake3(shared_secret + k_init, derive_key_context=CTX_ROOT_SEED).digest(length=32)


def derive_step(seed: bytes, time_bucket_tb: int, counter_n: int) -> Tuple[str, bytes]:
    material = seed + struct.pack(">QQ", time_bucket_tb, counter_n)
    id_raw = blake3.blake3(material, derive_key_context=CTX_ID).digest(length=20)
    id_b64 = base64.urlsafe_b64encode(id_raw).decode("ascii").rstrip("=")
    next_seed = blake3.blake3(material, derive_key_context=CTX_NEXT_SEED).digest(length=32)
    return f"{ID_PREFIX}{id_b64}", next_seed


def derive_resync_proof(seed: bytes, new_tb: int, new_counter: int) -> str:
    material = seed + struct.pack(">QQ", new_tb, new_counter)
    return blake3.blake3(material, derive_key_context=CTX_RESYNC).digest(length=32).hex()


def current_time_bucket(now: Optional[float] = None, bucket_seconds: int = DEFAULT_BUCKET_SECONDS) -> int:
    ts = time.time() if now is None else now
    return int(ts // bucket_seconds)


def should_rotate_from_response(
    status_code: int,
    headers: Optional[Mapping[str, str]] = None,
) -> bool:
    """
    Decides whether the server rotated the UFQ seed for a completed HTTP response.
    1. Honors explicit `X-UFQ-Rotated` header (`"1"` / `"true"` -> True, `"0"` / `"false"` -> False)
       across all status codes (2xx, 400, 403, 404, 409, etc.).
    2. Falls back to rotating on any non-(401, 422, 5xx) response when the header is absent.
    """
    if headers:
        for k, v in headers.items():
            if k.lower() == "x-ufq-rotated":
                val = str(v).strip().lower()
                if val in ("1", "true", "yes"):
                    return True
                if val in ("0", "false", "no"):
                    return False
    if status_code in (401, 422) or status_code >= 500:
        return False
    return True


@dataclass(frozen=True)
class PendingStep:
    id: str
    tb: int
    counter: int
    next_seed_hex: str


class DynamicIdEngine:
    def __init__(self) -> None:
        self._seed: Optional[bytearray] = None
        self._last_counter: Optional[int] = None
        self._destroyed: bool = False

    def claim_first_use(self, k_init: bytes, shared_secret: bytes) -> None:
        if self._destroyed:
            raise RuntimeError("Engine destroyed")
        if self._seed is not None:
            raise RuntimeError("Already claimed")
        self._seed = bytearray(derive_root_seed(shared_secret, k_init))
        self._last_counter = None

    def init_from_seed(self, seed_bytes: bytes) -> None:
        if self._destroyed:
            raise RuntimeError("Engine destroyed")
        self._seed = bytearray(seed_bytes)
        self._last_counter = None

    def next_id(self, time_bucket_tb: int, counter_n: int) -> str:
        if self._destroyed or self._seed is None:
            raise RuntimeError("Engine not initialized or destroyed")
        if self._last_counter is not None and counter_n <= self._last_counter:
            raise ValueError("Counter must be strictly monotonic")
        id_n, next_seed = derive_step(bytes(self._seed), time_bucket_tb, counter_n)
        for i in range(len(self._seed)):
            self._seed[i] = 0
        self._seed = bytearray(next_seed)
        self._last_counter = counter_n
        return id_n

    def destroy(self) -> None:
        if self._seed is not None:
            for i in range(len(self._seed)):
                self._seed[i] = 0
            self._seed = None
        self._destroyed = True


class PersistentUfqStore:
    """
    Process-safe UFQ-ID state store with `fcntl.flock` mutual exclusion, 0600 file permissions,
    and a pre-request pending journal (`tb`, `counter`, `next_seed_hex`) so response loss or
    non-200 authenticated responses (e.g. 403/404) never desynchronize the ratchet.
    """

    def __init__(self, state_path: str | os.PathLike[str]) -> None:
        self.state_path = Path(state_path)
        self.lock_path = Path(f"{self.state_path}.lock")

    @contextmanager
    def _locked(self) -> Iterator[None]:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            os.chmod(str(self.lock_path), 0o600)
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

    def _read_raw(self) -> Dict[str, Any]:
        if not self.state_path.exists():
            raise FileNotFoundError(f"UFQ state file not found: {self.state_path}")
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def _write_atomic(self, data: Dict[str, Any]) -> None:
        tmp_path = Path(f"{self.state_path}.tmp.{os.getpid()}")
        payload = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(str(tmp_path), str(self.state_path))
        try:
            os.chmod(str(self.state_path), 0o600)
        except OSError:
            pass

    def initialize(self, session_id: str, seed_hex: str, counter: int = -1, last_tb: Optional[int] = None) -> None:
        with self._locked():
            self._write_atomic(
                {
                    "session_id": session_id,
                    "seed_hex": seed_hex.lower(),
                    "counter": int(counter),
                    "last_tb": int(current_time_bucket() if last_tb is None else last_tb),
                    "pending": None,
                }
            )

    def read_state(self) -> Dict[str, Any]:
        with self._locked():
            return self._read_raw()

    def begin_request(self, time_bucket_tb: Optional[int] = None) -> PendingStep:
        """
        Derives the next UFQ-ID and durably journals `pending(tb, counter, next_seed_hex)`
        BEFORE the network request is sent. Raises RuntimeError if an unresolved pending step exists.
        """
        with self._locked():
            state = self._read_raw()
            if state.get("pending"):
                raise RuntimeError("Unresolved pending UFQ step exists; call commit(), rollback(), or recover_pending() first.")
            tb = current_time_bucket() if time_bucket_tb is None else int(time_bucket_tb)
            next_ctr = int(state["counter"]) + 1
            seed_bytes = bytes.fromhex(state["seed_hex"])
            ufq_id, next_seed = derive_step(seed_bytes, tb, next_ctr)
            pending = {
                "id": ufq_id,
                "tb": tb,
                "counter": next_ctr,
                "next_seed_hex": next_seed.hex(),
            }
            state["pending"] = pending
            self._write_atomic(state)
            return PendingStep(**pending)

    def commit(self) -> Dict[str, Any]:
        """Promotes the pending step to the active seed/counter after confirmed server rotation."""
        with self._locked():
            state = self._read_raw()
            pending = state.get("pending")
            if not pending:
                return state
            state["seed_hex"] = pending["next_seed_hex"]
            state["counter"] = int(pending["counter"])
            state["last_tb"] = int(pending["tb"])
            state["pending"] = None
            self._write_atomic(state)
            return state

    def rollback(self) -> Dict[str, Any]:
        """Discards the pending step when the server did not rotate the seed."""
        with self._locked():
            state = self._read_raw()
            state["pending"] = None
            self._write_atomic(state)
            return state

    def finish_request(
        self,
        status_code: int,
        headers: Optional[Mapping[str, str]] = None,
    ) -> bool:
        """
        Commits or rolls back the pending step based on `X-UFQ-Rotated` header (or status code fallback).
        Returns True if committed (rotated), False if rolled back.
        """
        rotated = should_rotate_from_response(status_code, headers)
        if rotated:
            self.commit()
        else:
            self.rollback()
        return rotated

    def recover_pending(self) -> Optional[PendingStep]:
        """Returns any pending step left behind by a timeout/crash so the caller can resync or commit."""
        with self._locked():
            state = self._read_raw()
            pending = state.get("pending")
            if not pending:
                return None
            return PendingStep(**pending)

    def build_resync_payload(
        self,
        new_tb: Optional[int] = None,
        use_pending_seed: bool = False,
    ) -> Dict[str, Any]:
        """Builds a `/api/ufq/resync` request body using either the active or pending next seed."""
        with self._locked():
            state = self._read_raw()
            tb = current_time_bucket() if new_tb is None else int(new_tb)
            pending = state.get("pending")
            if use_pending_seed and pending:
                seed_hex = pending["next_seed_hex"]
                new_counter = int(pending["counter"]) + 1
            else:
                seed_hex = state["seed_hex"]
                new_counter = int(state["counter"]) + 1
            proof = derive_resync_proof(bytes.fromhex(seed_hex), tb, new_counter)
            return {
                "session_id": state["session_id"],
                "new_tb": tb,
                "new_counter": new_counter,
                "proof": proof,
            }


from .client import UfqClient, UfqResponse, mask_secrets  # noqa: E402

__all__ = [
    "CTX_ROOT_SEED",
    "CTX_ID",
    "CTX_NEXT_SEED",
    "CTX_RESYNC",
    "ID_PREFIX",
    "DEFAULT_BUCKET_SECONDS",
    "DEFAULT_MAX_COUNTER_DRIFT",
    "derive_root_seed",
    "derive_step",
    "derive_resync_proof",
    "DynamicIdEngine",
    "PendingStep",
    "PersistentUfqStore",
    "UfqClient",
    "UfqResponse",
    "mask_secrets",
]
