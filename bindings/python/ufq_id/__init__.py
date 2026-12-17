import base64
import struct
from typing import Optional, Tuple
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
