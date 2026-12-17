# UFQ-ID Specification Cross-Check, Assumptions & Risk Register

This document records ambiguities identified in `v0.1.0-draft` before implementation, the explicit engineering decisions applied in this codebase, and remaining production hardening items.

## 1. Specification Gaps & Explicit Engineering Decisions

| Area | Gap in `v0.1.0-draft` | Explicit Decision in Implementation |
|---|---|---|
| **Time Bucket Duration (`T_b`)** | `T_b` and `T_b ± 1` window specified without exact bucket width | Default `BUCKET_SECONDS = 30` (configurable via `UfqConfig`), yielding a 90-second total sliding window (`T_b - 1`, `T_b`, `T_b + 1`). |
| **Counter Drift Bound** | Monotonic counter `n` specified without maximum forward jump | Strict `n > last_counter` (or `n == 0` on first step) and `n <= last_counter + MAX_COUNTER_DRIFT` (default `64`). Jumps beyond `64` return `422 /v1/resync`. |
| **BLAKE3-KDF Context Strings** | BLAKE3-KDF named without fixed domain-separation strings | Fixed ASCII contexts: `"ufq-id v0.1.0 root_seed"`, `"ufq-id v0.1.0 id"`, `"ufq-id v0.1.0 next_seed"` with `be64(T_b) \|\| be64(n)` input layout for bit-for-bit cross-language determinism. |
| **ID Wire Length & Encoding** | `ufq1_...` prefix specified without byte length | 20-byte (160-bit) BLAKE3 output encoded as unpadded Base64URL (27 chars) → 32-char total token (`ufq1_<27 chars>`). |
| **Redis Lua BLAKE3 Availability** | Redis Lua 5.1 has no built-in BLAKE3 primitive | Edge gateway computes candidate `(ID_n, S_{n+1})` for the bounded window (`T_b ± 1`) via `ufq-id-core` and commits via atomic `ratchet_cas.lua` (`EVALSHA`) verifying `state.seed_hex == expected_seed` (optimistic CAS) + replay set + window bounds in one slot. |
| **`/v1/resync` Authentication** | `/v1/resync` path mandated on `422` without exact proof format | Client proves possession of current `S_n` by supplying a fresh `resync_proof = BLAKE3-derive_key("ufq-id v0.1.0 resync", S_n \|\| be64(new_tb) \|\| be64(new_n))` verified atomically in `resync_cas.lua`. |

## 2. Remaining Risks & Production Hardening Items

1. **JavaScript / Python Memory Zeroization Limits**: Rust (`ufq-id-core`) guarantees deterministic memory wiping via `zeroize::ZeroizeOnDrop`. In garbage-collected runtimes (Node.js V8 / CPython), `TypedArray.fill(0)` and `bytearray` clearing are best-effort; production deployments with strict memory-forensics requirements should call the Rust core via NAPI-RS / PyO3 / C ABI.
2. **ML-KEM-768 in Pure JS/Python Reference Bindings**: Full FIPS 203 `ML-KEM-768` encapsulation/decapsulation is implemented natively in Rust (`crates/ufq-id-core/src/keys.rs`). TypeScript and Python reference packages accept the 32-byte shared secret from the Rust FFI/WASM boundary or external KEM layer.
3. **Distributed Clock Skew**: Sliding window `T_b ± 1` tolerates up to ±30s clock skew with default 30s buckets. Clients with larger clock drift will receive `422` and should follow `/v1/resync`.
4. **Redis Persistence & Replication Lag**: Redis asynchronous replication can drop a recently committed ratchet transition during primary failover. Use `WAIT` or synchronous quorum persistence for high-assurance deployments.
