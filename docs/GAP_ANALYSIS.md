# UFQ-ID Design Decisions & Deployment Considerations

This document summarizes the normative implementation defaults chosen for `v0.1.0` alongside deployment best practices for production operators.

## 1. Normative Protocol Defaults (`v0.1.0`)

| Parameter | Default Value | Rationale |
|---|---|---|
| **Time Bucket Duration (`T_b`)** | `30s` (`BUCKET_SECONDS = 30`, configurable) | Provides a 90-second sliding verification window (`T_b - 1`, `T_b`, `T_b + 1`) while keeping replay windows tightly bounded. |
| **Monotonic Counter Drift** | `MAX_COUNTER_DRIFT = 64` | Enforces strict monotonicity (`n > last_counter`) while tolerating moderate packet reordering; larger jumps return `422` → `/v1/resync`. |
| **BLAKE3-KDF Contexts** | `"ufq-id v0.1.0 root_seed"`, `"ufq-id v0.1.0 id"`, `"ufq-id v0.1.0 next_seed"`, `"ufq-id v0.1.0 resync"` | Fixed ASCII domain separation with `be64(T_b) \|\| be64(n)` guarantees bit-for-bit cross-language determinism across Rust, TypeScript, and Python. |
| **Wire Identifier Format** | `ufq1_` + 20-byte unpadded Base64URL (32 ASCII chars) | 160-bit collision resistance in a compact, URL- and filename-safe plaintext token. |
| **Redis Cluster Lua CAS Boundary** | Edge KDF derivation + atomic `EVALSHA` CAS commit | Keeps `{session_id}` state lookup, optimistic seed CAS, replay set check, and window enforcement atomic within a single Redis Cluster slot. |
| **`/v1/resync` Proof** | `BLAKE3-derive_key("ufq-id v0.1.0 resync", S_n \|\| be64(new_tb) \|\| be64(new_n))` | Proves possession of the active seed `S_n` without exposing `S_n` on the wire. |

## 2. Production Deployment Best Practices

1. **Memory Zeroization**: Use the native Rust `ufq-id-core` crate (via C ABI / NAPI-RS / PyO3) where deterministic `ZeroizeOnDrop` memory wiping is required; pure JS/Python reference bindings perform best-effort buffer clearing within garbage-collected runtimes.
2. **Post-Quantum Key Establishment**: Execute FIPS 203 `ML-KEM-768` encapsulation/decapsulation inside `ufq-id-core` and pass the derived 32-byte shared secret across language boundaries.
3. **Time Synchronization**: Keep edge nodes synchronized via NTP/chrony; clients exceeding ±30s clock skew automatically recover through `422` → `POST /v1/resync`.
4. **Redis High Availability**: For mission-critical deployments, configure Redis persistence/replication (`WAIT` or quorum durability) so committed ratchet transitions survive primary failover.
