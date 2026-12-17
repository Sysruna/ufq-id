# Phase 1 SDK Specification — `ufq-id-core` v0.1.0

## 1. Architecture
`ufq-id-core` provides post-quantum key encapsulation (`ML-KEM-768`), forward-secret hybrid ratcheting (`BLAKE3-KDF` + time bucket + monotonic counter), AEAD payload encryption (`XChaCha20-Poly1305`), signatures (`Ed25519` / `ECDSA P-256`), OpenID AuthZEN 1.0 policy hooks, and RFC 9457 error mapping.

## 2. Rust Core Modules (`crates/ufq-id-core/src/`)
- `keys.rs`: `SecretSeed` (`ZeroizeOnDrop`), `MlKem768Keypair` (`encapsulate` / `decapsulate`), `derive_root_seed`, `encrypt_payload` / `decrypt_payload` (`XChaCha20-Poly1305`).
- `ratchet.rs`: `HybridRatchet` with `advance(time_bucket_tb, counter_n)` returning `(UfqId, next_seed)` while zeroizing previous state.
- `crypto_sig.rs`: `Ed25519` and `ECDSA P-256` signing and verification helpers.
- `policy_guard.rs`: `PolicyGuard` trait with `AuthZenRequest` / `AuthZenDecision` models (decoupled from ID validation).
- `error.rs`: `UfqError` → RFC 9457 `ProblemDetails` (`401`, `409`, `422` with `/v1/resync`).
- `ffi.rs`: C ABI exports (`ufq_derive_id`, `ufq_zeroize_buffer`) and feature-gated extension points for PyO3 / NAPI-RS.

## 3. TypeScript Reference SDK (`@ufq-id/core`)
- `DynamicIdEngine`: `claimFirstUse(kInit, sharedSecret)`, `nextId(timeBucketTb, counterN)`, `destroy()` (zeroizes internal `Uint8Array` seed).
