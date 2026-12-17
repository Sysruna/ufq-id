# Security Verification Checklist — UFQ-ID

## 1. Cryptography & Memory Safety
- [x] **ML-KEM-768 (FIPS 203)** key encapsulation and decapsulation verified in `crates/ufq-id-core/src/keys.rs`
- [x] **ZeroizeOnDrop** automatic memory wiping for `SecretSeed` and sensitive buffers
- [x] **Forward Secrecy** enforced by overwriting `S_n` immediately upon advancing to `S_{n+1}`
- [x] **E2EE Payload Separation** via `XChaCha20-Poly1305` with `ID_n` bound as AAD

## 2. Protocol & Distributed Atomicity
- [x] **TOFU (`POST /v1/claim`)** atomic single-use lock returning `409 Conflict` on duplicate claims
- [x] **Replay Protection** via Redis `{session_id}` consumed-ID set returning `401 Unauthorized`
- [x] **Sliding Window & Resync** (`T_b ± 1`, bounded counter drift) returning `422` + `/v1/resync`
- [x] **Zero Secret Logging**: No seeds, keys, or raw tokens appear in logs or RFC 9457 error bodies

## 3. Authorization Separation
- [x] **OpenID AuthZEN 1.0 Policy Guard** cleanly decoupled from cryptographic identifier verification
