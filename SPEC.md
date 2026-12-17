# UFQ-ID Protocol & Crypto Core SDK Specification (`v0.1.0-draft`)

## 1. Overview

- **Official Name**: UFQ-ID (Ultra-Fast Quantum-Resistant Identifier)
- **Purpose**: Prevent session identifier hijacking and replay attacks in multi-agent AI and distributed environments through post-quantum key establishment (**ML-KEM-768**) and sub-microsecond one-time identifier state transitions (**BLAKE3-KDF** hybrid ratchet).
- **Registry Uniqueness**: Verified clear across GitHub, crates.io, npm, and PyPI under the `ufq-id` / `ufq-id-core` / `@ufq-id/core` namespaces and `ufq1_` wire prefix.

## 2. Phase 1 Wire & Lifecycle Specification (`v0.1.0-draft`)

### 2.1 Issuance (`K_init`)
A session begins with a single-use 32-byte initial registration key (`K_init`).

### 2.2 Claim-on-First-Use (TOFU) — `POST /v1/claim`
- The first call to `POST /v1/claim` atomically consumes (invalidates) `K_init` and runs **ML-KEM-768** (FIPS 203) encapsulation/decapsulation to derive an isolated 32-byte agent root seed `S_0`:
  ```text
  S_0 = BLAKE3-derive_key("ufq-id v0.1.0 root_seed", ml_kem_shared_secret || K_init)
  ```
- Any subsequent claim attempt with the same `K_init` MUST fail with **`409 Conflict`** (RFC 9457).

### 2.3 Hybrid Ratchet State Transition (`BLAKE3-KDF`)
Given current 32-byte seed `S_n`, 64-bit big-endian time bucket `T_b = floor(unix_seconds / BUCKET_SECONDS)` (default `BUCKET_SECONDS = 30`), and 64-bit big-endian monotonic counter `n`:

```text
material = S_n || be64(T_b) || be64(n)
id_raw   = BLAKE3-derive_key("ufq-id v0.1.0 id", material)[0..20]
ID_n     = "ufq1_" || Base64URL_NoPad(id_raw)   // 32 ASCII chars total
S_{n+1}  = BLAKE3-derive_key("ufq-id v0.1.0 next_seed", material)[0..32]
```

Immediately after deriving `(ID_n, S_{n+1})`, the previous seed `S_n` MUST be zeroized in memory (`ZeroizeOnDrop` / explicit buffer overwrite) to preserve Forward Secrecy.

### 2.4 Channel-Agnostic Plaintext Ingress (SPA)
`ufq1_...` identifiers are ASCII URL-safe tokens extractable from:
1. URL query parameters (e.g., `?ufq_id=ufq1_...`)
2. JSON request bodies (e.g., `{"ufq_id": "ufq1_..."}`)
3. `application/x-www-form-urlencoded` form fields
4. Filenames (e.g., `ufq1_..._report.pdf`)

Gateways MUST forward the original payload unmodified to downstream handlers.

### 2.5 Standard Error Semantics (RFC 9457 Problem Details)
All protocol errors MUST return `Content-Type: application/problem+json` without leaking seeds, keys, or raw tokens:
- **`409 Conflict`**: Duplicate `K_init` claim attempt or concurrent CAS conflict on initial claim.
- **`401 Unauthorized`**: Replayed/consumed `ID_n`, unknown session, or invalid signature.
- **`422 Unprocessable Entity`**: Time bucket outside sliding window (`|T_b - server_T_b| > 1`) or counter drift beyond `MAX_COUNTER_DRIFT` — response includes `resync_url: "/v1/resync"`.

### 2.6 E2EE Payload Separation
Sensitive application payloads are encrypted independently with **XChaCha20-Poly1305** (24-byte random nonce, AAD bound to `ID_n`) so plaintext routing via `ufq1_...` remains decoupled from confidential data.

## 3. Phase 2 Verification Gateway & Redis Cluster Lua CAS

- **Single-Slot Cluster Hashtagging**: All session keys share `{session_id}` so Redis Cluster routes every CAS operation to a single hash slot:
  - `ufq:{<session_id>}:state` (Hash: `seed_hex`, `counter`, `last_tb`, `status`)
  - `ufq:{<session_id>}:consumed` (Set of consumed `ID_n` tokens)
  - `ufq:{<k_init_hash>}:claim` (Atomic TOFU lock key)
- **Atomic `EVALSHA` Execution**: State lookup, replay check, sliding window (`T_b ± 1`, monotonic counter) verification, seed advancement, and consumed-ID recording execute inside a single atomic Redis Lua script.
- **Next-Step Hint Header**: On successful verification, the gateway returns `X-UFQ-Next-Hint: tb=<next_tb>;n=<next_counter>`.
