# UFQ-ID Security & Architecture Audit Report

**Date:** 2026-12-17  
**Scope:** `crates/ufq-id-core`, `bindings/typescript`, `bindings/python`, `gateway` (Lua CAS scripts, ingress, RFC 9457, AuthZEN guard, browser-only relay), `test-vectors`, and `docs`.

## 1. Findings Summary

| ID | Severity | Area | Finding | Status |
|---|---|---|---|---|
| F-01 | High | `resync_cas.lua`, `redis-store.mjs` | `/v1/resync` accepted the same `(new_tb, new_counter, proof)` repeatedly, allowing counter rewind replay while `seed_hex` was unchanged. | Fixed |
| F-02 | High | `redis-store.mjs` | Resync proof comparison used `!==` instead of constant-time `crypto.timingSafeEqual`. | Fixed |
| F-03 | High | `claim_tofu.lua`, `redis-store.mjs` | `claim` key (`{k_init_hash}`) and `state` key (`{session_id}`) were written across two calls without rollback on state write failure, risking orphaned burned `k_init` keys. | Fixed (best-effort rollback) |
| F-04 | Medium | `redis-store.mjs` | Counter drift beyond `MAX_COUNTER_DRIFT = 64` inside `T_b ± 1` returned `401 REPLAY_OR_INVALID_ID` instead of `422 COUNTER_DRIFT_OUT_OF_WINDOW`. | Fixed |
| F-05 | Medium | `ingress.mjs`, `server.mjs` | Browser-only agents could not pass `session_id` without custom HTTP headers, and no zero-JS HTML relay existed for visible `next_hint` or `422` resync recovery. | Fixed |
| F-06 | Medium | `bindings/python`, `bindings/typescript` | Python lacked `derive_resync_proof` and `init_from_seed`; neither JS nor Python exported `DEFAULT_BUCKET_SECONDS = 30` / `DEFAULT_MAX_COUNTER_DRIFT = 64`. | Fixed |
| F-07 | Medium | `ingress.mjs` | `X-UFQ-ID` header extraction was missing in the reference gateway (present in downstream integrations). | Fixed |
| F-08 | Low | `rfc9457.mjs` | `404` responses fell back to `title: "Bad Request"` and `type: ".../invalid-request"`. | Fixed |
| F-09 | Low | `redis-store.mjs` | Temporary `curSeed` buffers in gateway verification/resync were not zeroed (`fill(0)`) after use. | Fixed |
| F-10 | Low | `server.mjs` | Responses lacked `Cache-Control: no-store, max-age=0` (and `Referrer-Policy: no-referrer` on HTML relay views). | Fixed |

## 2. Key Changes Applied

- **One-time Resync CAS (`gateway/lua/resync_cas.lua`)**:
  - Uses a second single-slot key `ufq:{<session_id>}:used_resync` (same `{session_id}` Redis Cluster hashtag).
  - Blocks replayed proofs with `401 RESYNC_PROOF_REPLAYED`, enforces `new_counter > last_counter` (`401 NON_MONOTONIC_RESYNC_COUNTER`), and enforces `|new_tb - server_tb| <= max_resync_tb_skew` (`422 RESYNC_TB_OUT_OF_RANGE`).
- **Gateway Store Hardening (`gateway/src/redis-store.mjs`)**:
  - Added constant-time `timingSafeHexEqual` for resync proof verification.
  - Added counter-drift probe ahead of `maxCounterDrift` inside `T_b ± 1` to accurately return `422 COUNTER_DRIFT_OUT_OF_WINDOW`.
  - Zeroized `curSeed` buffers in `finally` blocks after derivation.
  - Added best-effort `DEL` rollback of `claimKey` if `HSET stateKey` throws during `claimTofu`.
  - Added optional `waitReplicas` / `waitTimeoutMs` configuration for Redis async replication hardening (`WAIT`).
  - Kept `EVALSHA` with automatic `NOSCRIPT` reload fallback.
- **Browser-Only Agent Relay (`gateway/src/ingress.mjs`, `gateway/src/server.mjs`)**:
  - Added `X-UFQ-ID` header extraction and `extractSessionId` (accepts `X-UFQ-Session`, query `?ufq_session=...`, JSON `session_id`, or form `ufq_session`).
  - Added zero-JS HTML endpoints: `GET /browser`, `POST /browser/verify`, and `POST /browser/resync` with `Cache-Control: no-store, max-age=0`, `Referrer-Policy: no-referrer`, visible `Next Hint` output, and an inline `[Resync Session]` recovery form on `422`.
- **RFC 9457 & Parity (`gateway/src/rfc9457.mjs`, `bindings/*`)**:
  - Added explicit `404 Not Found` catalog entry.
  - Exported `DEFAULT_BUCKET_SECONDS = 30` and `DEFAULT_MAX_COUNTER_DRIFT = 64` in TypeScript and Python, and added `derive_resync_proof` and `init_from_seed` to Python `ufq_id`.

## 3. Test Verification Results

Local environment (Node `v18.20.4`, Python `3.11.2`, pytest `9.2.0`; `cargo` and `redis-server` are not installed in this sandbox and run in GitHub Actions CI):

- `bindings/typescript` (`npm test`): **2/2 passed**
- `bindings/python` (`PYTHONPATH=. pytest -v`): **2/2 passed**
- `gateway` (`npm test`): **4/4 passed**, 1 skipped (`REDIS_URL` live Redis test)
  - Covered: SPA extraction (`header`, `query`, `json`, `form`, `filename`), concurrent TOFU race (`409`), concurrent replay race (`401`), time-bucket drift (`422`), counter drift (`422`), resync proof replay block (`401`), non-monotonic resync block (`401`), AuthZEN policy denial (`403`), RFC 9457 `404`, and zero-JS browser-only HTML flow.

## 4. Remaining Operational Limits

- **Rust & Live Redis CI**: `cargo test` and live `redis:7-alpine` `EVALSHA` tests run in GitHub Actions rather than locally in environments without `rustc` or `redis-server`.
- **Browser-Side Cryptography**: A truly browser-only agent with no script execution capability still needs a trusted local helper or server-side session broker to compute BLAKE3-KDF `ufq1_...` tokens; the `/browser` relay removes the custom-header and JSON-only barriers.
- **Redis Cluster Cross-Slot Claim**: `claim` (`{<k_init_hash>}`) and `state` (`{<session_id>}`) intentionally live in different hash slots for horizontal scaling. Best-effort rollback handles transient write errors, while a hard process kill between the two calls requires administrative re-issue of a new `k_init`.
- **Async Replication Gap**: Setting `waitReplicas > 0` reduces failover replay risk at the cost of write latency.
