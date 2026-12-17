# API Integration Guide (`v0.1.0-draft`)

## 1. Initial Onboarding — `POST /v1/claim`
Consumes one-time `k_init` atomically (TOFU) and registers the session root seed `S_0` derived via ML-KEM-768.
- `200 OK`: Session created, returns `session_id` and `X-UFQ-Next-Hint`.
- `409 Conflict` (`application/problem+json`): `k_init` already consumed.

## 2. Channel-Agnostic Verification — `POST /v1/verify` (or Edge Middleware)
The gateway extracts `ufq1_...` without mutating the request payload from:
- URL query (`?ufq_id=ufq1_...`)
- JSON body (`{"ufq_id": "ufq1_..."}`)
- Form body (`ufq_id=ufq1_...`)
- Filename (`X-UFQ-Filename` or `Content-Disposition` filename containing `ufq1_...`)

On success, returns `200 OK` with header `X-UFQ-Next-Hint: tb=<tb>;n=<next_counter>`.

## 3. Window Resynchronization — `POST /v1/resync`
Triggered when a client receives `422 Unprocessable Entity` (`https://ufq-id.dev/problems/window-out-of-sync`). Client submits a fresh `BLAKE3` resync proof bound to its current seed `S_n` and server time bucket to atomically realign `(T_b, n)`.

## 4. RFC 9457 Error Reference

| HTTP Status | Problem Type | Meaning |
|---|---|---|
| `401 Unauthorized` | `https://ufq-id.dev/problems/replay-or-invalid-signature` | Replayed ID, unknown session, or invalid signature |
| `409 Conflict` | `https://ufq-id.dev/problems/k-init-already-claimed` | Duplicate TOFU claim or concurrent CAS conflict |
| `422 Unprocessable Entity` | `https://ufq-id.dev/problems/window-out-of-sync` | Time bucket or counter drift — call `POST /v1/resync` |
