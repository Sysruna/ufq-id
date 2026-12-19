# UFQ-ID Pure JS Browser Client (`v0.1.0-draft`)

Zero-dependency ESM client at `bindings/browser/ufq-id-browser.mjs` built strictly on WebCrypto (`globalThis.crypto.subtle`) for shell-less browser agents and Edge/Worker runtimes.

## State-Mismatch Error Codes

| Code | Meaning | Recommended Recovery |
| :--- | :--- | :--- |
| `UFQ_ERR_INVALID_KEY` | Seed key too short (<16 chars) or WebCrypto unavailable | Re-initialize with a valid high-entropy seed key in a secure context (`https://`). |
| `UFQ_ERR_EPOCH_MISMATCH` | Incoming epoch skipped ahead (`expectedEpoch !== currentEpoch + 1`) | Trigger re-sync handshake with gateway. |
| `UFQ_ERR_HASH_MISMATCH` | Ratchet digest does not match expected token for `currentEpoch + 1` | Reject request and re-authenticate session. |
| `UFQ_ERR_REPLAY_DETECTED` | Incoming epoch `<= currentEpoch` or token already consumed | Drop replayed request and log security event. |
