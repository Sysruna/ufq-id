# UFQ-ID (`ufq-id-core`)

[![CI](https://github.com/Sysruna/ufq-id/actions/workflows/ci.yml/badge.svg)](https://github.com/Sysruna/ufq-id/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Spec](https://img.shields.io/badge/Spec-v0.1.0--draft-purple.svg)](SPEC.md)

**UFQ-ID (Ultra-Fast Quantum-Resistant Identifier)** is an open-source protocol, Rust cryptographic core SDK (`ufq-id-core`), multi-language bindings (`@ufq-id/core` TypeScript, `ufq_id` Python, C ABI), and Phase 2 Edge Ingress + Redis Lua CAS verification gateway.

Designed for multi-agent AI systems and high-throughput distributed services, UFQ-ID eliminates session identifier hijacking and replay attacks by combining **ML-KEM-768** post-quantum TOFU onboarding with a sub-microsecond **BLAKE3-KDF** hybrid ratchet (`ufq1_...`).

## Key Capabilities

- **Post-Quantum Claim-on-First-Use (TOFU)**: `POST /v1/claim` atomically consumes the one-time registration key (`K_init`) and isolates an agent-specific root seed (`S_0`) via **ML-KEM-768** (FIPS 203). Reusing `K_init` returns `409 Conflict` (RFC 9457).
- **Hybrid Ratchet & Forward Secrecy**: Derives each one-time identifier (`ufq1_...`) and next seed (`S_{n+1}`) from `BLAKE3-KDF(S_n || be64(T_b) || be64(n))`, immediately zeroizing `S_n` in memory (`ZeroizeOnDrop`).
- **Channel-Agnostic Plaintext Ingress (SPA)**: Extracts `ufq1_...` from URL query parameters, JSON bodies, form-urlencoded payloads, or filenames without mutating upstream payloads.
- **E2EE Payload Separation**: Encrypts sensitive payloads independently with **XChaCha20-Poly1305** bound to `ID_n` as AAD.
- **Decoupled Policy Guard**: Clean OpenID AuthZEN 1.0 compatible authorization hook (`PolicyGuard`) separated from cryptographic identifier verification.
- **Phase 2 Redis Cluster Lua CAS Gateway**: Single-slot hashtag routing (`ufq:{<session_id>}:*`) with atomic `EVALSHA` Lua scripts for TOFU claim, sliding-window (`T_b ± 1`) CAS ratchet transitions, replay protection, `X-UFQ-Next-Hint` headers, and RFC 9457 (`401` / `409` / `422 /v1/resync`).

## Repository Layout

```text
ufq-id/
├── crates/ufq-id-core/          # Rust cryptographic core SDK (ML-KEM-768, BLAKE3 ratchet, XChaCha20-Poly1305, Ed25519/ECDSA, AuthZEN, FFI)
├── bindings/
│   ├── typescript/              # @ufq-id/core TypeScript reference SDK (DynamicIdEngine)
│   └── python/                  # ufq_id Python reference binding + pytest suite
├── gateway/                     # Phase 2 Edge Ingress & Redis Cluster Lua CAS verification gateway
│   ├── lua/                     # Atomic EVALSHA scripts: claim_tofu.lua, ratchet_cas.lua, resync_cas.lua
│   ├── src/                     # SPA ingress extractor, RFC 9457 errors, AuthZEN policy hook, Redis store, HTTP server
│   └── test/                    # Unit, race-condition (409/401/422), resync, and Redis Lua CAS tests
├── test-vectors/                # Cross-language deterministic JSON test vectors & schema
└── docs/                        # Gap analysis, SDK spec, API integration guide, security checklist, roadmap
```

## Quickstart & Running Tests

### 1. Rust Crypto Core (`crates/ufq-id-core`)
```bash
cd crates/ufq-id-core
cargo test
```

### 2. TypeScript Reference SDK (`bindings/typescript`)
```bash
cd bindings/typescript
npm install
npm test
```

### 3. Python Reference Binding (`bindings/python`)
```bash
cd bindings/python
pip install blake3 pytest
pytest -v
```

### 4. Phase 2 Edge Gateway & Redis Lua CAS (`gateway`)
```bash
cd gateway
npm install
npm test
# Optional: run against a live Redis instance
REDIS_URL=redis://127.0.0.1:6379 npm test
```

## Documentation

- [SPEC.md](SPEC.md) — UFQ-ID Protocol & Wire Specification (`v0.1.0-draft`)
- [docs/GAP_ANALYSIS.md](docs/GAP_ANALYSIS.md) — Specification cross-check, explicit assumptions, and remaining risks
- [docs/AUDIT_AND_IMPROVEMENTS.md](docs/AUDIT_AND_IMPROVEMENTS.md) — Security findings, fixes, browser-only relay hardening, and CI verification
- [docs/SDK_SPEC.md](docs/SDK_SPEC.md) — Phase 1 SDK & FFI Specification
- [docs/API_INTEGRATION_GUIDE.md](docs/API_INTEGRATION_GUIDE.md) — Edge Ingress, `/v1/claim`, `/v1/resync`, `X-UFQ-Next-Hint`, RFC 9457
- [docs/SECURITY_CHECKLIST.md](docs/SECURITY_CHECKLIST.md) — Phase 1 & Phase 2 Security Verification Checklist
- [docs/TEST_VECTORS_SPEC.md](docs/TEST_VECTORS_SPEC.md) — Cross-language deterministic test vectors specification
- [docs/ROADMAP_CHECKLIST.md](docs/ROADMAP_CHECKLIST.md) — Development status & release roadmap

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
