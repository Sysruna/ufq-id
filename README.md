<p align="center">
  <img src="./assets/banner.svg" alt="UFQ-ID — Post-Quantum Ephemeral Agent Identity & BLAKE3 Ratchet" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Sysruna/ufq-id/actions/workflows/ci.yml"><img src="https://github.com/Sysruna/ufq-id/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-0ea5e9?style=flat-square" alt="Apache-2.0" /></a>
  <a href="./SPEC.md"><img src="https://img.shields.io/badge/Spec-v0.1.0--draft-8b5cf6?style=flat-square" alt="Spec v0.1.0-draft" /></a>
  <a href="./SPEC.md"><img src="https://img.shields.io/badge/Crypto-ML--KEM--768%20%C2%B7%20BLAKE3%20%C2%B7%20XChaCha20-22d3ee?style=flat-square" alt="ML-KEM-768 + BLAKE3" /></a>
  <a href="./llms.txt"><img src="https://img.shields.io/badge/AI%20Index-llms.txt-22d3ee?style=flat-square" alt="llms.txt" /></a>
</p>

# UFQ-ID (`ufq-id-core`)

[Korean (`README.ko.md`)](./README.ko.md) · [Agent Spec (`llms.txt`)](./llms.txt) · [Full Context (`llms-full.txt`)](./llms-full.txt) · [Showcase](https://www.sysruna.com/oss/ufq-id)

**Ultra-Fast Quantum-Resistant Identifier — post-quantum TOFU agent onboarding (`ML-KEM-768`), forward-secure `BLAKE3-KDF` one-time identifiers (`ufq1_...`), and atomic Redis Cluster Lua CAS edge verification.**

Multi-agent gateways traditionally rely on long-lived static bearer keys or repeated asymmetric signatures per tool call. UFQ-ID pairs **FIPS 203 (ML-KEM-768)** onboarding at session start with a sub-microsecond hash ratchet that rotates the visible identifier (`ufq1_...`) on every single transition while isolating secrets via `ZeroizeOnDrop`, `XChaCha20-Poly1305` E2EE, and decoupled **OpenID AuthZEN 1.0** policy hooks.

### Why UFQ-ID for Agent & Service Ingress?

| Traditional Static API Keys / JWTs | UFQ-ID Hybrid Ratchet Protocol |
| :--- | :--- |
| Leaked key replays until manual revocation or expiry | **Single-use `ufq1_...` tokens**: atomic Redis Lua CAS rejects replays (`401`/`409`) |
| Vulnerable to "Harvest Now, Decrypt Later" key exchange | **Post-quantum `ML-KEM-768` TOFU (`POST /v1/claim`)** establishes root seed `S_0` |
| Compromised turn leaks future session traffic | **Forward-secure `BLAKE3-KDF` ratchet** immediately zeroizes prior seed `S_n` (`ZeroizeOnDrop`) |
| Tightly couples token crypto with authorization logic | **Decoupled `PolicyGuard`** invokes OpenID AuthZEN checks & returns `RFC 9457` errors |

### Cryptographic Ratchet & Edge CAS Flow

```mermaid
flowchart LR
  AGENT["Agent / Client SDK
(Rust · TypeScript · Python)"] -->|"POST /v1/claim
(K_init + ML-KEM-768)"| CLAIM["Atomic TOFU Bootstrap
(claim_tofu.lua -> S_0)"]
  CLAIM -->|"BLAKE3-KDF(S_n || T_b || n)"| TOKEN["One-Time ufq1_... ID
(+ XChaCha20 AAD Payload)"]
  TOKEN -->|"SPA Plaintext Ingress
(Query · JSON · Filename)"| CAS["Redis Lua CAS Edge Gateway
(ratchet_cas.lua · Sliding T_b +/- 1)"]
  CAS -->|"Valid Turn + X-UFQ-Next-Hint"| AUTH["AuthZEN PolicyGuard
(Allow / RFC 9457 / /v1/resync)"]
```

See [`llms.txt`](./llms.txt) for a structured LLM/search summary.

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

## Part of the Open AI Agent Stack ([Sysruna](https://github.com/Sysruna))

UFQ-ID anchors **Layer 1 (Identity & Edge Security)** in the Sysruna Open AI Agent Stack and pairs naturally with [`vestmd`](https://github.com/Sysruna/vestmd) via OpenID AuthZEN 1.0 (see [`llms.txt`](./llms.txt)):

- **[`ufq-id`](https://github.com/Sysruna/ufq-id)** — Post-quantum ephemeral agent identity (`ML-KEM-768` TOFU + `BLAKE3` ratchet + Redis Lua CAS)
- **[`rolemd`](https://github.com/Sysruna/rolemd)** — Portable `ROLE.md` job profiles, monotonic safety merge & `SKILL.md` / `AGENTS.md` compiler
- **[`vestmd`](https://github.com/Sysruna/vestmd)** — `VEST.md` JIT least-privilege delegation, AuthZEN 1.0 & confused-deputy parameter guards
- **[`agentapis`](https://github.com/Sysruna/agentapis)** — Machine-readable catalog of agent-allowed APIs, MCP servers & x402 endpoints
- **[`syncdok`](https://github.com/Sysruna/syncdok)** — ToS-safe multi-agent docking hub uniting CLI agents, BYOK APIs & local models for one owner
- **[`fromfive`](https://github.com/Sysruna/fromfive)** — Standalone personal AI staff & zero-token 5-minute pulse watcher with hard cost circuit breakers
- **[`vroker`](https://github.com/Sysruna/vroker)** — Open `VROKER.md` protocol for agent sourcing, barter credits & deterministic milestone escrow

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

<!-- sysruna-ecosystem-v022 -->
## Sysruna Agent-Native Control Plane (31 Modular Repositories)

Every module in the **[Sysruna](https://github.com/Sysruna)** ecosystem is **100% standalone**, vendor-neutral, licensed under **Apache-2.0**, and shares **byte-pinned `v0.2.2` Draft 2020-12 JSON Schema contracts**, **RFC 9457 Problem Details**, and **stateless MCP `2026-07-28`**. Compose any subset independently or orchestrate **29 registered downstream services** behind [`Sysruna/ereon`](https://github.com/Sysruna/ereon) (`factscan` incubates Stage-1 inside `siftdex`).

- **Identity & Secrets**: [`ufq-id`](https://github.com/Sysruna/ufq-id) · [`safedok`](https://github.com/Sysruna/safedok) · [`sigpass`](https://github.com/Sysruna/sigpass)
- **Governance, Evaluation, Grants & Discovery**: [`rolemd`](https://github.com/Sysruna/rolemd) · [`vestmd`](https://github.com/Sysruna/vestmd) · [`agentapis`](https://github.com/Sysruna/agentapis) · [`toolskim`](https://github.com/Sysruna/toolskim) · [`gorigate`](https://github.com/Sysruna/gorigate) · [`spanproof`](https://github.com/Sysruna/spanproof) · [`seednow`](https://github.com/Sysruna/seednow) · [`factscan`](https://github.com/Sysruna/factscan)
- **Memory, Kinship & Routing**: [`memseal`](https://github.com/Sysruna/memseal) · [`wayve`](https://github.com/Sysruna/wayve) · [`fromfive`](https://github.com/Sysruna/fromfive) · [`folkdex`](https://github.com/Sysruna/folkdex)
- **Execution, Browser, Voice, KVM, Spatial & Alerts**: [`kaged`](https://github.com/Sysruna/kaged) · [`leowser`](https://github.com/Sysruna/leowser) · [`clearsip`](https://github.com/Sysruna/clearsip) · [`knokup`](https://github.com/Sysruna/knokup) · [`brefin`](https://github.com/Sysruna/brefin) · [`cellvane`](https://github.com/Sysruna/cellvane) · [`siftdex`](https://github.com/Sysruna/siftdex) · [`keyhelm`](https://github.com/Sysruna/keyhelm) · [`tiltmo`](https://github.com/Sysruna/tiltmo)
- **Orchestration, Stage, Intents, Intake & Settlement**: [`ereon`](https://github.com/Sysruna/ereon) · [`syncdok`](https://github.com/Sysruna/syncdok) · [`relaypad`](https://github.com/Sysruna/relaypad) · [`vroker`](https://github.com/Sysruna/vroker) · [`mimeroom`](https://github.com/Sysruna/mimeroom) · [`podtap`](https://github.com/Sysruna/podtap) · [`askbay`](https://github.com/Sysruna/askbay)

Indexes: [Portal (`www.sysruna.com/oss`)](https://www.sysruna.com/oss) · [Org Profile](https://github.com/Sysruna) · [OSS Benchmarks](https://github.com/Sysruna/.github/blob/main/docs/OSS_BENCHMARKS.md) · [`llms.txt`](https://www.sysruna.com/llms.txt) · [`llms-full.txt`](https://www.sysruna.com/llms-full.txt)
<!-- /sysruna-ecosystem-v022 -->
