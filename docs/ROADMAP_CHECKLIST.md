# UFQ-ID Development Status & Roadmap

## Completed (v0.1.0)
- [x] Phase 1 Wire & Lifecycle Specification (`SPEC.md`) + Gap Analysis (`docs/GAP_ANALYSIS.md`)
- [x] Rust Core SDK (`crates/ufq-id-core`): `keys.rs`, `ratchet.rs`, `crypto_sig.rs`, `policy_guard.rs`, `error.rs`, `ffi.rs`
- [x] Cross-Language Deterministic Test Vectors (`test-vectors/v0.1.0-draft.vectors.json`)
- [x] TypeScript (`@ufq-id/core`) & Python (`ufq_id`) Reference Bindings
- [x] Phase 2 Edge Ingress (SPA) + Redis Cluster `{session_id}` Lua CAS Gateway (`gateway/`)
- [x] Automated Unit, Concurrency/Race-Condition (`409`/`401`/`422`), and Resync Test Suites in CI

## Next Milestones (v0.2.0)
- [ ] Publish prebuilt NAPI-RS & PyO3 native wheels wrapping `ufq-id-core`
- [ ] Publish crates.io (`ufq-id-core`) and npm (`@ufq-id/core`) packages
- [ ] Benchmark suite for 100k+ RPS Redis Cluster Lua CAS throughput
