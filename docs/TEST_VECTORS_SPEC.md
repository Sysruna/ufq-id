# Cross-Language Test Vectors Specification (`v0.1.0-draft`)

Deterministic vectors live in [`test-vectors/v0.1.0-draft.vectors.json`](../test-vectors/v0.1.0-draft.vectors.json) and are validated automatically in CI across:
- Rust (`crates/ufq-id-core`)
- TypeScript (`bindings/typescript`)
- Python (`bindings/python`)

Every implementation MUST produce bit-for-bit identical `expected_root_seed_s0`, `expected_id_n` (`ufq1_...`), and `expected_next_seed` values.
