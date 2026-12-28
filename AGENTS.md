# AGENTS.md — Sysruna/ufq-id

Machine-readable guide for AI coding & integration agents working with `Sysruna/ufq-id` (`v0.2.2`, Apache-2.0, interfaces: `http, library`).

## Discovery & Surface
- `manifest/sysruna-service.json` — Machine-readable service manifest (`contracts_version: 0.2.2`, layer: `identity`)
- `llms.txt` — LLM/agent discovery index
- `GET /health` — Liveness probe
- Portal runtime discovery: `GET https://www.sysruna.com/ufq-id/llms.txt` · `GET https://www.sysruna.com/ufq-id/.well-known/sysruna-service.json`
- Ecosystem Onboarding: `GET /v1/onboarding/capabilities` (`Sysruna/ereon`) · `GET /api/onboarding/capabilities` (`Sysruna/syncdok`)

## Hard Rules
- **Immutable Contracts**: Never modify `schemas/contracts/*` or `contracts.lock.json` (`0.2.2`).
- **ToS Compliance**: Tier 0 (`browser-cookie`, `session-scrape`, `oauth-proxy`) is strictly prohibited across all Sysruna modules.
- **Zero-Secret Hygiene**: Never commit tokens, private IPs, or local credentials.
- **Fail-Closed & DCO**: Default to safe denial on unknown inputs; commit with `git commit -s` (`Signed-off-by:`).

## Local Verification
```bash
python3 tools/verify_contracts.py
python3 -m unittest discover -s tests -v
```
