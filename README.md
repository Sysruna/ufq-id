# UFQ-ID (`ufq-id-core`)

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Spec](https://img.shields.io/badge/Spec-v0.1.0--draft-purple.svg)](SPEC.md)

**UFQ-ID (Ultra-Fast Quantum-Resistant Identifier / 초고속 양자 내성 식별자)** 프로토콜 및 암호 코어 SDK 공식 저장소입니다.

다중 AI 에이전트 환경에서 세션 식별자 탈취·재전송(Replay) 공격을 원천 차단하고, 양자 내성 키 교환(**ML-KEM-768**)과 초고속 상태 전이(**BLAKE3-KDF 하이브리드 래칫**)를 지원하는 1회성 동적 식별자 프로토콜입니다.

## 핵심 특징 (Key Features)

- **Claim-on-First-Use (TOFU)**: `POST /v1/claim` 호출 시 1회용 초기 등록 키(`K_init`)를 즉시 소진(폐기)하고, `ML-KEM-768` 기반 에이전트 전용 루트 시드 `S_0`를 1:1 격리 생성합니다.
- **하이브리드 래칫 상태 전이**: `BLAKE3-KDF` + 타임 버킷(`T_b`) + 단조 증가 카운터(`n`) 기반으로 다음 식별자 `ID_n` 및 차기 시드 `S_{n+1}`을 도출하며, 전이 완료 즉시 이전 시드(`S_n`)를 메모리에서 `Zeroize` 소거하여 전방향 비밀성(Forward Secrecy)을 확보합니다.
- **채널 무관 평문 인그레스 (SPA)**: URL 쿼리, JSON 본문, 폼 데이터, 파일명 등 전송 채널에 종속되지 않는 평문 인그레스(`ufq1_...`)를 지원합니다.
- **표준 에러 규약 (RFC 9457)**: 중복 귀속(`409 Conflict`), 재전송/서명 실패(`401 Unauthorized`), 윈도우 이탈 재동기화(`422 Unprocessable Entity` → `/v1/resync`) 규약을 준수합니다.
- **E2EE 페이로드 분리**: 평문 라우팅 계층과 별도로 민감 데이터 페이로드는 `XChaCha20-Poly1305`로 암호화하여 분리 전송합니다.

## 코어 모듈 구조 (Rust & Multi-Language FFI)

| 모듈 | 역할 |
|---|---|
| `keys.rs` | `ZeroizeOnDrop` 메모리 보호, `ML-KEM-768` 키 캡슐화, `XChaCha20-Poly1305` 페이로드 암호화 |
| `ratchet.rs` | `BLAKE3-KDF` + 타임 버킷(`T_b`) + 단조 카운터(`n`) 하이브리드 래칫 엔진 |
| `crypto_sig.rs` | `Ed25519` / `ECDSA` 서명 생성 및 검증 |
| `policy_guard.rs` | OpenID AuthZEN 1.0 호환 호출 단위 정책 가드 |
| `error.rs` | RFC 9457 Problem Details 표준 에러 매핑 |
| `ffi.rs` | C ABI / PyO3(Python) / NAPI-RS(Node.js·TypeScript) 다국어 바인딩 인터페이스 |

TypeScript 참조 모듈(`@ufq-id/core`)은 `DynamicIdEngine` (`claimFirstUse()`, `nextId()`, `destroy()`) 및 시드 메모리 즉시 파기 인터페이스를 제공합니다.

## 문서 인덱스 (Documentation)

- [SPEC.md](SPEC.md) — UFQ-ID 프로토콜 및 암호 코어 SDK 설계 명세서 (`v0.1.0-draft`)
- [docs/SDK_SPEC.md](docs/SDK_SPEC.md) — Phase 1 SDK 사양서 (`ufq-id-core` v0.1.0)
- [docs/API_INTEGRATION_GUIDE.md](docs/API_INTEGRATION_GUIDE.md) — API 연동 가이드 (`/v1/claim`, `ufq1_...`, `/v1/resync`, RFC 9457)
- [docs/SECURITY_CHECKLIST.md](docs/SECURITY_CHECKLIST.md) — Phase 1 보안 검증 체크리스트
- [docs/TEST_VECTORS_SPEC.md](docs/TEST_VECTORS_SPEC.md) — 크로스 언어 테스트 벡터 사양
- [docs/ROADMAP_CHECKLIST.md](docs/ROADMAP_CHECKLIST.md) — 개발 현황 및 배포 체크리스트
- [test-vectors/v0.1.0-draft.schema.json](test-vectors/v0.1.0-draft.schema.json) — 결정론적 테스트 벡터 JSON 스키마

## 라이선스 (License)

Licensed under the [Apache License, Version 2.0](LICENSE).
