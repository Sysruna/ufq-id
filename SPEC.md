# UFQ-ID Protocol & Crypto Core SDK Specification (`v0.1.0-draft`)

## 1. 개요 (Overview)

- **공식 명칭**: UFQ-ID (Ultra-Fast Quantum-Resistant Identifier / 초고속 양자 내성 식별자)
- **목적**: 다중 AI 에이전트 환경에서 세션 식별자 탈취·재전송 공격을 차단하고, 양자 내성 키 교환 및 초고속 상태 전이를 지원하는 1회성 동적 식별자 프로토콜 및 암호 코어 SDK.
- **표준 및 레지스트리 중복 확인**: IT·보안 표준 및 주요 패키지 레지스트리(GitHub, crates.io, npm, PyPI) 내 중복 미발견 확인.

## 2. Phase 1 와이어 & 수명주기 명세 (`v0.1.0-draft`)

### 2.1 발급 상태 (`K_init`)
- 최초 발급된 1회용 등록 키(`K_init`) 상태로 시작합니다.

### 2.2 첫 호출 귀속 (Claim-on-First-Use / TOFU)
- `POST /v1/claim` 호출 시 `K_init`을 즉시 소진(폐기)하고, `ML-KEM-768` 기반 키 캡슐화를 통해 에이전트 전용 루트 시드 `S_0`를 1:1 격리 생성합니다.

### 2.3 하이브리드 래칫 상태 전이 (`BLAKE3-KDF`)
- `BLAKE3-KDF` + 타임 버킷(`T_b`) + 단조 증가 카운터(`n`)를 결합한 하이브리드 래칫으로 다음 식별자 `ID_n` 및 차기 시드 `S_{n+1}`을 도출합니다.
- 전이 완료 즉시 이전 시드(`S_n`)를 메모리에서 `Zeroize` 소거하여 전방향 비밀성(Forward Secrecy)을 확보합니다.

### 2.4 채널 무관 평문 인그레스 (Channel-Agnostic Plaintext Ingress, SPA)
- URL 쿼리 파라미터, JSON 본문, 폼 데이터, 파일명 등 전송 채널에 종속되지 않는 평문 인그레스 규격(`ufq1_...` 접두사 체계)을 지원합니다.

### 2.5 표준 에러 규약 (RFC 9457 Problem Details)
- **`409 Conflict`**: 이미 귀속(Claim) 완료된 초기 키(`K_init`) 재사용 시도.
- **`401 Unauthorized`**: 만료·소진된 식별자 재전송(Replay) 또는 서명 검증 실패.
- **`422 Unprocessable Entity` (`/v1/resync`)**: 타임 버킷/카운터 윈도우 이탈 시 재동기화 절차 유도.

### 2.6 종단간 암호화 페이로드 분리 (E2EE Payload Separation)
- 식별자 평문 라우팅 계층과 별도로 민감 페이로드는 `XChaCha20-Poly1305`로 암호화하여 분리 전송합니다.

## 3. 암호 코어 SDK 아키텍처 (Rust & Multi-Language Bindings)

### 3.1 Rust 코어 크레이트 (`ufq-id-core`, `v0.1.0`)
- `keys.rs`: `ZeroizeOnDrop` 메모리 보호, `ML-KEM-768` 키 캡슐화, `XChaCha20-Poly1305` 페이로드 암호화.
- `ratchet.rs`: `BLAKE3-KDF` + 타임 버킷(`T_b`) + 단조 카운터(`n`) 하이브리드 래칫 엔진.
- `crypto_sig.rs`: `Ed25519` / `ECDSA` 서명 생성 및 검증.
- `policy_guard.rs`: OpenID AuthZEN 1.0 호환 호출 단위 정책 가드.
- `error.rs`: RFC 9457 표준 에러 응답 매핑.
- `ffi.rs`: C ABI, PyO3(Python), NAPI-RS(Node.js/TypeScript) 다국어 바인딩 인터페이스.

### 3.2 TypeScript 참조 모듈 (`@ufq-id/core`)
- `DynamicIdEngine` (`claimFirstUse`, `nextId`, `destroy`) 및 시드 메모리 즉시 파기 인터페이스.

## 4. 향후 로드맵 (GitHub 배포 및 Phase 2 연동)

1. **네이밍 일원화 및 공개 저장소 패키징**: `ufq-id-core`, `ufq1_` 접두사 체계로 통일하고 `README.md`, `SPEC.md`, `LICENSE` (Apache-2.0), `SECURITY.md`, `.gitignore` 구성.
2. **크로스 언어 결정론적 JSON 테스트 벡터**: Rust 코어 ↔ TypeScript/Python 바인딩 간 동일 입력 대비 동일 `ID_n` / `S_{n+1}` 출력 검증 및 `401`/`409`/`422` 엣지 케이스 테스트 스위트 구축.
3. **Phase 2 검증 게이트웨이 연동**: Edge + Redis Lua CAS(Compare-And-Swap) 원자적 검증 게이트웨이 연동.
