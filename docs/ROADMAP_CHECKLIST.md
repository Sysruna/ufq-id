# UFQ-ID 암호 코어 SDK 개발 현황 및 배포 체크리스트

## 1. 설계 및 명세 완료 (Phase 1)
- [x] **UFQ-ID 공식 명칭 확정 및 선점 여부 확인**: 초고속 양자 내성 식별자(UFQ-ID) 확정, IT·보안 표준 및 레지스트리 중복 미발견 확인
- [x] **4계층 아키텍처 및 Phase 1 와이어 프로토콜 명세 잠금 (`v0.1.0-draft`)**
  - Claim-on-First-Use(TOFU) 초기 등록 키(`K_init`) 소진 및 `ML-KEM-768` 루트 시드(`S_0`) 1:1 격리
  - `BLAKE3-KDF` + 타임 버킷(`T_b`) + 단조 카운터(`n`) 하이브리드 래칫 및 이전 시드 즉시 `Zeroize`
  - 채널 무관 평문 인그레스(URL 쿼리·JSON·폼·파일명) 및 RFC 9457 에러 규약(`409`, `401`, `422 /v1/resync`)
  - E2EE 페이로드(`XChaCha20-Poly1305`) 분리

## 2. 암호 코어 SDK 구현 현황
- [x] **TypeScript 참조 모듈 초안 설계 완료**: `DynamicIdEngine` (`claimFirstUse`, `nextId`, `destroy`) 및 시드 즉시 `Zeroize` 구조
- [x] **Rust 암호 코어 SDK 핵심 모듈 구조 완성**: `keys.rs`, `ratchet.rs`, `crypto_sig.rs`, `policy_guard.rs`, `error.rs`, `ffi.rs` 6개 핵심 모듈 아키텍처 완성

## 3. 후속 구현·검증 및 배포 과제
- [x] **ufq-id 네이밍 통일 및 저장소 패키지 스코프 정리**: 코드·명세 내 명칭을 `ufq-id-core`, `ufq1_` 접두사 체계로 일원화 및 공개 저장소 패키징
- [ ] **언어 간 결정론적 일치 검증용 JSON 테스트 벡터 및 단위 테스트 작성**: Rust 코어 ↔ TypeScript/Python 바인딩 간 동일 입력·동일 `ID_n`/`S_{n+1}` 출력 검증 및 `401`/`409`/`422` 엣지 케이스 테스트
- [ ] **Rust/TypeScript 구현 소스코드 트리 푸시**: 로컬 개발 환경의 `ufq-id-core` Rust 크레이트 및 `@ufq-id/core` TypeScript 패키지 소스 푸시
