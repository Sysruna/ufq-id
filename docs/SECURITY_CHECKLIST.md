# 보안 검증 체크리스트 (Security Verification Checklist) — UFQ-ID Phase 1

## 1. 암호학적 안전성 및 메모리 보호
- [ ] **ML-KEM-768 양자 내성 키 캡슐화**: 포스트 양자 암호 표준 알고리즘 정상 동작 및 키 교환 격리 검증
- [ ] **ZeroizeOnDrop 메모리 보호**: 민감 시드(`S_n`, `K_init`) 사용 즉시 메모리 영구 제로이징(Zeroize) 검증
- [ ] **전방향 비밀성(Forward Secrecy)**: 하이브리드 래칫 전이 완료 즉시 이전 시드 즉시 소거 확인

## 2. 프로토콜 및 통신 보안
- [ ] **Claim-on-First-Use (TOFU)**: 초기 키 1회 소진 및 재사용 시 `409 Conflict` 차단 검증
- [ ] **재전송(Replay) 및 서명 검증**: 만료된 식별자 재전송 시 `401 Unauthorized` 차단 검증
- [ ] **E2EE 페이로드 분리**: `XChaCha20-Poly1305` 암호화 무결성 및 평문 라우팅 격리 검증

## 3. 에러 처리 및 표준 준수
- [ ] **RFC 9457 Problem Details 규약 준수**: `401`, `409`, `422` 에러 응답 형식 및 핸들링 검증
- [ ] **중복 및 표준 레지스트리 검증**: GitHub, crates.io, npm, PyPI 내 명칭 및 패키지 중복 부재 재확인
