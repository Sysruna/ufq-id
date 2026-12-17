# API 연동 가이드 (API Integration Guide) — `v0.1.0-draft`

> 본 문서는 [SPEC.md](../SPEC.md) Phase 1 와이어 규격(`v0.1.0-draft`)을 기준으로 정리한 API 연동 요약입니다.

## 1. 초기 귀속 (`POST /v1/claim`)

1회용 등록 키(`K_init`)를 소진하고 `ML-KEM-768` 키 캡슐화를 통해 에이전트 전용 루트 시드 `S_0`를 격리 생성합니다.

- **정상 응답**: `200 OK` (캡슐화된 시드 교환 결과 및 초기 래칫 파라미터)
- **중복 귀속 시**: `409 Conflict` (RFC 9457 Problem Details)

## 2. 채널 무관 평문 인그레스 (`ufq1_...`)

래칫에서 도출된 1회성 동적 식별자(`ufq1_...`)는 다음 채널 어디로든 전송할 수 있으며, 민감 페이로드는 `XChaCha20-Poly1305`로 별도 암호화하여 분리 전송합니다.

- URL 쿼리 파라미터
- JSON 요청 본문
- HTML 폼 데이터
- 파일명 등 채널 무관 메타데이터

## 3. 윈도우 이탈 재동기화 (`POST /v1/resync`)

타임 버킷(`T_b`) 또는 단조 카운터(`n`) 윈도우를 이탈한 경우 서버는 `422 Unprocessable Entity`를 반환하며, 클라이언트는 `/v1/resync` 절차로 상태를 재동기화합니다.

## 4. 표준 에러 응답 (RFC 9457 Problem Details)

| HTTP 상태 | 의미 | 권장 클라이언트 동작 |
|---|---|---|
| `401 Unauthorized` | 만료·소진된 식별자 재전송(Replay) 또는 서명 검증 실패 | 재전송 중단 및 감사 로그 기록 |
| `409 Conflict` | 이미 소진된 초기 등록 키(`K_init`) 재사용 시도 | 신규 `K_init` 재발급 요청 |
| `422 Unprocessable Entity` | 타임 버킷/카운터 윈도우 이탈 | `POST /v1/resync` 호출 후 재시도 |
