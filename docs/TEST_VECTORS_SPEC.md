# 테스트 벡터 사양 (Test Vectors Specification) — `ufq-id-core`

## 1. 개요

Rust 코어와 다국어(TypeScript, Python) 바인딩 간 결정론적 일치성 및 암호 연산 정확성을 검증하기 위한 교차 언어 테스트 벡터 사양입니다.

## 2. 테스트 벡터 구조 (JSON)

| 필드 | 설명 |
|---|---|
| `vector_id` | 테스트 케이스 식별자 |
| `input_k_init` | 초기 등록 키 (HEX / Base64) |
| `input_seed_s0` | 루트 시드 `S_0` |
| `time_bucket_tb` | 테스트용 타임 버킷 값 |
| `counter_n` | 단조 증가 카운터 값 |
| `expected_id_n` | 도출된 차기 식별자 (`ufq1_...`) |
| `expected_next_seed` | 차기 루트 시드 `S_{n+1}` |

## 3. 엣지 케이스 및 에러 벡터 (RFC 9457)

- **`409_conflict_reclaim`**: 이미 소진된 `K_init` 재사용 시도 검증
- **`401_unauthorized_replay`**: 만료된 식별자 재전송(Replay) 또는 서명 불일치 검증
- **`422_resync_window`**: 타임 버킷/카운터 윈도우 이탈 시 `/v1/resync` 트리거 검증
