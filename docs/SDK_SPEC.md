# Phase 1 SDK 사양서 (SDK Specification) — `ufq-id-core` v0.1.0

## 1. 개요 및 아키텍처

UFQ-ID 암호 코어 SDK는 양자 내성(`ML-KEM-768`) 및 하이브리드 래칫(`BLAKE3-KDF` + 타임 버킷 + 단조 카운터) 기반의 고속 동적 식별자 생성 및 검증을 제공합니다.

## 2. 핵심 모듈 및 인터페이스 (Rust & FFI)

- **`keys.rs`**: `ZeroizeOnDrop` 메모리 보호, `ML-KEM-768` 키 캡슐화 및 `XChaCha20-Poly1305` 페이로드 암호화
- **`ratchet.rs`**: `BLAKE3-KDF` + 타임 버킷(`T_b`) + 단조 카운터(`n`) 하이브리드 래칫 엔진
- **`crypto_sig.rs`**: `Ed25519` / `ECDSA` 서명 생성 및 검증
- **`policy_guard.rs`**: OpenID AuthZEN 1.0 호환 정책 가드
- **`error.rs`**: RFC 9457 표준 에러 응답 매핑
- **`ffi.rs`**: C ABI, PyO3(Python), NAPI-RS(Node.js/TypeScript) 다국어 바인딩 인터페이스

## 3. TypeScript / Node.js 참조 SDK (`@ufq-id/core`)

- **`DynamicIdEngine`**: `claimFirstUse()`, `nextId()`, `destroy()` 메서드 제공 및 시드 메모리 즉시 파기
