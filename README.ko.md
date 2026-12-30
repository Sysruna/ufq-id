# Sysruna / ufq-id

양자내성 `ML-KEM-768` TOFU와 `BLAKE3-KDF` 하이브리드 래칫 기반 초고속 식별·세션 프로토콜 SDK입니다.

[English README](./README.md) · [`llms.txt`](./llms.txt) · [`llms-full.txt`](./llms-full.txt) · [서비스 매니페스트](./manifest/sysruna-service.json) · [쇼케이스](https://www.sysruna.com/oss/ufq-id?lang=ko)

## 핵심 기능
- `ML-KEM-768` TOFU + `BLAKE3` 기반 회전형 일회용 세션 ID 발급
- `X-UFQ-Session`, `X-UFQ-ID` 헤더를 통한 재전송 공격(Replay) 차단
- 장기 Bearer 토큰을 제거한 제로-롱리브드 인증 설계

## 빠른 시작
```bash
git clone https://github.com/Sysruna/ufq-id.git
```

## 생태계 호환성 및 라이선스
- **독립 실행 우선**: 다른 모듈 없이 단독으로 설치·실행·검증할 수 있습니다.
- **공통 계약**: Draft 2020-12 JSON Schema(`v0.2.2` 바이트 잠금) 및 RFC 9457 Problem Details 준수.
- **MSA 오케스트레이션**: [`Sysruna/ereon`](https://github.com/Sysruna/ereon) 뒤에 표준 HTTP/MCP 인터페이스로 연결됩니다.
- **라이선스 및 기여**: `Apache-2.0` (`git commit -s` DCO 1.1 서명 필수). 보안 제보: [`SECURITY.md`](./SECURITY.md) / `space@sysruna.com`.
