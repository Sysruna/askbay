<p align="center"><img src="assets/banner.svg" alt="Sysruna askbay banner" width="100%"></p>

# Sysruna / askbay (아스크베이)

DB·과금·카드 등록 없이 **Cloudflare Workers Free + GitHub App + Turnstile + Standard Webhooks 1.0**만으로 운영 가능한 **멀티 레포 오픈소스 이슈 제보 포털 & 경량 MSA**입니다.

[English README](README.md) · [에이전트 스펙 (`llms.txt`)](llms.txt) · [API 명세](docs/api-spec.md) · [보안 위협 모델](docs/threat-model.md) · [소개 페이지](https://www.sysruna.com/oss/askbay)

## 핵심 특징
- **Zero-DB 2계층 캐시 & ETag `304`**: KV/D1 쓰기 없이 Isolate L1 메모리 캐시, 커스텀 도메인 전용 L2 Edge Cache, GitHub `If-None-Match` (`304`) 조건부 검증으로 무료 한도 내 안정 동작.
- **순수 TS PKCS#1 → PKCS#8 래퍼 (`pkcs1ToPkcs8`)**: GitHub App 기본 RSA PEM을 Web Crypto `importKey("pkcs8")`에 즉시 호환.
- **6단계 AI 에이전트·마크다운 정화**: `@멘션`·`#123` 무력화, `Fixes`/`Duplicate of` 차단, 외부 이미지 링크화(CamoLeak 방어), HTML 주석 완전 삭제(AI 코딩 에이전트 프롬프트 인젝션 방어), Bidi/펜스 탈출 방지, URI 스킴 검증.
- **Zero-PII 기본 정책 & Dual-Stack SSRF 웹훅 방화벽**: 기본적으로 개인정보 없이 무작위 UUID 참조 ID만 기록하며, 비공개 웹훅 전달 시 DoH `A`/`AAAA` 사설 IP 검사 및 `3xx` 리다이렉트 차단을 적용합니다.

## 테스트 및 실행
```bash
npm install
npm run typecheck
npm test
```
