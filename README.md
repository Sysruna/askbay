<p align="center"><img src="assets/banner.svg" alt="Sysruna askbay banner" width="100%"></p>

# Sysruna / askbay

**Zero-DB · Zero-Cost · Card-Free Multi-Repo GitHub Issue Intake Portal & MSA** running on Cloudflare Workers Free + GitHub App + Turnstile + Standard Webhooks 1.0.

[한국어 README (README.ko.md)](README.ko.md) · [Agent Spec (`llms.txt`)](llms.txt) · [API Spec](docs/api-spec.md) · [Threat Model](docs/threat-model.md) · [Showcase](https://www.sysruna.com/oss/askbay)

## Key Capabilities
- **Zero-DB Architecture**: No D1/KV hot-path writes; Isolate L1 `Map` cache + adaptive L2 Cache API (custom domains) + GitHub `ETag`/`If-None-Match` (`304`) conditional revalidation.
- **Native PKCS#1 -> PKCS#8 Web Crypto**: Automatically wraps GitHub App `BEGIN RSA PRIVATE KEY` PEMs into PKCS#8 DER in `<2ms` CPU (`pkcs1ToPkcs8`) with two-stage Isolate key & installation-token caching.
- **6-Rule Markdown & AI-Agent Sanitizer**: Neutralizes `@mentions`, `#123`/`GH-123` refs, `Fixes`/`Duplicate of` keywords, Markdown images (CamoLeak defense), HTML comments (AI coding-agent prompt injection defense), Bidi/fence breakouts, and dangerous URI schemes.
- **Hardened Abuse Controls**: 5-stage cheap-checks-first pipeline, IPv6 `/64` rate-limit normalization, Cloudflare Turnstile 3-way validation (`success + hostname + action`), `onBlur`/explicit search scrubbing, Zero-PII default (`AskBay Ref: <uuid>`), and Standard Webhooks 1.0 with dual-stack (`A` + `AAAA`) DoH SSRF protection.

## Quick Start
```bash
git clone https://github.com/Sysruna/askbay.git
cd askbay
npm install
npm run typecheck
npm test
npm run setup:app -- https://askbay.example.workers.dev
```

## License
Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
