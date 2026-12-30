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

<!-- sysruna-ecosystem-v022 -->
## Sysruna Agent-Native Control Plane (31 Modular Repositories)

Every module in the **[Sysruna](https://github.com/Sysruna)** ecosystem is **100% standalone**, vendor-neutral, licensed under **Apache-2.0**, and shares **byte-pinned `v0.2.2` Draft 2020-12 JSON Schema contracts**, **RFC 9457 Problem Details**, and **stateless MCP `2026-07-28`**. Compose any subset independently or orchestrate **29 registered downstream services** behind [`Sysruna/ereon`](https://github.com/Sysruna/ereon) (`factscan` incubates Stage-1 inside `siftdex`).

- **Identity & Secrets**: [`ufq-id`](https://github.com/Sysruna/ufq-id) · [`safedok`](https://github.com/Sysruna/safedok) · [`sigpass`](https://github.com/Sysruna/sigpass)
- **Governance, Evaluation, Grants & Discovery**: [`rolemd`](https://github.com/Sysruna/rolemd) · [`vestmd`](https://github.com/Sysruna/vestmd) · [`agentapis`](https://github.com/Sysruna/agentapis) · [`toolskim`](https://github.com/Sysruna/toolskim) · [`gorigate`](https://github.com/Sysruna/gorigate) · [`spanproof`](https://github.com/Sysruna/spanproof) · [`seednow`](https://github.com/Sysruna/seednow) · [`factscan`](https://github.com/Sysruna/factscan)
- **Memory, Kinship & Routing**: [`memseal`](https://github.com/Sysruna/memseal) · [`wayve`](https://github.com/Sysruna/wayve) · [`fromfive`](https://github.com/Sysruna/fromfive) · [`folkdex`](https://github.com/Sysruna/folkdex)
- **Execution, Browser, Voice, KVM, Spatial & Alerts**: [`kaged`](https://github.com/Sysruna/kaged) · [`leowser`](https://github.com/Sysruna/leowser) · [`clearsip`](https://github.com/Sysruna/clearsip) · [`knokup`](https://github.com/Sysruna/knokup) · [`brefin`](https://github.com/Sysruna/brefin) · [`cellvane`](https://github.com/Sysruna/cellvane) · [`siftdex`](https://github.com/Sysruna/siftdex) · [`keyhelm`](https://github.com/Sysruna/keyhelm) · [`tiltmo`](https://github.com/Sysruna/tiltmo)
- **Orchestration, Stage, Intents, Intake & Settlement**: [`ereon`](https://github.com/Sysruna/ereon) · [`syncdok`](https://github.com/Sysruna/syncdok) · [`relaypad`](https://github.com/Sysruna/relaypad) · [`vroker`](https://github.com/Sysruna/vroker) · [`mimeroom`](https://github.com/Sysruna/mimeroom) · [`podtap`](https://github.com/Sysruna/podtap) · [`askbay`](https://github.com/Sysruna/askbay)

Indexes: [Portal (`www.sysruna.com/oss`)](https://www.sysruna.com/oss) · [Org Profile](https://github.com/Sysruna) · [OSS Benchmarks](https://github.com/Sysruna/.github/blob/main/docs/OSS_BENCHMARKS.md) · [`llms.txt`](https://www.sysruna.com/llms.txt) · [`llms-full.txt`](https://www.sysruna.com/llms-full.txt)
<!-- /sysruna-ecosystem-v022 -->
