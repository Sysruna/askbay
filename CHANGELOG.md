# Changelog

All notable changes to **`Sysruna/askbay`** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

## [0.1.0] - 2026-12-30
### Added
- Zero-DB 2-tier cache (Isolate L1 + conditional L2) with GitHub ETag/If-None-Match 304 revalidation
- Pure TypeScript PKCS#1->PKCS#8 RSA wrapper (<2ms CPU) & minimal-permission GitHub App JWT
- 6-rule Markdown & AI-agent sanitizer (HTML comments, CamoLeak images, @mentions, #123, Bidi, URI schemes)
- IPv6 /64 rate limits, Turnstile 3-way verification, Zero-PII default & dual-stack DoH webhook SSRF firewall
- Byte-pinned `v0.2.2` shared contracts (`schemas/contracts/contracts.lock.json`) and CI conformance checks.
- Machine-readable AI discovery files (`AGENTS.md`, `llms.txt`, `llms-full.txt`, `CITATION.cff`, and `README.ko.md`).
- Automated supply-chain hardening (`.github/dependabot.yml` and pinned OpenSSF Scorecard workflow).
