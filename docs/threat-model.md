# AskBay Threat Model & Hardened Invariants

1. **AI Coding Agent Prompt Injection & HTML Abuse**: HTML comments (`<!-- ... -->`) are stripped completely (`src/sanitize.ts`) and `<` / `>` are escaped outside safe contexts so hidden instructions cannot hijack autonomous triage agents reading GitHub Issues.
2. **CamoLeak Image Exfiltration**: External Markdown images (`![alt](url)`) are downgraded to passive links `[Image link: alt](url)` so attackers cannot probe reader IPs or exfiltrate state via GitHub's Camo proxy.
3. **Mention Spam & State Command Hijacking**: `@user`, `@org/team`, `#123`, `GH-123`, `owner/repo#123` use zero-width breaks, and `Fixes`/`Closes`/`Resolves`/`Duplicate of` are backtick-wrapped.
4. **IPv6 `/64` Rate-Limit Bypass**: Client IPs in `IP_SUBMIT_LIMITER` normalize IPv6 addresses to `/64` prefixes (`normalizeRateLimitIp`) so attackers rotating SLAAC interface IDs share one bucket.
5. **Dual-Stack Webhook SSRF**: `assertSafeWebhookUrl` requires `https://`, forbids `3xx` redirects (`redirect: "manual"`), blocks private/loopback/IMDS IPv4 and ULA/link-local IPv6 literals, and performs DoH (`A` + `AAAA`) resolution before dispatching signed Standard Webhooks 1.0 payloads.
6. **Zero-PII Default (`ENABLE_CONTACT_FIELD = "false"`)**: No `contact_hash`, masked emails, or user identifiers are persisted or posted publicly — only random UUIDv4 `AskBay Ref`.
