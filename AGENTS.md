# AGENTS.md — Sysruna/askbay

Technical guide for AI agents integrating or modifying `askbay` (`v0.1.0`, Apache-2.0, `layer: interfaces`).

## Discovery & HTTP Endpoints
- `GET /api/health`
- `GET /api/config`
- `GET /api/repos`
- `GET /api/search?repo=owner/name&q=...`
- `POST /api/submit`
- `GET /.well-known/sysruna-service.json`
- `GET /llms.txt`

## Invariants
- Zero-DB: do NOT add KV/D1/R2 writes in hot request paths; rely on Isolate L1 cache + conditional L2 Cache API + ETag `304`.
- Keep static `./public` served without global `cache.enabled` or `run_worker_first` so asset hits remain free on Cloudflare Workers Free tier.
- Never bypass the 6-rule Markdown/AI-agent sanitizer (`src/sanitize.ts`) or dual-stack DoH SSRF webhook firewall (`src/webhook.ts`).
- `ENABLE_CONTACT_FIELD` defaults to `"false"` (Zero-PII); when `"true"`, require HTTPS `WEBHOOK_URL`, `PRIVACY_POLICY_URL`, and `privacyConsent === true`.
