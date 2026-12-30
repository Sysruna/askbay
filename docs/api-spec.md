# AskBay HTTP API Specification

- `GET /api/health` — Returns `{ status, service, version, zeroDb, contactEnabled, timestamp }`.
- `GET /api/config` — Public non-secret intake configuration for the static SPA (`turnstileSiteKey`, `allowedLabels`, `contactEnabled`, `privacyPolicyUrl`, `triageMode`).
- `GET /api/repos` — Returns dynamically filtered open public repositories (`private=false`, `archived=false`, `has_issues=true`). Uses Isolate L1 Map + conditional L2 Cloudflare Cache API + GitHub `ETag`/`If-None-Match` (`304`). Emits `x-askbay-cache: HIT | MISS | MEM`.
- `GET /api/search?repo=owner/name&q=query` — Scrubs search qualifiers (`repo:`, `org:`, `user:`, `is:`, `author:`), normalizes stopwords/order, enforces `repo:{owner}/{repo} is:issue`, and caches per normalized query for 60s.
- `POST /api/submit` — 5-stage Fail-Closed intake handler:
  1. Same-origin check, JSON `<=16KB`, honeypot, `elapsedMs >= 2000`, lengths, max 3 URLs, Zero-PII contact gate, 6-rule sanitization.
  2. Native Cloudflare rate limits: IPv4 `/32` & IPv6 `/64` (`3 req/60s`) + Colo global safety valve (`30 req/60s`).
  3. Repo membership validation against filtered cache.
  4. Cloudflare Turnstile `/siteverify` 3-way validation (`success + hostname + action`).
  5. GitHub Issue creation (`TRIAGE_REPO` or target repo) + async `Standard Webhooks 1.0` delivery via `ctx.waitUntil()`.
