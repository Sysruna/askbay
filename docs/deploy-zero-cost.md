# Zero-Cost Deployment on Cloudflare Workers Free

1. Keep `wrangler.jsonc` clean: `assets.directory = "./public"`, **no** `cache.enabled = true`, and **no** `run_worker_first = true` so static assets never consume your 100,000 req/day Worker quota.
2. Run `npm run setup:app -- https://your-portal.workers.dev` to register a minimal-permission GitHub App (`issues: write`, `metadata: read`).
3. Set secrets via `wrangler secret put`:
   - `GITHUB_APP_ID`, `GITHUB_INSTALLATION_ID`, `GITHUB_APP_PRIVATE_KEY` (PKCS#1 or PKCS#8 accepted directly!)
   - `TURNSTILE_SECRET_KEY` (paired with public `TURNSTILE_SITE_KEY` in `wrangler.jsonc`)
   - Optional: `WEBHOOK_URL`, `WEBHOOK_SECRET` (`whsec_...`)
4. Deploy with `npx wrangler deploy`.
