import type { Env } from "./types.js";
import {
  createIntakeIssue,
  GitHubUpstreamError,
  listAllowedRepos,
  searchRepoIssues,
} from "./github.js";
import {
  isContactEnabled,
  normalizeRateLimitIp,
  parseAllowedLabels,
  problemJson,
  validateContactPolicyConfig,
  validateSameOrigin,
  validateSubmitPayload,
  verifyTurnstile,
} from "./security.js";
import { dispatchIntakeWebhook } from "./webhook.js";

const SERVICE_MANIFEST = {
  name: "askbay",
  service_urn: "urn:x-sysruna:service:askbay:v1",
  version: "0.1.0",
  contracts_version: "0.2.2",
  status: "public",
  layer: "interfaces",
  repository: "https://github.com/Sysruna/askbay",
  license: "Apache-2.0",
  interfaces: ["http", "webhook"],
  healthPath: "/api/health",
  llmsPath: "/llms.txt",
};

const LLMS_TXT = `# Sysruna/askbay
> Zero-DB, zero-cost multi-repo GitHub issue intake portal (Cloudflare Workers + GitHub App + Turnstile + Standard Webhooks 1.0).

- GET /api/health — Service liveness
- GET /api/config — Public non-secret intake config
- GET /api/repos — Dynamically discovered public/open repositories
- GET /api/search?repo=owner/name&q=query — Duplicate issue search
- POST /api/submit — Turnstile + Rate Limit + 6-rule sanitized issue creation
`;

function jsonResponse(body: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

export interface HandlerDeps {
  fetchFn?: typeof fetch;
}

export async function handleRequest(
  request: Request,
  env: Env,
  ctx?: Pick<ExecutionContext, "waitUntil">,
  deps: HandlerDeps = {}
): Promise<Response> {
  const fetchFn = deps.fetchFn || fetch;
  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method === "GET" && path === "/api/health") {
    const contactPolicy = validateContactPolicyConfig(env);
    return jsonResponse({
      status: contactPolicy.ok ? "ok" : "misconfigured",
      service: "askbay",
      version: "0.1.0",
      zeroDb: true,
      contactEnabled: isContactEnabled(env),
      timestamp: new Date().toISOString(),
    });
  }

  if (request.method === "GET" && path === "/.well-known/sysruna-service.json") {
    return jsonResponse(SERVICE_MANIFEST, 200, { "cache-control": "public, max-age=300" });
  }

  if (request.method === "GET" && path === "/llms.txt") {
    return new Response(LLMS_TXT, {
      status: 200,
      headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=300" },
    });
  }

  if (request.method === "GET" && path === "/api/config") {
    const contactEnabled = isContactEnabled(env);
    const contactPolicy = validateContactPolicyConfig(env);
    return jsonResponse({
      turnstileSiteKey: env.TURNSTILE_SITE_KEY || "",
      allowedLabels: [...parseAllowedLabels(env)].filter((l) => l !== "via-askbay"),
      contactEnabled: contactEnabled && contactPolicy.ok,
      privacyPolicyUrl: contactEnabled && contactPolicy.ok ? env.PRIVACY_POLICY_URL || "" : "",
      triageMode: Boolean(env.TRIAGE_REPO && env.TRIAGE_REPO.trim()),
    });
  }

  if (request.method === "GET" && path === "/api/repos") {
    try {
      const { repos, cacheHeader } = await listAllowedRepos(env, request.url, fetchFn);
      return jsonResponse({ repos, count: repos.length }, 200, {
        "cache-control": "public, max-age=300",
        "x-askbay-cache": cacheHeader,
      });
    } catch (err) {
      if (err instanceof GitHubUpstreamError) {
        return problemJson(
          err.status === 403 || err.status === 429 ? 429 : 502,
          "urn:x-sysruna:problem:askbay/github-upstream",
          "GitHub repository discovery failed",
          err.message,
          err.retryAfterSec ? { retry_after_sec: err.retryAfterSec } : {}
        );
      }
      return problemJson(500, "urn:x-sysruna:problem:askbay/config-error", "GitHub App configuration error", err instanceof Error ? err.message : String(err));
    }
  }

  if (request.method === "GET" && path === "/api/search") {
    const repo = url.searchParams.get("repo") || "";
    const q = url.searchParams.get("q") || "";
    if (!/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(repo)) {
      return problemJson(400, "urn:x-sysruna:problem:askbay/invalid-repo", "Invalid repository", "Pass a valid owner/repo query parameter.");
    }
    try {
      const { repos } = await listAllowedRepos(env, request.url, fetchFn);
      if (!repos.some((r) => r.full_name.toLowerCase() === repo.toLowerCase())) {
        return problemJson(403, "urn:x-sysruna:problem:askbay/repo-not-allowed", "Repository not enabled", `${repo} is not enabled on this AskBay intake portal.`);
      }
      const { items, cacheHeader, normalizedQuery } = await searchRepoIssues(env, repo, q, request.url, fetchFn);
      return jsonResponse({ repo, query: normalizedQuery, items }, 200, {
        "cache-control": "public, max-age=60",
        "x-askbay-cache": cacheHeader,
      });
    } catch (err) {
      if (err instanceof GitHubUpstreamError) {
        return problemJson(
          err.status === 403 || err.status === 429 ? 429 : 502,
          "urn:x-sysruna:problem:askbay/github-search",
          "GitHub search unavailable",
          err.message
        );
      }
      return problemJson(502, "urn:x-sysruna:problem:askbay/github-search", "GitHub search failed", err instanceof Error ? err.message : String(err));
    }
  }

  if (path === "/api/submit") {
    if (request.method !== "POST") {
      return problemJson(405, "urn:x-sysruna:problem:askbay/method-not-allowed", "Method Not Allowed", "Use POST /api/submit.");
    }

    const originCheck = validateSameOrigin(request);
    if (!originCheck.ok) {
      return problemJson(403, "urn:x-sysruna:problem:askbay/origin-denied", "Origin check failed", originCheck.reason);
    }
    const ctype = (request.headers.get("content-type") || "").toLowerCase();
    if (!ctype.includes("application/json")) {
      return problemJson(415, "urn:x-sysruna:problem:askbay/unsupported-media-type", "Unsupported Media Type", "Content-Type must be application/json.");
    }
    const lenHdr = Number(request.headers.get("content-length") || "0");
    if (Number.isFinite(lenHdr) && lenHdr > 16_384) {
      return problemJson(413, "urn:x-sysruna:problem:askbay/payload-too-large", "Payload too large", "Request body must not exceed 16 KB.");
    }
    const rawText = await request.text();
    if (rawText.length > 16_384) {
      return problemJson(413, "urn:x-sysruna:problem:askbay/payload-too-large", "Payload too large", "Request body must not exceed 16 KB.");
    }
    let rawObj: Record<string, unknown>;
    try {
      const parsed = JSON.parse(rawText);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Expected JSON object");
      rawObj = parsed as Record<string, unknown>;
    } catch {
      return problemJson(400, "urn:x-sysruna:problem:askbay/invalid-json", "Invalid JSON", "Malformed JSON request body.");
    }

    const validated = validateSubmitPayload(rawObj, env);
    if (!validated.ok) {
      return problemJson(validated.status, `urn:x-sysruna:problem:askbay/${validated.code}`, "Submission rejected", validated.detail);
    }

    const rawIp = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "127.0.0.1";
    const rateIpKey = normalizeRateLimitIp(rawIp);
    if (env.IP_SUBMIT_LIMITER) {
      const ipRes = await env.IP_SUBMIT_LIMITER.limit({ key: rateIpKey });
      if (!ipRes.success) {
        return problemJson(429, "urn:x-sysruna:problem:askbay/rate-limit-ip", "Rate limit exceeded", "Too many submissions from your network. Please wait a minute.", { retry_after_sec: 60 });
      }
    }
    if (env.COLO_GLOBAL_LIMITER) {
      const coloKey = `colo:${((request as unknown as { cf?: { colo?: string } }).cf?.colo) || "global"}`;
      const coloRes = await env.COLO_GLOBAL_LIMITER.limit({ key: coloKey });
      if (!coloRes.success) {
        return problemJson(429, "urn:x-sysruna:problem:askbay/rate-limit-global", "Busy capacity protection", "Intake portal is busy. Please retry shortly.", { retry_after_sec: 60 });
      }
    }

    let allowedRepos;
    try {
      ({ repos: allowedRepos } = await listAllowedRepos(env, request.url, fetchFn));
    } catch (err) {
      return problemJson(502, "urn:x-sysruna:problem:askbay/repo-discovery-failed", "Upstream error", err instanceof Error ? err.message : String(err));
    }
    const matchedRepo = allowedRepos.find((r) => r.full_name.toLowerCase() === validated.data.repo.toLowerCase());
    if (!matchedRepo) {
      return problemJson(403, "urn:x-sysruna:problem:askbay/repo-not-allowed", "Repository not allowed", `${validated.data.repo} is not accepting submissions.`);
    }

    const turnstileCheck = await verifyTurnstile(
      validated.data.turnstileToken,
      rawIp,
      url.hostname,
      String(env.TURNSTILE_SECRET_KEY || ""),
      fetchFn
    );
    if (!turnstileCheck.ok) {
      return problemJson(403, "urn:x-sysruna:problem:askbay/turnstile-failed", "Verification failed", turnstileCheck.detail);
    }

    const refId = crypto.randomUUID();
    try {
      const created = await createIntakeIssue(
        env,
        {
          targetRepo: matchedRepo.full_name,
          title: validated.data.title,
          body: validated.data.body,
          labels: validated.data.labels,
          refId,
        },
        fetchFn
      );

      if (env.WEBHOOK_URL && env.WEBHOOK_URL.trim()) {
        const webhookPayload = {
          event: "askbay.issue.submitted",
          ref_id: refId,
          target_repo: matchedRepo.full_name,
          destination_repo: created.destinationRepo,
          issue_number: created.number,
          issue_url: created.html_url,
          title: validated.data.title,
          labels: validated.data.labels,
          submitted_at: new Date().toISOString(),
          ...(validated.data.contact ? { private_contact: validated.data.contact, privacy_consent: true } : {}),
        };
        const dispatchPromise = dispatchIntakeWebhook(env, webhookPayload, fetchFn);
        if (ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(dispatchPromise);
        } else {
          await dispatchPromise;
        }
      }

      return jsonResponse(
        {
          ok: true,
          ref_id: refId,
          number: created.number,
          url: created.html_url,
          repo: matchedRepo.full_name,
          warnings: validated.data.warnings,
        },
        201,
        { "cache-control": "no-store" }
      );
    } catch (err) {
      if (err instanceof GitHubUpstreamError) {
        return problemJson(
          err.status === 403 || err.status === 429 ? 429 : 502,
          "urn:x-sysruna:problem:askbay/github-issue-create",
          "Issue creation failed",
          err.message,
          err.retryAfterSec ? { retry_after_sec: err.retryAfterSec } : {}
        );
      }
      return problemJson(502, "urn:x-sysruna:problem:askbay/github-issue-create", "Issue creation failed", err instanceof Error ? err.message : String(err));
    }
  }

  if (env.ASSETS) {
    return env.ASSETS.fetch(request);
  }
  return problemJson(404, "urn:x-sysruna:problem:askbay/not-found", "Not Found", `No route matches ${path}.`);
}

export default {
  fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    return handleRequest(request, env, ctx);
  },
};
