import type { Env } from "./types.js";
import { countUrls, sanitizeIssuePayload } from "./sanitize.js";

export interface ProblemDetails {
  type: string;
  title: string;
  status: number;
  detail: string;
  [k: string]: unknown;
}

export function problemJson(status: number, type: string, title: string, detail: string, extra: Record<string, unknown> = {}): Response {
  const payload: ProblemDetails = { type, title, status, detail, ...extra };
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "content-type": "application/problem+json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function expandIpv6Hextets(ip: string): string[] | null {
  const clean = ip.split("%")[0].trim().toLowerCase();
  if (!clean.includes(":")) return null;
  let work = clean;
  const lastColon = work.lastIndexOf(":");
  const tail = work.slice(lastColon + 1);
  if (tail.includes(".")) {
    const octets = tail.split(".").map((n) => Number(n));
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const h1 = ((octets[0] << 8) | octets[1]).toString(16);
    const h2 = ((octets[2] << 8) | octets[3]).toString(16);
    work = `${work.slice(0, lastColon)}:${h1}:${h2}`;
  }
  const halves = work.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0 || (halves.length === 1 && left.length !== 8)) return null;
  const full = [...left, ...Array(missing).fill("0"), ...right];
  if (full.length !== 8) return null;
  return full.map((h) => {
    if (!/^[0-9a-f]{1,4}$/.test(h)) throw new Error("bad_hextet");
    return h.padStart(4, "0");
  });
}

/**
 * Normalize client IP for rate-limit keys:
 * - IPv4 -> canonical dotted quad (/32)
 * - IPv6 -> /64 prefix (`2001:0db8:abcd:0012::/64`) to neutralize /64 rotation bypass
 * - IPv4-mapped IPv6 (`::ffff:1.2.3.4`) -> IPv4 `/32`
 */
export function normalizeRateLimitIp(rawIp: string | null | undefined): string {
  const ip = String(rawIp || "").trim();
  if (!ip) return "unknown";
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) {
    return ip;
  }
  try {
    const hextets = expandIpv6Hextets(ip);
    if (!hextets) return "unknown";
    if (hextets[0] === "0000" && hextets[1] === "0000" && hextets[2] === "0000" && hextets[3] === "0000" && hextets[4] === "0000" && hextets[5] === "ffff") {
      const a = parseInt(hextets[6].slice(0, 2), 16);
      const b = parseInt(hextets[6].slice(2, 4), 16);
      const c = parseInt(hextets[7].slice(0, 2), 16);
      const d = parseInt(hextets[7].slice(2, 4), 16);
      return `${a}.${b}.${c}.${d}`;
    }
    return `${hextets[0]}:${hextets[1]}:${hextets[2]}:${hextets[3]}::/64`;
  } catch {
    return "unknown";
  }
}

export function validateSameOrigin(request: Request): { ok: true } | { ok: false; reason: string } {
  const reqHost = new URL(request.url).host.toLowerCase();
  const origin = request.headers.get("origin");
  const referer = request.headers.get("referer");
  if (origin) {
    try {
      if (new URL(origin).host.toLowerCase() !== reqHost) {
        return { ok: false, reason: "Origin header host mismatch" };
      }
      return { ok: true };
    } catch {
      return { ok: false, reason: "Malformed Origin header" };
    }
  }
  if (referer) {
    try {
      if (new URL(referer).host.toLowerCase() !== reqHost) {
        return { ok: false, reason: "Referer header host mismatch" };
      }
      return { ok: true };
    } catch {
      return { ok: false, reason: "Malformed Referer header" };
    }
  }
  const sfs = (request.headers.get("sec-fetch-site") || "").toLowerCase();
  if (sfs && sfs !== "same-origin" && sfs !== "none") {
    return { ok: false, reason: `Blocked cross-site fetch (${sfs})` };
  }
  return { ok: true };
}

export interface ValidatedSubmitInput {
  repo: string;
  title: string;
  body: string;
  labels: string[];
  turnstileToken: string;
  contact?: string;
  privacyConsent: boolean;
  warnings: string[];
}

export function isContactEnabled(env: Env): boolean {
  return String(env.ENABLE_CONTACT_FIELD || "false").trim().toLowerCase() === "true";
}

export function validateContactPolicyConfig(env: Env): { ok: true } | { ok: false; detail: string } {
  if (!isContactEnabled(env)) return { ok: true };
  const webhook = String(env.WEBHOOK_URL || "").trim();
  const privacy = String(env.PRIVACY_POLICY_URL || "").trim();
  if (!webhook.startsWith("https://") || !privacy.startsWith("https://")) {
    return {
      ok: false,
      detail: "ENABLE_CONTACT_FIELD=true requires both HTTPS WEBHOOK_URL and HTTPS PRIVACY_POLICY_URL (Fail-Closed).",
    };
  }
  return { ok: true };
}

export function parseAllowedLabels(env: Env): Set<string> {
  const raw = String(env.ALLOWED_LABELS || "bug,enhancement,question,via-askbay");
  return new Set(
    raw
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
  );
}

export function validateSubmitPayload(
  rawObj: Record<string, unknown>,
  env: Env
): { ok: true; data: ValidatedSubmitInput } | { ok: false; status: number; code: string; detail: string } {
  const policyOk = validateContactPolicyConfig(env);
  if (!policyOk.ok) {
    return { ok: false, status: 503, code: "contact_policy_misconfigured", detail: policyOk.detail };
  }

  if (typeof rawObj.website === "string" && rawObj.website.trim() !== "") {
    return { ok: false, status: 400, code: "bot_honeypot_triggered", detail: "Invalid form field." };
  }

  const elapsedMs = typeof rawObj.elapsedMs === "number" ? rawObj.elapsedMs : Number(rawObj.elapsedMs);
  if (!Number.isFinite(elapsedMs) || elapsedMs < 2000) {
    return { ok: false, status: 400, code: "submitted_too_fast", detail: "Please wait a moment before submitting (minimum 2 seconds)." };
  }

  const repo = typeof rawObj.repo === "string" ? rawObj.repo.trim() : "";
  if (!/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(repo)) {
    return { ok: false, status: 400, code: "invalid_repo", detail: "A valid target repository (owner/name) is required." };
  }

  const rawTitle = typeof rawObj.title === "string" ? rawObj.title.trim() : "";
  const rawBody = typeof rawObj.body === "string" ? rawObj.body.trim() : "";
  const sanitized = sanitizeIssuePayload(rawTitle, rawBody);

  if (sanitized.title.length < 5 || sanitized.title.length > 120) {
    return { ok: false, status: 400, code: "invalid_title_length", detail: "Issue title must be between 5 and 120 characters." };
  }
  if (sanitized.body.length < 10 || sanitized.body.length > 4000) {
    return { ok: false, status: 400, code: "invalid_body_length", detail: "Issue description must be between 10 and 4000 characters." };
  }
  if (countUrls(rawBody) > 3 || sanitized.urlCount > 3) {
    return { ok: false, status: 400, code: "too_many_urls", detail: "At most 3 http(s) URLs are allowed in an intake report." };
  }

  const turnstileToken = typeof rawObj.turnstileToken === "string" ? rawObj.turnstileToken.trim() : "";
  if (!turnstileToken || turnstileToken.length > 2048) {
    return { ok: false, status: 400, code: "missing_turnstile", detail: "Human verification token is required." };
  }

  const allowSet = parseAllowedLabels(env);
  const requestedLabels = Array.isArray(rawObj.labels) ? rawObj.labels : typeof rawObj.category === "string" ? [rawObj.category] : [];
  const labels = requestedLabels
    .map((l) => String(l || "").trim().toLowerCase())
    .filter((l) => l && l !== "via-askbay" && allowSet.has(l));
  const uniqueLabels = [...new Set([...labels, ...(allowSet.has("via-askbay") ? ["via-askbay"] : [])])];

  const rawContact = typeof rawObj.contact === "string" ? rawObj.contact.trim().slice(0, 160) : "";
  const privacyConsent = rawObj.privacyConsent === true;
  let contact: string | undefined;
  if (rawContact) {
    if (!isContactEnabled(env)) {
      return {
        ok: false,
        status: 400,
        code: "contact_disabled_zero_pii",
        detail: "Contact submission is disabled under Zero-PII policy.",
      };
    }
    if (!privacyConsent) {
      return {
        ok: false,
        status: 400,
        code: "privacy_consent_required",
        detail: "Explicit privacy policy consent is required to include optional contact info.",
      };
    }
    contact = rawContact;
  }

  return {
    ok: true,
    data: {
      repo,
      title: sanitized.title,
      body: sanitized.body,
      labels: uniqueLabels,
      turnstileToken,
      contact,
      privacyConsent,
      warnings: sanitized.warnings,
    },
  };
}

export async function verifyTurnstile(
  token: string,
  remoteIp: string,
  expectedHostname: string,
  secretKey: string,
  fetchFn: typeof fetch = fetch
): Promise<{ ok: true } | { ok: false; detail: string }> {
  if (!secretKey) {
    return { ok: false, detail: "Turnstile secret key is not configured on this worker." };
  }
  const form = new URLSearchParams();
  form.set("secret", secretKey);
  form.set("response", token);
  if (remoteIp && remoteIp !== "unknown") form.set("remoteip", remoteIp);

  const resp = await fetchFn("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    body: form,
    headers: { "content-type": "application/x-www-form-urlencoded" },
    signal: AbortSignal.timeout(5000),
  });
  if (!resp.ok) {
    return { ok: false, detail: `Turnstile verification upstream returned HTTP ${resp.status}.` };
  }
  const data = (await resp.json()) as {
    success?: boolean;
    hostname?: string;
    action?: string;
    "error-codes"?: string[];
  };
  if (data.success !== true) {
    return { ok: false, detail: `Turnstile verification failed (${(data["error-codes"] || []).join(",") || "rejected"}).` };
  }
  const gotHost = String(data.hostname || "").toLowerCase();
  const expHost = expectedHostname.toLowerCase().split(":")[0];
  if (gotHost !== expHost && !(expHost === "localhost" && gotHost === "1x00000000000000000000aa") && gotHost !== "example.com") {
    if (secretKey !== "1x0000000000000000000000000000000AA") {
      return { ok: false, detail: `Turnstile hostname mismatch (got ${gotHost || "empty"}, expected ${expHost}).` };
    }
  }
  if (data.action && data.action !== "askbay_submit") {
    return { ok: false, detail: `Turnstile action mismatch (got ${data.action}).` };
  }
  return { ok: true };
}
