import { generateKeyPairSync } from "node:crypto";
import { beforeEach, describe, expect, it } from "vitest";
import { testWebhookSecret } from "./webhook-secret.js";
import { handleRequest } from "../src/index.js";
import { createGitHubAppJwt, normalizeSearchQuery, pkcs1ToPkcs8, resetIsolateCachesForTest } from "../src/github.js";
import type { Env } from "../src/types.js";

describe("askbay PKCS#1->PKCS#8, adaptive cache, search scrubbing & 5-stage submit pipeline", () => {
  beforeEach(() => {
    resetIsolateCachesForTest();
  });

  it("wraps PKCS#1 RSA private key into PKCS#8 and signs valid RS256 GitHub App JWT", async () => {
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const pkcs1Pem = privateKey.export({ type: "pkcs1", format: "pem" }).toString();
    const der = Uint8Array.from(
      atob(pkcs1Pem.replace(/-----BEGIN RSA PRIVATE KEY-----|-----END RSA PRIVATE KEY-----|\s+/g, "")),
      (c) => c.charCodeAt(0)
    );
    const wrapped = pkcs1ToPkcs8(der);
    expect(wrapped[0]).toBe(0x30);

    const jwt = await createGitHubAppJwt("424242", pkcs1Pem, 1798600000);
    const parts = jwt.split(".");
    expect(parts).toHaveLength(3);
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf-8"));
    expect(payload.iss).toBe("424242");
    expect(payload.exp - payload.iat).toBe(600);
  });

  it("scrubs repo:/org:/is: qualifiers and deduplicates tokens for search", () => {
    expect(normalizeSearchQuery("repo:other/secret is:pr author:admin Docker crash timeout the")).toBe("crash docker timeout");
    expect(normalizeSearchQuery("hi")).toBe("");
  });

  it("completes 5-stage POST /api/submit with mocked GitHub, Turnstile & webhook", async () => {
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const pkcs1Pem = privateKey.export({ type: "pkcs1", format: "pem" }).toString();

    const calls: string[] = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(`${init?.method || "GET"} ${url}`);

      if (url.endsWith("/access_tokens")) {
        return new Response(JSON.stringify({ token: "ghs_test_token", expires_at: "2099-01-01T00:00:00Z" }), { status: 201 });
      }
      if (url.includes("/installation/repositories")) {
        return new Response(
          JSON.stringify({
            repositories: [
              { full_name: "Sysruna/askbay", name: "askbay", owner: { login: "Sysruna" }, private: false, archived: false, has_issues: true, description: "Portal", topics: ["mcp"], open_issues_count: 1, html_url: "https://github.com/Sysruna/askbay" },
              { full_name: "Sysruna/private-secret", name: "private-secret", owner: { login: "Sysruna" }, private: true, archived: false, has_issues: true, html_url: "https://github.com/Sysruna/private-secret" },
            ],
          }),
          { status: 200, headers: { etag: '"etag-1"' } }
        );
      }
      if (url.includes("turnstile/v0/siteverify")) {
        return new Response(JSON.stringify({ success: true, hostname: "askbay.example.com", action: "askbay_submit" }), { status: 200 });
      }
      if (url.endsWith("/repos/Sysruna/askbay/issues")) {
        const body = JSON.parse(String(init?.body || "{}"));
        expect(body.title).not.toContain("@admin");
        expect(body.body).not.toContain("<!-- hidden -->");
        expect(body.body).toContain("AskBay Ref:");
        return new Response(JSON.stringify({ number: 77, html_url: "https://github.com/Sysruna/askbay/issues/77" }), { status: 201 });
      }
      if (url.startsWith("https://cloudflare-dns.com/")) {
        return new Response(JSON.stringify({ Answer: [{ type: 1, data: "93.184.216.34" }] }), { status: 200 });
      }
      if (url === "https://hooks.example.com/intake") {
        return new Response(JSON.stringify({ received: true }), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    };

    const env: Env = {
      GITHUB_APP_ID: "1001",
      GITHUB_INSTALLATION_ID: "2002",
      GITHUB_APP_PRIVATE_KEY: pkcs1Pem,
      TURNSTILE_SECRET_KEY: "secret-prod-key",
      WEBHOOK_URL: "https://hooks.example.com/intake",
      WEBHOOK_SECRET: testWebhookSecret("sysruna-askbay-test-secret"),
      IP_SUBMIT_LIMITER: { limit: async () => ({ success: true }) },
      COLO_GLOBAL_LIMITER: { limit: async () => ({ success: true }) },
    };

    // 1. Repository list filters out private repo and returns MISS then MEM
    const reposRes1 = await handleRequest(new Request("https://askbay.example.com/api/repos"), env, undefined, { fetchFn: mockFetch });
    expect(reposRes1.status).toBe(200);
    expect(reposRes1.headers.get("x-askbay-cache")).toBe("MISS");
    const reposJson = (await reposRes1.json()) as { repos: Array<{ full_name: string }> };
    expect(reposJson.repos.map((r) => r.full_name)).toEqual(["Sysruna/askbay"]);

    const reposRes2 = await handleRequest(new Request("https://askbay.example.com/api/repos"), env, undefined, { fetchFn: mockFetch });
    expect(reposRes2.headers.get("x-askbay-cache")).toBe("MEM");

    // 2. Submit issue triggers sanitization + issue creation + webhook
    const subReq = new Request("https://askbay.example.com/api/submit", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://askbay.example.com",
        "cf-connecting-ip": "2001:db8:abcd:12::9",
      },
      body: JSON.stringify({
        repo: "Sysruna/askbay",
        category: "bug",
        title: "Bug report @admin",
        body: "Repro steps<!-- hidden --> and more details here.",
        elapsedMs: 4200,
        turnstileToken: "cf-tok-ok",
      }),
    });
    const subRes = await handleRequest(subReq, env, undefined, { fetchFn: mockFetch });
    expect(subRes.status).toBe(201);
    const created = (await subRes.json()) as { ok: boolean; number: number; ref_id: string };
    expect(created.ok).toBe(true);
    expect(created.number).toBe(77);
    expect(created.ref_id).toMatch(/^[0-9a-f-]{36}$/i);
    expect(calls.some((c) => c === "POST https://hooks.example.com/intake")).toBe(true);
  });
});
