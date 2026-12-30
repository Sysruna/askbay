import { describe, expect, it } from "vitest";
import { normalizeRateLimitIp, validateSubmitPayload } from "../src/security.js";

describe("askbay security, IPv6 /64 normalization & Zero-PII Fail-Closed policy", () => {
  it("normalizes IPv6 addresses to /64 prefixes to defeat SLAAC rotation", () => {
    expect(normalizeRateLimitIp("2001:db8:abcd:12::1")).toBe("2001:0db8:abcd:0012::/64");
    expect(normalizeRateLimitIp("2001:db8:abcd:12:ff::9999")).toBe("2001:0db8:abcd:0012::/64");
    expect(normalizeRateLimitIp("::ffff:203.0.113.5")).toBe("203.0.113.5");
    expect(normalizeRateLimitIp("198.51.100.42")).toBe("198.51.100.42");
  });

  it("rejects contact info when ENABLE_CONTACT_FIELD=false (Zero-PII)", () => {
    const res = validateSubmitPayload(
      {
        repo: "Sysruna/askbay",
        title: "Valid issue title",
        body: "Reproducible steps described clearly here.",
        elapsedMs: 3000,
        turnstileToken: "tok",
        contact: "user@example.com",
        privacyConsent: true,
      },
      { ENABLE_CONTACT_FIELD: "false" }
    );
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe("contact_disabled_zero_pii");
  });

  it("fails closed if ENABLE_CONTACT_FIELD=true without HTTPS webhook and privacy policy URL", () => {
    const res = validateSubmitPayload(
      {
        repo: "Sysruna/askbay",
        title: "Valid issue title",
        body: "Reproducible steps described clearly here.",
        elapsedMs: 3000,
        turnstileToken: "tok",
      },
      { ENABLE_CONTACT_FIELD: "true", WEBHOOK_URL: "http://insecure.test" }
    );
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.status).toBe(503);
  });

  it("enforces honeypot, elapsed time, and max 3 URL limits", () => {
    const hp = validateSubmitPayload(
      { repo: "Sysruna/askbay", title: "Hello world", body: "Valid details here", elapsedMs: 5000, website: "http://spam", turnstileToken: "t" },
      {}
    );
    expect(hp.ok).toBe(false);

    const fast = validateSubmitPayload(
      { repo: "Sysruna/askbay", title: "Hello world", body: "Valid details here", elapsedMs: 500, turnstileToken: "t" },
      {}
    );
    expect(fast.ok).toBe(false);

    const tooManyUrls = validateSubmitPayload(
      {
        repo: "Sysruna/askbay",
        title: "Hello world",
        body: "See https://a.test https://b.test https://c.test https://d.test for details.",
        elapsedMs: 3500,
        turnstileToken: "t",
      },
      {}
    );
    expect(tooManyUrls.ok).toBe(false);
    if (!tooManyUrls.ok) expect(tooManyUrls.code).toBe("too_many_urls");
  });
});
