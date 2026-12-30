import { describe, expect, it } from "vitest";
import { testWebhookSecret } from "./webhook-secret.js";
import {
  assertSafeWebhookUrl,
  dispatchIntakeWebhook,
  isForbiddenIp,
  signStandardWebhook,
  verifyStandardWebhook,
} from "../src/webhook.js";

describe("askbay Standard Webhooks 1.0 & dual-stack SSRF firewall", () => {
  it("blocks private/reserved IPv4, loopback, ULA fc00::/7, link-local fe80::/10, and mapped IPv6", () => {
    for (const ip of [
      "127.0.0.1",
      "10.0.0.5",
      "172.16.8.1",
      "192.168.1.10",
      "169.254.169.254",
      "100.64.0.1",
      "::1",
      "fd12:3456:789a::1",
      "fc00::1",
      "fe80::1",
      "::ffff:127.0.0.1",
    ]) {
      expect(isForbiddenIp(ip)).toBe(true);
    }
    expect(isForbiddenIp("93.184.216.34")).toBe(false);
    expect(isForbiddenIp("2606:4700:4700::1111")).toBe(false);
  });

  it("blocks DoH DNS rebinding to private A or AAAA records and rejects HTTP/3xx", async () => {
    await expect(assertSafeWebhookUrl("http://hooks.example.com/in")).rejects.toThrow(/HTTPS/);

    const evilDnsFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes("type=AAAA")) {
        return new Response(JSON.stringify({ Answer: [{ type: 28, data: "fd00::dead:beef" }] }), { status: 200 });
      }
      return new Response(JSON.stringify({ Answer: [{ type: 1, data: "93.184.216.34" }] }), { status: 200 });
    };
    await expect(assertSafeWebhookUrl("https://rebinding.example.test/hook", evilDnsFetch)).rejects.toThrow(/private\/reserved IP/);

    const redirectFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.startsWith("https://cloudflare-dns.com/")) {
        return new Response(JSON.stringify({ Answer: [] }), { status: 200 });
      }
      return new Response("", { status: 302, headers: { location: "http://169.254.169.254/" } });
    };
    const res = await dispatchIntakeWebhook(
      { WEBHOOK_URL: "https://hooks.example.com/intake", WEBHOOK_SECRET: testWebhookSecret("testsecretkey") },
      { ref_id: "123" },
      redirectFetch
    );
    expect(res.sent).toBe(false);
    expect(res.error).toContain("3xx");
  });

  it("signs and verifies Standard Webhooks 1.0 HMAC-SHA256 signatures", async () => {
    const secret = testWebhookSecret("sysruna-askbay-test-secret");
    const body = JSON.stringify({ event: "askbay.issue.submitted", ref_id: "abc" });
    const hdrs = await signStandardWebhook(secret, body, "msg_12345", 1798600000);
    expect(hdrs["webhook-signature"].startsWith("v1,")).toBe(true);
    expect(await verifyStandardWebhook(secret, hdrs, body)).toBe(true);
    expect(await verifyStandardWebhook(secret, hdrs, body + "tampered")).toBe(false);
  });
});
