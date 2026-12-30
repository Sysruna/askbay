import type { Env } from "./types.js";

function parseIpv4(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    val = (val << 8) | n;
  }
  return val >>> 0;
}

export function isPrivateOrReservedIpv4(ip: string): boolean {
  const n = parseIpv4(ip);
  if (n === null) return false;
  const first = (n >>> 24) & 0xff;
  const second = (n >>> 16) & 0xff;
  if (first === 0) return true;
  if (first === 10) return true;
  if (first === 100 && second >= 64 && second <= 127) return true;
  if (first === 127) return true;
  if (first === 169 && second === 254) return true;
  if (first === 172 && second >= 16 && second <= 31) return true;
  if (first === 192 && second === 168) return true;
  if (first === 192 && second === 0 && ((n >>> 8) & 0xff) === 0) return true;
  if (first === 192 && second === 0 && ((n >>> 8) & 0xff) === 2) return true;
  if (first === 198 && (second === 18 || second === 19)) return true;
  if (first >= 224) return true;
  return false;
}

export function isPrivateOrReservedIpv6(ipRaw: string): boolean {
  const clean = ipRaw.replace(/^\[|\]$/g, "").split("%")[0].trim().toLowerCase();
  if (!clean.includes(":")) return false;
  if (clean === "::" || clean === "::1") return true;

  const v4Match = clean.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (v4Match) return isPrivateOrReservedIpv4(v4Match[1]);

  const halves = clean.split("::");
  if (halves.length > 2) return true;
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves[1] ? halves[1].split(":").filter(Boolean) : [];
  if (left.length === 0) {
    return right.length <= 1 && (right[0] === "1" || right.length === 0);
  }
  const firstWord = parseInt(left[0], 16);
  if (Number.isNaN(firstWord)) return true;
  if ((firstWord & 0xfe00) === 0xfc00) return true;
  if ((firstWord & 0xffc0) === 0xfe80) return true;
  if ((firstWord & 0xff00) === 0xff00) return true;
  return false;
}

export function isForbiddenIp(ip: string): boolean {
  return isPrivateOrReservedIpv4(ip) || isPrivateOrReservedIpv6(ip);
}

export async function assertSafeWebhookUrl(rawUrl: string, fetchFn: typeof fetch = fetch): Promise<URL> {
  const url = new URL(rawUrl);
  if (url.protocol !== "https:") {
    throw new Error("Webhook URL must use HTTPS.");
  }
  if (url.username || url.password) {
    throw new Error("Webhook URL must not embed credentials.");
  }
  const host = url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".internal") || host.endsWith(".local")) {
    throw new Error(`Blocked internal webhook host: ${host}`);
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(":")) {
    if (isForbiddenIp(host)) {
      throw new Error(`Blocked private or reserved IP webhook target: ${host}`);
    }
    return url;
  }

  for (const qtype of ["A", "AAAA"]) {
    const dohResp = await fetchFn(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=${qtype}`,
      { headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(3000) }
    );
    if (!dohResp.ok) {
      throw new Error(`DoH resolution failed (${dohResp.status}) for webhook host ${host}.`);
    }
    const dnsData = (await dohResp.json()) as { Answer?: Array<{ type: number; data: string }> };
    for (const ans of dnsData.Answer || []) {
      if ((ans.type === 1 || ans.type === 28) && isForbiddenIp(ans.data)) {
        throw new Error(`Blocked DNS-resolved private/reserved IP (${ans.data}) for ${host}.`);
      }
    }
  }
  return url;
}

function decodeStandardWebhookSecret(secret: string): Uint8Array {
  const raw = secret.trim();
  if (raw.startsWith("whsec_")) {
    const b64 = raw.slice("whsec_".length);
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  return new TextEncoder().encode(raw);
}

export async function signStandardWebhook(
  secret: string,
  payloadJson: string,
  webhookId = `msg_${crypto.randomUUID()}`,
  timestampSec = Math.floor(Date.now() / 1000)
): Promise<Record<string, string>> {
  const keyBytes = decodeStandardWebhookSecret(secret);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const toSign = `${webhookId}.${timestampSec}.${payloadJson}`;
  const sigBuf = new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(toSign)));
  let bin = "";
  for (let i = 0; i < sigBuf.length; i++) bin += String.fromCharCode(sigBuf[i]);
  const b64Sig = btoa(bin);
  return {
    "webhook-id": webhookId,
    "webhook-timestamp": String(timestampSec),
    "webhook-signature": `v1,${b64Sig}`,
  };
}

export async function verifyStandardWebhook(
  secret: string,
  headers: Record<string, string>,
  payloadJson: string
): Promise<boolean> {
  const id = headers["webhook-id"] || headers["Webhook-Id"];
  const ts = Number(headers["webhook-timestamp"] || headers["Webhook-Timestamp"]);
  const sigHeader = headers["webhook-signature"] || headers["Webhook-Signature"];
  if (!id || !Number.isFinite(ts) || !sigHeader) return false;
  const expected = await signStandardWebhook(secret, payloadJson, id, ts);
  const expectedSig = expected["webhook-signature"];
  const parts = sigHeader.split(/\s+/);
  for (const part of parts) {
    if (part.length === expectedSig.length) {
      let diff = 0;
      for (let i = 0; i < part.length; i++) diff |= part.charCodeAt(i) ^ expectedSig.charCodeAt(i);
      if (diff === 0) return true;
    }
  }
  return false;
}

export async function dispatchIntakeWebhook(
  env: Env,
  eventPayload: Record<string, unknown>,
  fetchFn: typeof fetch = fetch
): Promise<{ sent: boolean; status?: number; error?: string }> {
  const rawUrl = String(env.WEBHOOK_URL || "").trim();
  if (!rawUrl) return { sent: false };
  const secret = String(env.WEBHOOK_SECRET || "").trim();
  if (!secret) {
    return { sent: false, error: "WEBHOOK_SECRET is required when WEBHOOK_URL is configured." };
  }

  try {
    const safeUrl = await assertSafeWebhookUrl(rawUrl, fetchFn);
    const body = JSON.stringify(eventPayload);
    const sigHeaders = await signStandardWebhook(secret, body);

    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const resp = await fetchFn(safeUrl.toString(), {
          method: "POST",
          redirect: "manual",
          headers: {
            "content-type": "application/json",
            ...sigHeaders,
          },
          body,
          signal: AbortSignal.timeout(5000),
        });
        if (resp.status >= 300 && resp.status < 400) {
          return { sent: false, status: resp.status, error: "Blocked 3xx webhook redirect" };
        }
        if (resp.ok) return { sent: true, status: resp.status };
        if (resp.status < 500 || attempt === 1) {
          return { sent: false, status: resp.status, error: `Webhook returned HTTP ${resp.status}` };
        }
      } catch (err) {
        if (attempt === 1) {
          return { sent: false, error: err instanceof Error ? err.message : String(err) };
        }
      }
      await new Promise((r) => setTimeout(r, 150 + Math.floor(Math.random() * 150)));
    }
    return { sent: false };
  } catch (err) {
    return { sent: false, error: err instanceof Error ? err.message : String(err) };
  }
}
