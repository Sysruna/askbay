import type { Env, IssueSearchHit, RepoSummary } from "./types.js";

const GITHUB_API = "https://api.github.com";
const USER_AGENT = "sysruna-askbay/0.1.0 (+https://github.com/Sysruna/askbay)";

let cachedKeyPem = "";
let cachedCryptoKey: CryptoKey | null = null;
let cachedInstToken: { id: string; token: string; expiresAtMs: number } | null = null;

interface CacheEntry<T> {
  value: T;
  etag?: string;
  expiresAtMs: number;
}

const repoListCache = new Map<string, CacheEntry<RepoSummary[]>>();
const searchCache = new Map<string, CacheEntry<IssueSearchHit[]>>();

export function resetIsolateCachesForTest(): void {
  cachedKeyPem = "";
  cachedCryptoKey = null;
  cachedInstToken = null;
  repoListCache.clear();
  searchCache.clear();
}

function encodeDerLength(len: number): Uint8Array {
  if (len < 128) return Uint8Array.of(len);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((acc, a) => acc + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function wrapAsn1(tag: number, content: Uint8Array): Uint8Array {
  const len = encodeDerLength(content.length);
  return concatBytes(Uint8Array.of(tag), len, content);
}

export function pkcs1ToPkcs8(pkcs1Der: Uint8Array): Uint8Array {
  const rsaAlgId = Uint8Array.of(
    0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    0x05, 0x00
  );
  const versionZero = Uint8Array.of(0x02, 0x01, 0x00);
  const privateKeyOctet = wrapAsn1(0x04, pkcs1Der);
  return wrapAsn1(0x30, concatBytes(versionZero, rsaAlgId, privateKeyOctet));
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export async function importGitHubAppPrivateKey(pemRaw: string): Promise<CryptoKey> {
  const pem = pemRaw.replace(/\\n/g, "\n").trim();
  if (cachedCryptoKey && cachedKeyPem === pem) return cachedCryptoKey;

  const isPkcs1 = /-----BEGIN RSA PRIVATE KEY-----/.test(pem);
  const isPkcs8 = /-----BEGIN PRIVATE KEY-----/.test(pem);
  if (!isPkcs1 && !isPkcs8) {
    throw new Error("Unsupported PEM format: expected RSA PRIVATE KEY (PKCS#1) or PRIVATE KEY (PKCS#8).");
  }
  const b64 = pem
    .replace(/-----BEGIN (?:RSA )?PRIVATE KEY-----/g, "")
    .replace(/-----END (?:RSA )?PRIVATE KEY-----/g, "")
    .replace(/\s+/g, "");
  const der = base64ToBytes(b64);
  const pkcs8 = isPkcs1 ? pkcs1ToPkcs8(der) : der;
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  cachedKeyPem = pem;
  cachedCryptoKey = key;
  return key;
}

export async function createGitHubAppJwt(appId: string, pem: string, nowSec = Math.floor(Date.now() / 1000)): Promise<string> {
  const key = await importGitHubAppPrivateKey(pem);
  const header = bytesToBase64Url(new TextEncoder().encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const payload = bytesToBase64Url(
    new TextEncoder().encode(JSON.stringify({ iat: nowSec - 60, exp: nowSec + 540, iss: appId }))
  );
  const signingInput = `${header}.${payload}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(signingInput))
  );
  return `${signingInput}.${bytesToBase64Url(sig)}`;
}

async function getInstallationToken(env: Env, fetchFn: typeof fetch = fetch): Promise<string> {
  const appId = String(env.GITHUB_APP_ID || "").trim();
  const instId = String(env.GITHUB_INSTALLATION_ID || "").trim();
  const pem = String(env.GITHUB_APP_PRIVATE_KEY || "").trim();
  if (!appId || !instId || !pem) {
    throw new Error("GitHub App credentials (GITHUB_APP_ID, GITHUB_INSTALLATION_ID, GITHUB_APP_PRIVATE_KEY) are missing.");
  }

  const now = Date.now();
  if (cachedInstToken && cachedInstToken.id === instId && cachedInstToken.expiresAtMs - now > 5 * 60_000) {
    return cachedInstToken.token;
  }

  const jwt = await createGitHubAppJwt(appId, pem);
  const resp = await fetchFn(`${GITHUB_API}/app/installations/${encodeURIComponent(instId)}/access_tokens`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${jwt}`,
      accept: "application/vnd.github+json",
      "user-agent": USER_AGENT,
      "x-github-api-version": "2022-11-28",
    },
    signal: AbortSignal.timeout(8000),
  });
  if (!resp.ok) {
    throw new Error(`GitHub access_tokens failed (${resp.status})`);
  }
  const data = (await resp.json()) as { token: string; expires_at?: string };
  const expMs = data.expires_at ? Date.parse(data.expires_at) : now + 55 * 60_000;
  cachedInstToken = { id: instId, token: data.token, expiresAtMs: expMs };
  return data.token;
}

function splitCsv(raw: string | undefined): Set<string> {
  return new Set(
    String(raw || "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
  );
}

function isCustomDomainHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return Boolean(h) && !h.endsWith(".workers.dev") && h !== "localhost" && h !== "127.0.0.1";
}

function getEdgeCache(): Cache | null {
  try {
    const c = (globalThis as unknown as { caches?: { default?: Cache } }).caches?.default;
    return c || null;
  } catch {
    return null;
  }
}

export async function listAllowedRepos(
  env: Env,
  requestUrl: string,
  fetchFn: typeof fetch = fetch
): Promise<{ repos: RepoSummary[]; cacheHeader: "HIT" | "MISS" | "MEM" }> {
  const host = new URL(requestUrl).hostname;
  const cacheKey = `${env.GITHUB_INSTALLATION_ID || "default"}:${env.GITHUB_OWNER || "*"}:${env.REPO_POLICY || "installed"}`;
  const now = Date.now();
  const mem = repoListCache.get(cacheKey);

  if (mem && mem.expiresAtMs > now) {
    return { repos: mem.value, cacheHeader: "MEM" };
  }

  const edgeCache = isCustomDomainHost(host) ? getEdgeCache() : null;
  const edgeReq = new Request(`https://askbay-edge-cache.invalid/repos/${encodeURIComponent(cacheKey)}`);
  if (edgeCache) {
    const hit = await edgeCache.match(edgeReq);
    if (hit) {
      const repos = (await hit.json()) as RepoSummary[];
      repoListCache.set(cacheKey, { value: repos, etag: hit.headers.get("etag") || undefined, expiresAtMs: now + 300_000 });
      return { repos, cacheHeader: "HIT" };
    }
  }

  const token = await getInstallationToken(env, fetchFn);
  const headers: Record<string, string> = {
    authorization: `Bearer ${token}`,
    accept: "application/vnd.github+json",
    "user-agent": USER_AGENT,
    "x-github-api-version": "2022-11-28",
  };
  if (mem?.etag) headers["if-none-match"] = mem.etag;

  const resp = await fetchFn(`${GITHUB_API}/installation/repositories?per_page=100`, {
    headers,
    signal: AbortSignal.timeout(8000),
  });

  if (resp.status === 304 && mem) {
    mem.expiresAtMs = now + 300_000;
    return { repos: mem.value, cacheHeader: "HIT" };
  }
  if (!resp.ok) {
    throw new GitHubUpstreamError(resp.status, resp.headers.get("retry-after") || resp.headers.get("x-ratelimit-reset"));
  }

  const body = (await resp.json()) as {
    repositories?: Array<{
      full_name: string;
      name: string;
      private: boolean;
      archived: boolean;
      has_issues: boolean;
      description: string | null;
      topics?: string[];
      open_issues_count?: number;
      html_url: string;
      owner?: { login?: string };
    }>;
  };

  const ownerFilter = String(env.GITHUB_OWNER || "").trim().toLowerCase();
  const policy = String(env.REPO_POLICY || "installed").trim().toLowerCase();
  const allowSet = splitCsv(env.ALLOWLIST_REPOS);
  const denySet = splitCsv(env.DENYLIST_REPOS);
  const reqTopics = splitCsv(env.TOPIC_FILTER);
  const excTopics = splitCsv(env.EXCLUDE_TOPIC);

  const repos: RepoSummary[] = [];
  for (const r of body.repositories || []) {
    if (r.private === true || r.archived === true || r.has_issues !== true) continue;
    const ownerLogin = String(r.owner?.login || r.full_name.split("/")[0] || "").toLowerCase();
    if (ownerFilter && ownerLogin !== ownerFilter) continue;

    const fullLower = r.full_name.toLowerCase();
    const topics = (r.topics || []).map((t) => t.toLowerCase());
    if (policy === "allowlist" && !allowSet.has(fullLower)) continue;
    if (policy === "denylist" && denySet.has(fullLower)) continue;
    if (reqTopics.size > 0 && !topics.some((t) => reqTopics.has(t))) continue;
    if (excTopics.size > 0 && topics.some((t) => excTopics.has(t))) continue;

    repos.push({
      full_name: r.full_name,
      owner: r.owner?.login || r.full_name.split("/")[0],
      name: r.name,
      description: r.description,
      topics: r.topics || [],
      open_issues_count: r.open_issues_count || 0,
      html_url: r.html_url,
    });
  }

  repos.sort((a, b) => a.full_name.localeCompare(b.full_name));
  const etag = resp.headers.get("etag") || undefined;
  repoListCache.set(cacheKey, { value: repos, etag, expiresAtMs: now + 300_000 });

  if (edgeCache) {
    await edgeCache.put(
      edgeReq,
      new Response(JSON.stringify(repos), {
        headers: {
          "content-type": "application/json",
          "cache-control": "public, max-age=300",
          ...(etag ? { etag } : {}),
        },
      })
    );
  }

  return { repos, cacheHeader: "MISS" };
}

const STOPWORDS = new Set(["a", "an", "the", "is", "are", "in", "on", "at", "to", "for", "of", "with"]);

export function normalizeSearchQuery(rawQuery: string): string {
  let q = String(rawQuery || "").trim();
  q = q.replace(/\b(?:repo|org|user|is|author|assignee|mentions|involves|label|in):[^\s]+/gi, " ");
  let boolCount = 0;
  q = q.replace(/\b(?:AND|OR|NOT)\b/g, (op) => (++boolCount <= 5 ? op : ""));
  const tokens = q
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s._-]+/gu, " ")
    .split(/\s+/)
    .filter((t) => t.length >= 2 && !STOPWORDS.has(t));
  const uniqueSorted = [...new Set(tokens)].sort().slice(0, 8);
  const joined = uniqueSorted.join(" ").slice(0, 120).trim();
  return joined.length >= 4 ? joined : "";
}

export async function searchRepoIssues(
  env: Env,
  repoFullName: string,
  rawQuery: string,
  requestUrl: string,
  fetchFn: typeof fetch = fetch
): Promise<{ items: IssueSearchHit[]; cacheHeader: "HIT" | "MISS" | "MEM"; normalizedQuery: string }> {
  const norm = normalizeSearchQuery(rawQuery);
  if (!norm) {
    return { items: [], cacheHeader: "MEM", normalizedQuery: "" };
  }

  const key = `${repoFullName.toLowerCase()}::${norm}`;
  const now = Date.now();
  const mem = searchCache.get(key);
  if (mem && mem.expiresAtMs > now) {
    return { items: mem.value, cacheHeader: "MEM", normalizedQuery: norm };
  }

  const host = new URL(requestUrl).hostname;
  const edgeCache = isCustomDomainHost(host) ? getEdgeCache() : null;
  const edgeReq = new Request(`https://askbay-edge-cache.invalid/search/${encodeURIComponent(key)}`);
  if (edgeCache) {
    const hit = await edgeCache.match(edgeReq);
    if (hit) {
      const items = (await hit.json()) as IssueSearchHit[];
      searchCache.set(key, { value: items, etag: hit.headers.get("etag") || undefined, expiresAtMs: now + 60_000 });
      return { items, cacheHeader: "HIT", normalizedQuery: norm };
    }
  }

  const token = await getInstallationToken(env, fetchFn);
  const ghQuery = `repo:${repoFullName} is:issue ${norm}`;
  const headers: Record<string, string> = {
    authorization: `Bearer ${token}`,
    accept: "application/vnd.github+json",
    "user-agent": USER_AGENT,
    "x-github-api-version": "2022-11-28",
  };
  if (mem?.etag) headers["if-none-match"] = mem.etag;

  const resp = await fetchFn(
    `${GITHUB_API}/search/issues?q=${encodeURIComponent(ghQuery)}&per_page=5&sort=updated&order=desc`,
    { headers, signal: AbortSignal.timeout(8000) }
  );

  if (resp.status === 304 && mem) {
    mem.expiresAtMs = now + 60_000;
    return { items: mem.value, cacheHeader: "HIT", normalizedQuery: norm };
  }
  if (!resp.ok) {
    throw new GitHubUpstreamError(resp.status, resp.headers.get("retry-after") || resp.headers.get("x-ratelimit-reset"));
  }

  const data = (await resp.json()) as {
    items?: Array<{
      number: number;
      title: string;
      state: string;
      html_url: string;
      created_at: string;
      labels?: Array<{ name?: string }>;
    }>;
  };
  const items: IssueSearchHit[] = (data.items || []).map((it) => ({
    number: it.number,
    title: it.title,
    state: it.state,
    html_url: it.html_url,
    created_at: it.created_at,
    labels: (it.labels || []).map((l) => String(l.name || "")).filter(Boolean),
  }));

  const etag = resp.headers.get("etag") || undefined;
  searchCache.set(key, { value: items, etag, expiresAtMs: now + 60_000 });
  if (edgeCache) {
    await edgeCache.put(
      edgeReq,
      new Response(JSON.stringify(items), {
        headers: {
          "content-type": "application/json",
          "cache-control": "public, max-age=60",
          ...(etag ? { etag } : {}),
        },
      })
    );
  }
  return { items, cacheHeader: "MISS", normalizedQuery: norm };
}

export class GitHubUpstreamError extends Error {
  status: number;
  retryAfterSec?: number;
  constructor(status: number, resetHeader: string | null) {
    super(`GitHub API error ${status}`);
    this.status = status;
    if (resetHeader) {
      const n = Number(resetHeader);
      if (Number.isFinite(n)) {
        this.retryAfterSec = n > 1_000_000_000 ? Math.max(1, Math.ceil(n - Date.now() / 1000)) : Math.max(1, Math.ceil(n));
      }
    }
  }
}

export async function createIntakeIssue(
  env: Env,
  params: {
    targetRepo: string;
    title: string;
    body: string;
    labels: string[];
    refId: string;
  },
  fetchFn: typeof fetch = fetch
): Promise<{ number: number; html_url: string; destinationRepo: string }> {
  const token = await getInstallationToken(env, fetchFn);
  const triageRepo = String(env.TRIAGE_REPO || "").trim();
  const destinationRepo = /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(triageRepo) ? triageRepo : params.targetRepo;
  const [owner, repo] = destinationRepo.split("/");

  const headerLine =
    destinationRepo !== params.targetRepo ? `> **Target Repository:** \`${params.targetRepo}\`\n\n` : "";
  const footerLine = `\n\n---\n*AskBay Ref:* \`${params.refId}\` *(Zero-PII public intake)*`;
  const finalBody = `${headerLine}${params.body}${footerLine}`;

  const resp = await fetchFn(`${GITHUB_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      accept: "application/vnd.github+json",
      "content-type": "application/json",
      "user-agent": USER_AGENT,
      "x-github-api-version": "2022-11-28",
    },
    body: JSON.stringify({
      title: params.title,
      body: finalBody,
      labels: params.labels,
    }),
    signal: AbortSignal.timeout(8000),
  });

  if (!resp.ok) {
    throw new GitHubUpstreamError(resp.status, resp.headers.get("retry-after") || resp.headers.get("x-ratelimit-reset"));
  }
  const created = (await resp.json()) as { number: number; html_url: string };
  return {
    number: created.number,
    html_url: created.html_url,
    destinationRepo,
  };
}
