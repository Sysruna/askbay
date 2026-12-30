import type { SanitizeResult } from "./types.js";

const BIDI_AND_CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200E\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;
const HTML_COMMENT_RE = /<!--[\s\S]*?-->/g;
const MARKDOWN_IMAGE_RE = /!\[([^\]]*)\]\(((?:[^()\s]+|\([^()\s]*\))+)(?:\s+"([^"]*)")?\)/g;
const MARKDOWN_LINK_RE = /\[([^\]]*)\]\(((?:[^()\s]+|\([^()\s]*\))+)(?:\s+"([^"]*)")?\)/g;
const AUTOLINK_OR_BARE_SCHEME_RE = /(?:j[\s\u0000-\u001F]*a[\s\u0000-\u001F]*v[\s\u0000-\u001F]*a[\s\u0000-\u001F]*s[\s\u0000-\u001F]*c[\s\u0000-\u001F]*r[\s\u0000-\u001F]*i[\s\u0000-\u001F]*p[\s\u0000-\u001F]*t|v[\s\u0000-\u001F]*b[\s\u0000-\u001F]*s[\s\u0000-\u001F]*c[\s\u0000-\u001F]*r[\s\u0000-\u001F]*i[\s\u0000-\u001F]*p[\s\u0000-\u001F]*t|d[\s\u0000-\u001F]*a[\s\u0000-\u001F]*t[\s\u0000-\u001F]*a|file|blob)[\s\u0000-\u001F]*:/gi;
const STATE_CMD_RE = /\b(duplicate\s+of|fixes|fixed|fix|closes|closed|close|resolves|resolved|resolve)\b/gi;

/** Strip Bidi overrides, zero-width spoofing marks, and unsafe C0 control bytes (preserving \n, \r, \t). */
export function stripUnsafeControls(input: string): string {
  return String(input || "").replace(BIDI_AND_CONTROL_RE, "");
}

/** Validate URI after removing control/whitespace obfuscation; allow only http:// or https://. */
export function sanitizeExternalUrl(rawUrl: string): string | null {
  const cleaned = String(rawUrl || "").replace(/[\s\u0000-\u001F\u007F]+/g, "").trim();
  if (!cleaned) return null;
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

/** Count http(s) URLs in raw or sanitized user text to cap spam link stuffing. */
export function countUrls(text: string): number {
  const matches = String(text || "").match(/https?:\/\/[^\s<>()\]]+/gi);
  return matches ? matches.length : 0;
}

/** Build a fenced Markdown block whose backtick fence exceeds any internal backtick run. */
export function buildSafeCodeBlock(content: string, lang = "text"): string {
  const clean = stripUnsafeControls(content);
  const runs = clean.match(/`+/g) || [];
  const maxRun = runs.reduce((m, r) => Math.max(m, r.length), 2);
  const fence = "`".repeat(maxRun + 1);
  return `${fence}${lang}\n${clean}\n${fence}`;
}

/** Neutralize mentions, auto-link triggers, and keyword state transitions in prose lines. */
function neutralizeGitHubTriggers(text: string, warnings: Set<string>): string {
  let out = text;

  const beforeMention = out;
  out = out.replace(/(^|[\s(\[{"'`>])@([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?(?:\/[a-zA-Z0-9._-]+)?)/g, "$1@​$2");
  if (out !== beforeMention) warnings.add("mentions_neutralized");

  const beforeIssueRef = out;
  out = out.replace(/\b([a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+)#(\d+)\b/g, "$1#​$2");
  out = out.replace(/\bGH-(\d+)\b/gi, "GH​-$1");
  out = out.replace(/(^|[\s(\[{"'])#(\d{1,8})\b/g, "$1#​$2");
  if (out !== beforeIssueRef) warnings.add("issue_refs_neutralized");

  const beforeState = out;
  out = out.replace(STATE_CMD_RE, (m) => `\`${m}\``);
  if (out !== beforeState) warnings.add("state_keywords_escaped");

  return out;
}

/**
 * 6-rule AskBay Markdown & AI-Agent Sanitizer:
 * 1. Neutralize @user / @org/team mentions
 * 2. Break #123 / GH-123 / owner/repo#123 auto-links and escape closing keywords
 * 3. Block external Markdown images ![alt](url) -> [Image link: alt](url) (CamoLeak mitigation)
 * 4. Remove HTML comments <!-- ... --> (AI coding agent prompt injection defense) & escape raw < / >
 * 5. Strip Unicode Bidi controls and prevent code-fence escape
 * 6. Enforce http(s):// URI whitelist on links & block obfuscated dangerous schemes
 */
export function sanitizeIssuePayload(rawTitle: string, rawBody: string): SanitizeResult {
  const warnings = new Set<string>();

  let title = stripUnsafeControls(rawTitle).replace(/[\r\n]+/g, " ").replace(/\s+/g, " ").trim();
  title = title.replace(HTML_COMMENT_RE, "").replace(/[<>]/g, (c) => (c === "<" ? "&lt;" : "&gt;"));
  title = title.replace(AUTOLINK_OR_BARE_SCHEME_RE, "[blocked-scheme]:");
  title = neutralizeGitHubTriggers(title, warnings);

  let body = stripUnsafeControls(rawBody).replace(/\r\n?/g, "\n");
  if (body !== rawBody.replace(/\r\n?/g, "\n")) warnings.add("controls_stripped");

  const beforeComments = body;
  body = body.replace(HTML_COMMENT_RE, "");
  if (body !== beforeComments) warnings.add("html_comments_removed");

  body = body.replace(MARKDOWN_IMAGE_RE, (_m, alt: string, url: string) => {
    warnings.add("external_images_blocked");
    const safeUrl = sanitizeExternalUrl(url);
    const label = String(alt || "image").trim() || "image";
    return safeUrl ? `[Image link: ${label}](${safeUrl})` : `[Blocked image: ${label}]`;
  });

  body = body.replace(MARKDOWN_LINK_RE, (_m, label: string, url: string) => {
    const safeUrl = sanitizeExternalUrl(url);
    if (!safeUrl) {
      warnings.add("unsafe_scheme_blocked");
      return `[Blocked unsafe link: ${String(label || "").trim() || "link"}]`;
    }
    return `[${label}](${safeUrl})`;
  });

  const beforeScheme = body;
  body = body.replace(AUTOLINK_OR_BARE_SCHEME_RE, "[blocked-scheme]:");
  if (body !== beforeScheme) warnings.add("unsafe_scheme_blocked");

  const beforeHtml = body;
  body = body.replace(/</g, "&lt;").replace(/>/g, "&gt;");
  if (body !== beforeHtml) warnings.add("html_escaped");

  const segments = body.split(/(```[^\n]*\n[\s\S]*?```)/g);
  const rebuilt = segments
    .map((seg, idx) => {
      if (idx % 2 === 1 && seg.startsWith("```")) {
        const firstNl = seg.indexOf("\n");
        const lang = seg.slice(3, firstNl).replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 24);
        const inner = seg.slice(firstNl + 1, -3);
        return buildSafeCodeBlock(neutralizeGitHubTriggers(inner, warnings), lang);
      }
      const unescapedFence = seg.replace(/```/g, "`​`​`");
      return neutralizeGitHubTriggers(unescapedFence, warnings);
    })
    .join("");

  const urlCount = countUrls(rebuilt);
  return {
    title,
    body: rebuilt.trim(),
    urlCount,
    warnings: [...warnings],
  };
}
