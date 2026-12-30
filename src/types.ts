export interface RateLimiterBinding {
  limit(opts: { key: string }): Promise<{ success: boolean }>;
}

export interface AssetsBinding {
  fetch(request: Request): Promise<Response>;
}

export interface Env {
  ASSETS?: AssetsBinding;
  IP_SUBMIT_LIMITER?: RateLimiterBinding;
  COLO_GLOBAL_LIMITER?: RateLimiterBinding;
  GITHUB_APP_ID?: string;
  GITHUB_INSTALLATION_ID?: string;
  GITHUB_APP_PRIVATE_KEY?: string;
  GITHUB_OWNER?: string;
  REPO_POLICY?: "installed" | "allowlist" | "denylist" | string;
  ALLOWLIST_REPOS?: string;
  DENYLIST_REPOS?: string;
  TOPIC_FILTER?: string;
  EXCLUDE_TOPIC?: string;
  TRIAGE_REPO?: string;
  ALLOWED_LABELS?: string;
  ENABLE_CONTACT_FIELD?: string;
  PRIVACY_POLICY_URL?: string;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  WEBHOOK_URL?: string;
  WEBHOOK_SECRET?: string;
}

export interface RepoSummary {
  full_name: string;
  owner: string;
  name: string;
  description: string | null;
  topics: string[];
  open_issues_count: number;
  html_url: string;
}

export interface IssueSearchHit {
  number: number;
  title: string;
  state: string;
  html_url: string;
  created_at: string;
  labels: string[];
}

export interface SanitizeResult {
  title: string;
  body: string;
  urlCount: number;
  warnings: string[];
}
