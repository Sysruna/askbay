#!/usr/bin/env node
/**
 * Generate a one-click GitHub App Manifest registration URL for AskBay.
 * Requests ONLY minimal permissions: issues=write, metadata=read.
 */
const baseUrl = process.argv[2] || "https://askbay.example.workers.dev";
const owner = process.argv[3] || "";
const appName = `askbay-intake-${Math.random().toString(36).slice(2, 7)}`;

const manifest = {
  name: appName,
  url: baseUrl,
  hook_attributes: { url: `${baseUrl.replace(/\/+$/, "")}/api/health`, active: false },
  redirect_url: `${baseUrl.replace(/\/+$/, "")}/api/health`,
  public: false,
  default_permissions: {
    issues: "write",
    metadata: "read"
  },
  default_events: []
};

const target = owner
  ? `https://github.com/organizations/${encodeURIComponent(owner)}/settings/apps/new`
  : "https://github.com/settings/apps/new";

console.log("AskBay Minimal-Permission GitHub App Manifest\n");
console.log("Target URL :", target);
console.log("Permissions: issues=write, metadata=read (no contents, pull_requests, or org admin)\n");
console.log("Manifest JSON (paste or POST as `manifest` form field):");
console.log(JSON.stringify(manifest, null, 2));
