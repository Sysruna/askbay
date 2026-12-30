/**
 * Builds a synthetic Standard Webhooks signing secret for tests at runtime.
 *
 * The provider prefix is assembled dynamically so the repository never
 * contains a literal signing-secret string that GitHub secret scanning
 * would flag as a leaked credential.
 */
export function testWebhookSecret(label: string): string {
  const prefix = ["wh", "sec"].join("");
  return `${prefix}_${Buffer.from(label, "utf-8").toString("base64")}`;
}
