import { request, type ApprovalRequest } from "./api";

/**
 * Exception requests and the corporate-domain setting.
 *
 * A person stopped by a policy in the browser can ask for an exception from
 * the prompt: a reason and an hour, a day or a week. The request lands in
 * the same queue an `approve` verdict's requests do. Approving one records
 * the decision; it does not yet lift the policy on the device -- nothing
 * pushes a time-boxed exception back to the endpoint yet.
 *
 * The corporate domains are what `destination.account` compares the account
 * signed in to a site against ("personal" vs "corporate").
 */

export interface AccountSettings {
  corporate_domains: string[];
  updated_at?: string;
}

export const exceptionsApi = {
  corporateDomains: () =>
    request<AccountSettings>("/api/v1/corporate-domains").then((r) => ({
      ...r,
      corporate_domains: r.corporate_domains ?? [],
    })),
  setCorporateDomains: (domains: string[]) =>
    request<AccountSettings>("/api/v1/corporate-domains", {
      method: "PUT",
      body: JSON.stringify({ corporate_domains: domains }),
    }),
};

const DURATION_WORDS: Record<string, string> = {
  "1h": "1 hour",
  "1d": "1 day",
  "1w": "1 week",
};

/** durationWords reads a requested time box ("1d") as words ("1 day"). */
export function durationWords(duration?: string): string {
  if (!duration) return "";
  return DURATION_WORDS[duration] ?? duration;
}

/** isException reports whether a queued request is an exception request
 *  rather than an approve verdict's. Older servers send no kind. */
export function isException(r: Pick<ApprovalRequest, "kind">): boolean {
  return r.kind === "exception";
}

/** kindLabel is the short label the queue shows for a request's kind. */
export function kindLabel(r: Pick<ApprovalRequest, "kind">): string {
  return isException(r) ? "Exception" : "Approval";
}

const DOMAIN = /^(\*\.)?([a-z0-9-]+\.)+[a-z0-9-]+$/;

/**
 * parseDomains reads what an administrator typed -- one per line, or
 * separated by commas or spaces -- into lower-case domains, and names any
 * entry that is not one. The server checks again; this is so the box can
 * say what is wrong before saving.
 */
export function parseDomains(text: string): {
  domains: string[];
  invalid: string[];
} {
  const domains: string[] = [];
  const invalid: string[] = [];
  for (const raw of text.split(/[\s,;]+/)) {
    const d = raw.trim().toLowerCase().replace(/\.$/, "");
    if (!d) continue;
    if (!DOMAIN.test(d)) {
      invalid.push(raw.trim());
      continue;
    }
    if (!domains.includes(d)) domains.push(d);
  }
  return { domains, invalid };
}
