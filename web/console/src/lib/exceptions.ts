import { request, type ApprovalRequest } from "./api";

/**
 * Exception requests and the corporate-domain setting.
 *
 * A person stopped by a policy in the browser can ask for an exception from
 * the prompt: a reason and an hour, a day or a week. The request lands in
 * the same queue an `approve` verdict's requests do. Approving one grants
 * the exception -- for as long as asked or shorter, on that device, for that
 * person, optionally only to the destination asked about -- and the device
 * receives it signed, enforces its expiry on its own clock, and tells the
 * person. An approver can revoke it early. For a device that cannot reach
 * the server, an administrator issues an offline one-time code instead.
 *
 * The corporate domains are what `destination.account` compares the account
 * signed in to a site against ("personal" vs "corporate").
 */

export interface AccountSettings {
  corporate_domains: string[];
  updated_at?: string;
}

/** One approved exception (GET /api/v1/exceptions). */
export interface ExceptionGrant {
  /** A single-use grant ("Approve once", gaps-p3): one matching action. */
  once?: boolean;
  id: string;
  device_id: string;
  hostname?: string;
  policy_id: string;
  policy_name: string;
  source: "request" | "offline_code";
  approval_id?: string;
  actor_user?: string;
  destination?: string;
  duration: string;
  starts_at: string;
  expires_at: string;
  created_by_email?: string;
  revoked_at?: string;
}

export const exceptionsApi = {
  /** The exceptions in force now, soonest to end first. */
  active: () =>
    request<{ exceptions: ExceptionGrant[] | null }>("/api/v1/exceptions").then(
      (r) => r.exceptions ?? [],
    ),
  /** Ends one early. The device stops honouring it when it next checks in. */
  revoke: (id: string, note?: string) =>
    request<ExceptionGrant>(`/api/v1/exceptions/${id}/revoke`, {
      method: "POST",
      body: JSON.stringify({ note: note ?? "" }),
    }),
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

/** The time boxes, shortest first. */
export const DURATIONS = ["1h", "1d", "1w"] as const;

/**
 * durationsUpTo is what an approver may grant for a request: the time box
 * asked for or any shorter one, never longer. An unknown or absent request
 * offers only the shortest.
 */
export function durationsUpTo(requested?: string): string[] {
  const i = DURATIONS.indexOf(requested as (typeof DURATIONS)[number]);
  return DURATIONS.slice(0, i < 0 ? 1 : i + 1);
}

/**
 * timeLeft reads how long an exception has left, coarsely: "40 min left",
 * "5 h left", "3 days left", or "ended".
 */
export function timeLeft(expiresAt: string, now: Date = new Date()): string {
  const ms = new Date(expiresAt).getTime() - now.getTime();
  if (!(ms > 0)) return "ended";
  const min = Math.ceil(ms / 60_000);
  if (min < 60) return `${min} min left`;
  const h = Math.floor(min / 60);
  if (h < 48) return `${h} h left`;
  return `${Math.floor(h / 24)} days left`;
}

/**
 * grantScope says who and where an exception covers, in words: "alice on
 * LAPTOP-7, to drive.google.com" or "anyone on LAPTOP-7".
 */
export function grantScope(
  g: Pick<ExceptionGrant, "actor_user" | "hostname" | "destination" | "source">,
): string {
  const who = g.actor_user || "anyone";
  const where = g.hostname ? ` on ${g.hostname}` : "";
  const to = g.destination ? `, to ${g.destination}` : "";
  const how = g.source === "offline_code" ? " (offline code)" : "";
  return `${who}${where}${to}${how}`;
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
