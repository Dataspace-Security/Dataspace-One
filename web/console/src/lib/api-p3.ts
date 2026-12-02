import {
  request,
  type ApprovalRequest,
  type AuthMethods,
  type NotificationFeed,
} from "./api";
import { durationWords } from "./exceptions";
import { detectorLabel } from "./policyForm";
import { formatBytes } from "./format";

/**
 * gaps-p3: the console side of request expiry and settings (GA10), "Approve
 * once" (GA11), request context (GA19), the inbox's filters and per-tab
 * counts (GA4), verified email domains (GA1) and email-first sign-in (GA8).
 */

/* --- Requests ------------------------------------------------------------ */

/** An exception request with what the gaps-p3 server adds: when it expires,
 *  whether it was approved once, and the context read from its event. */
export type RequestP3 = Omit<ApprovalRequest, "status"> & {
  status: "pending" | "approved" | "denied" | "expired" | "withdrawn";
  expires_at?: string;
  granted_once?: boolean;
  event_id?: string;
  object_path?: string;
  object_size?: number;
  /** Counts per detector id, never values. */
  matches?: Record<string, number>;
  label?: string;
  risk_score?: number;
  incident_id?: string;
  event_occurred_at?: string;
};

export interface ApprovalSettings {
  expiry_hours: number;
  decider_roles: string[];
  allowed_roles: string[];
  can_decide: boolean;
  updated_at?: string;
}

export const requestsApi = {
  settings: () => request<ApprovalSettings>("/api/v1/approvals/settings"),
  saveSettings: (s: { expiry_hours: number; decider_roles: string[] }) =>
    request<ApprovalSettings>("/api/v1/approvals/settings", {
      method: "PUT",
      body: JSON.stringify(s),
    }),
  /** Approve an exception request as one use (within a day, or within the
   *  time box asked for when that is shorter). */
  approveOnce: (id: string, note?: string, narrow = true) =>
    request<{ id: string; status: string }>(`/api/v1/approvals/${id}/decide`, {
      method: "POST",
      body: JSON.stringify({ approve: true, note, once: true, narrow }),
    }),
};

/** The expiry windows Request settings offers, in hours. */
export const EXPIRY_CHOICES = [12, 24, 48, 72, 168] as const;

export function hoursWords(h: number): string {
  if (h % 24 === 0 && h >= 168) return `${h / 24} days`;
  return `${h} h`;
}

/** What the Expires column shows for a pending request: time left, its
 *  tone (danger under 6 h), the share of the window gone, and the clock time.
 *  Undefined when the server sent no expiry. */
export function expiryInfo(
  r: Pick<RequestP3, "requested_at" | "expires_at">,
  now: Date = new Date(),
):
  | { left: string; tone: "warning" | "danger"; pct: number; at: string }
  | undefined {
  if (!r.expires_at) return undefined;
  const start = new Date(r.requested_at).getTime();
  const end = new Date(r.expires_at).getTime();
  const ms = end - now.getTime();
  const pct =
    end > start
      ? Math.min(
          100,
          Math.max(0, ((now.getTime() - start) / (end - start)) * 100),
        )
      : 100;
  let left: string;
  if (ms <= 0) left = "expiring";
  else if (ms < 3_600_000)
    left = `${Math.max(1, Math.ceil(ms / 60_000))} min left`;
  else if (ms < 48 * 3_600_000) left = `${Math.floor(ms / 3_600_000)} h left`;
  else left = `${Math.floor(ms / 86_400_000)} days left`;
  return {
    left,
    tone: ms < 6 * 3_600_000 ? "danger" : "warning",
    pct: Math.round(pct),
    at: clockWords(r.expires_at),
  };
}

/** "28 Nov, 14:10" in the browser's time zone. */
export function clockWords(iso: string): string {
  const d = new Date(iso);
  const day = d.toLocaleDateString("en-GB", { day: "numeric", month: "short" });
  const time = d.toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
  return `${day}, ${time}`;
}

const SHORT_DETECTOR: Record<string, string> = {
  pan: "PAN",
  aadhaar: "Aadhaar",
  payment_card: "Card",
  gstin: "GSTIN",
  ifsc: "IFSC",
  upi_vpa: "UPI ID",
  in_mobile: "Mobile",
  email: "Email",
  in_passport: "Passport",
  in_voter_id: "Voter ID",
  iban: "IBAN",
  us_ssn: "SSN",
};

/** The found chips, largest count first: "PAN ×88". */
export function foundChips(
  matches: Record<string, number> | undefined,
): { id: string; text: string; title: string }[] {
  return Object.entries(matches ?? {})
    .filter(([, n]) => n > 0)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([id, n]) => ({
      id,
      text: `${SHORT_DETECTOR[id] ?? detectorLabel(id)} ×${n}`,
      title: `${n} ${detectorLabel(id)}${n === 1 ? "" : " matches"} found in the file`,
    }));
}

/** "customer-master.csv" from a Windows or POSIX path. */
export function fileName(path: string | undefined): string {
  if (!path) return "";
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] || path;
}

/** "422 KB", or "" for an unknown size. The console's one byte formatter
 *  (formatBytes, decimal units), so a file reads the same size here as on
 *  the incident and events pages. */
export function sizeWords(bytes: number | undefined): string {
  if (bytes === undefined || bytes < 0) return "";
  return formatBytes(bytes);
}

/** A decided request's outcome as the table's badge reads it. */
export function outcomeOf(r: RequestP3): {
  text: string;
  tone: "success" | "danger" | "neutral";
} {
  if (r.status === "expired") return { text: "Expired", tone: "neutral" };
  if (r.status === "withdrawn") return { text: "Withdrawn", tone: "neutral" };
  if (r.status === "denied") return { text: "Denied", tone: "danger" };
  if (r.granted_once) return { text: "Approved once", tone: "success" };
  if (r.granted_duration)
    return {
      text: `Approved ${durationWords(r.granted_duration)}`,
      tone: "success",
    };
  return { text: "Approved", tone: "success" };
}

/** Words for how long a single-use grant may wait: one use within a day, or
 *  within the hour asked for when that is shorter. */
export function onceWindowWords(duration: string | undefined): string {
  return duration === "1h" ? "the next hour" : "the next 24 hours";
}

/* --- Notifications ------------------------------------------------------- */

export type InboxCategory =
  "all" | "incidents" | "requests" | "fleet" | "system";

export type NotificationFeedP3 = NotificationFeed & {
  unread_by_category?: Record<InboxCategory, number>;
  matching?: number;
};

export const inboxApi3 = {
  feed: (opts: {
    category?: InboxCategory;
    unread?: boolean;
    since?: string;
    limit?: number;
  }) => {
    const q = new URLSearchParams();
    if (opts.category && opts.category !== "all")
      q.set("category", opts.category);
    if (opts.unread) q.set("unread", "1");
    if (opts.since) q.set("since", opts.since);
    if (opts.limit) q.set("limit", String(opts.limit));
    const qs = q.toString();
    return request<NotificationFeedP3>(
      `/api/v1/me/notifications${qs ? `?${qs}` : ""}`,
    );
  },
};

/* --- Verified domains ---------------------------------------------------- */

export interface TenantDomain {
  id: string;
  domain: string;
  token: string;
  created_at: string;
  verified_at?: string;
  verified_by_email?: string;
  last_checked_at?: string;
  last_error?: string;
  /** The Windows (NetBIOS) domain this domain's people sign in under, e.g.
   *  CORP for corp.example. Only a verified domain's mapping counts. */
  netbios_name?: string;
  record_name: string;
  record_value: string;
}

export const domainsApi = {
  list: () =>
    request<{ domains: TenantDomain[] }>("/api/v1/domains").then(
      (r) => r.domains,
    ),
  add: (domain: string) =>
    request<TenantDomain>("/api/v1/domains", {
      method: "POST",
      body: JSON.stringify({ domain }),
    }),
  verify: (id: string) =>
    request<TenantDomain>(`/api/v1/domains/${encodeURIComponent(id)}/verify`, {
      method: "POST",
      body: "{}",
    }),
  /** Removes a domain; reason, optional, goes into the audit entry. */
  remove: (id: string, reason?: string) =>
    request<void>(`/api/v1/domains/${encodeURIComponent(id)}`, {
      method: "DELETE",
      body: JSON.stringify(reason?.trim() ? { reason: reason.trim() } : {}),
    }),
  /** Map (or with "" unmap) the Windows domain a verified domain's people
   *  sign in under. Admin-only, step-up, audited. */
  setNetBIOS: (id: string, netbiosName: string) =>
    request<TenantDomain>(`/api/v1/domains/${encodeURIComponent(id)}/netbios`, {
      method: "PUT",
      body: JSON.stringify({ netbios_name: netbiosName }),
    }),
};

/** A NetBIOS domain name: 1-15 characters, none of \ / : * ? " < > | or a
 *  space (the server checks the same). */
export function validNetBIOS(name: string): boolean {
  return /^[^\\/:*?"<>| ]{1,15}$/.test(name);
}

/* --- Email-first sign-in ------------------------------------------------- */

export type AuthMethodsP3 = AuthMethods & {
  discovered?: boolean;
  domain?: string;
};

/** The sign-in methods for the workspace an address's domain belongs to.
 *  The server answers by domain only. */
export function discoverMethods(email: string): Promise<AuthMethodsP3> {
  return request<AuthMethodsP3>(
    `/api/v1/auth/methods?email=${encodeURIComponent(email.trim().toLowerCase())}`,
  );
}

/** Which branded button a provider gets, or undefined for none. Google and
 *  Microsoft only: the buttons appear only when that provider is the one
 *  configured. */
export function idpButton(
  provider: string | undefined,
): { id: "microsoft" | "google"; label: string; title: string } | undefined {
  if (provider === "microsoft")
    return {
      id: "microsoft",
      label: "Continue with Microsoft",
      title: "Signs you in with your Microsoft work account (Entra ID).",
    };
  if (provider === "google")
    return {
      id: "google",
      label: "Continue with Google",
      title: "Signs you in with your Google Workspace account.",
    };
  return undefined;
}

/** The hint under the email once its domain is recognised. */
export function ssoHint(
  domain: string,
  provider: string | undefined,
  emailOTP: boolean,
  ssoRequired: boolean,
): string {
  const name =
    provider === "microsoft"
      ? "Microsoft"
      : provider === "google"
        ? "Google"
        : provider === "okta"
          ? "Okta"
          : "";
  const lead = name
    ? `${domain} uses ${name} sign-in.`
    : `${domain} uses single sign-on.`;
  return emailOTP && !ssoRequired
    ? `${lead} Continue takes you there; email and a code also work while SSO isn't required.`
    : `${lead} Continue takes you there.`;
}

/** The legal pages the public site (web/site) links to from every footer. */
export const PRIVACY_URL = "https://dataspacesecurity.com/privacy";
export const TERMS_URL = "https://dataspacesecurity.com/terms";
