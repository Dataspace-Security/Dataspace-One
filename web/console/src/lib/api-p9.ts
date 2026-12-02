import { request } from "./api";

/**
 * The gaps-p9 endpoints (Admin mockups): break-glass review and change
 * counts, API usage, the workspace profile and console create, SIEM
 * delivery series and test-all, and the ticketing switches. Types mirror
 * the Go structs in internal/server/api/gaps_p9_*.go.
 */

const json = (method: string, body?: unknown): RequestInit => ({
  method,
  body: body === undefined ? undefined : JSON.stringify(body),
});

/* --- Break-glass (GC7) ---------------------------------------------------- */

export interface BreakGlassReview {
  grant_id: string;
  reviewed_by?: string;
  reviewer_email: string;
  reviewed_at: string;
  note: string;
}

export interface BreakGlassActivity {
  grant_id: string;
  /** Audit rows written while acting under the grant. */
  changes: number;
  review?: BreakGlassReview;
}

export interface BreakGlassActivityResponse {
  activity: BreakGlassActivity[];
  ended: number;
  reviewed: number;
}

/* --- API usage (GC9) ------------------------------------------------------- */

export interface ApiUsageHour {
  hour: string;
  calls: number;
}

export interface ApiUsageKey {
  key_id: string;
  name: string;
  calls: number;
  ok: number;
  client_errors: number;
  rate_limited: number;
  server_errors: number;
  last_client: string;
  last_at?: string;
  /** 0-100, this key's part of all calls in the window. */
  share: number;
}

export interface ApiUsage {
  range: "24h" | "7d";
  since: string;
  total: number;
  ok: number;
  client_errors: number;
  rate_limited: number;
  server_errors: number;
  hours: ApiUsageHour[];
  keys: ApiUsageKey[];
  month_calls: number;
  month_start: string;
}

/* --- Workspaces (GC12) ----------------------------------------------------- */

export interface WorkspaceProfile {
  name: string;
  slug: string;
  region: string;
  test_data: boolean;
  created_at: string;
}

export interface CreateWorkspaceInput {
  org_name: string;
  slug?: string;
  region: string;
  copy_policies: boolean;
  test_data: boolean;
}

export interface CreateWorkspaceStarted {
  signup_id: string;
  slug: string;
  expires_at: string;
}

/* --- Integrations (GC8) ---------------------------------------------------- */

export interface SiemDeliveryHour {
  destination_id: string;
  hour: string;
  sent: number;
  delayed: number;
  lag_sum_seconds: number;
  lag_max_seconds: number;
}

export interface SiemDelivery {
  since: string;
  hours: SiemDeliveryHour[];
  delay_threshold_seconds: number;
}

export interface SiemTestAllResult {
  name: string;
  ok: boolean;
  error?: string;
}

export interface TicketingOptions {
  close_on_resolve?: boolean;
  include_real_name?: boolean;
}

export const p9Api = {
  breakGlassActivity: () =>
    request<BreakGlassActivityResponse>("/api/v1/break-glass/activity"),
  reviewBreakGlass: (id: string, note: string) =>
    request<BreakGlassReview>(
      `/api/v1/break-glass/${encodeURIComponent(id)}/review`,
      json("POST", { note }),
    ),

  apiUsage: (range: "24h" | "7d") =>
    request<ApiUsage>(`/api/v1/api-keys/usage?range=${range}`),

  workspaceProfile: () =>
    request<WorkspaceProfile>("/api/v1/workspace/profile"),
  putWorkspaceProfile: (input: { name?: string; test_data?: boolean }) =>
    request<WorkspaceProfile>("/api/v1/workspace/profile", json("PUT", input)),
  createWorkspace: (input: CreateWorkspaceInput) =>
    request<CreateWorkspaceStarted>("/api/v1/workspaces", json("POST", input)),
  verifyWorkspaceCode: (signupId: string, code: string) =>
    request<{ tenant_id: string }>(
      "/api/v1/signup/verify",
      json("POST", { signup_id: signupId, code }),
    ),

  siemDelivery: (days = 7) =>
    request<SiemDelivery>(`/api/v1/siem/delivery?days=${days}`),
  siemTestAll: () =>
    request<{ results: SiemTestAllResult[] }>(
      "/api/v1/siem/test-all",
      json("POST"),
    ),
  putTicketingOptions: (name: string, opts: TicketingOptions) =>
    request<unknown>(
      `/api/v1/ticketing/${encodeURIComponent(name)}/options`,
      json("PUT", opts),
    ),
};

/* --- Pure helpers (unit-tested) -------------------------------------------- */

/** A local calendar-day key, YYYY-MM-DD, in the reader's time zone. */
export function localDayKey(d: Date): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

export interface DayBucket {
  key: string;
  date: Date;
  value: number;
  /** Delayed events (SIEM) for the day, when the source has them. */
  delayed: number;
  /** Sum of lag seconds and events delivered, for an average. */
  lagSum: number;
}

/**
 * Regroups hourly rows into the last `days` local calendar days ending
 * today, oldest first; days with no rows are 0. The server stores hours so
 * days fall where the reader's own midnight is.
 */
export function bucketByLocalDay<T extends { hour: string }>(
  rows: T[],
  days: number,
  value: (r: T) => number,
  extra?: (r: T) => { delayed?: number; lagSum?: number },
  now = new Date(),
): DayBucket[] {
  const out: DayBucket[] = [];
  const index = new Map<string, DayBucket>();
  for (let i = days - 1; i >= 0; i--) {
    const d = new Date(now.getFullYear(), now.getMonth(), now.getDate() - i);
    const b: DayBucket = {
      key: localDayKey(d),
      date: d,
      value: 0,
      delayed: 0,
      lagSum: 0,
    };
    out.push(b);
    index.set(b.key, b);
  }
  for (const r of rows) {
    const b = index.get(localDayKey(new Date(r.hour)));
    if (!b) continue;
    b.value += value(r);
    const e = extra?.(r);
    if (e?.delayed) b.delayed += e.delayed;
    if (e?.lagSum) b.lagSum += e.lagSum;
  }
  return out;
}

/** "4 s", "3 min", "2 h": a short delivery lag. */
export function shortLag(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "—";
  if (seconds < 60) return `${Math.round(seconds)} s`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} min`;
  return `${Math.round(seconds / 3600)} h`;
}

/**
 * A Members row's second-factor words from the coverage row: what the
 * person has enrolled, or that they have none.
 */
export function twoStepLabel(
  row: { totp: boolean; passkeys: number } | undefined,
): { label: string; detail: string; enrolled: boolean } | undefined {
  if (!row) return undefined;
  const parts: string[] = [];
  if (row.totp) parts.push("authenticator app");
  if (row.passkeys > 0)
    parts.push(row.passkeys === 1 ? "1 passkey" : `${row.passkeys} passkeys`);
  if (parts.length === 0)
    return {
      label: "No 2-step",
      detail: "No second factor enrolled.",
      enrolled: false,
    };
  return {
    label: "2-step",
    detail: `Second factor: ${parts.join(" and ")}.`,
    enrolled: true,
  };
}

/* --- Outlook add-in deployment (GC13) --------------------------------------- */

/** An add-in that checked mail within this long counts as deployed. */
export const ADDIN_ACTIVE_DAYS = 7;

export interface AddinDeployment {
  state: "not_set_up" | "not_seen" | "deployed" | "idle";
  /** The stat label and the tile chip. */
  label: string;
  chip: string;
  tone: "ok" | "warn" | "neutral";
  hint: string;
}

/**
 * Whether the Outlook add-in is actually in use, from the one signal the
 * server records: the token's last_used_at, stamped on every mail check the
 * add-in makes with it (POST /api/v1/mail/check). An issued token that has
 * never checked mail is not deployed, whatever the manifest says.
 */
export function addinDeployment(
  token: { last_used_at?: string } | null | undefined,
  now = Date.now(),
): AddinDeployment {
  if (!token)
    return {
      state: "not_set_up",
      label: "add-in not set up",
      chip: "Not set up",
      tone: "warn",
      hint: "No add-in token is issued, so Outlook sends without checking mail against the email policies.",
    };
  if (!token.last_used_at)
    return {
      state: "not_seen",
      label: "add-in not deployed yet",
      chip: "Not deployed",
      tone: "warn",
      hint: "A token is issued but the add-in has not checked any mail with it; deploy the manifest through Microsoft 365.",
    };
  const age = now - Date.parse(token.last_used_at);
  if (age <= ADDIN_ACTIVE_DAYS * 86_400_000)
    return {
      state: "deployed",
      label: "add-in deployed",
      chip: "Deployed",
      tone: "ok",
      hint: `The add-in checked mail in the last ${ADDIN_ACTIVE_DAYS} days with the current token.`,
    };
  return {
    state: "idle",
    label: "add-in idle",
    chip: "Idle",
    tone: "warn",
    hint: `The add-in has not checked mail for more than ${ADDIN_ACTIVE_DAYS} days; check the deployed manifest carries the current token.`,
  };
}
