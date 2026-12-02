/*
 * gaps-p8 console client: Remote & Govern. One file for the package, so the
 * nine parallel merges never touch the same lines of api.ts.
 *
 *  - GC2 audit enrichment, stats and export;  GB8 remote notes and actions
 *  - GB9 compliance owners and outside evidence;  GC3 report-pack extras
 *  - GC10 retention extras;  GC5 agent security detail;  GC6 approval breadth
 */

import {
  ApiError,
  NETWORK_ERROR,
  request,
  type AuditEntry,
  type ControlStatus,
  type LegalHold,
} from "./api";
import type { PendingChange } from "./changeApprovals";
import { withViewerTimeZone } from "./format";

/* === GC2: audit log ======================================================== */

export interface AuditStats {
  since: string;
  /** Entries since `since`, the distinct people who acted (system entries
   *  excluded), and the sensitive changes among them. */
  entries: number;
  actors: number;
  sensitive: number;
  /** Every entry in the log, and the newest position. */
  total: number;
  head_seq: number;
  last_verification?: AuditVerification;
}

export interface AuditVerification {
  verified_at: string;
  verified: boolean;
  rows_checked: number;
  head_seq: number;
  head_hash?: string;
  detail?: string;
  /** Who pressed Verify chain; absent for the daily check. */
  verified_by?: string;
}

/** The Audit log's filters, as the list, export and stats read them. */
export interface AuditFilterP8 {
  actions?: string[];
  actor?: string;
  target_type?: string;
  target_id?: string;
  since?: string;
  until?: string;
  result?: "success" | "denied" | "failed";
  q?: string;
  /** The actions whose console sentence contains `q` (actionsWorded),
   *  so the server finds "Removed MFA" too (AUD-1). */
  q_actions?: string[];
}

/** The filters as a query string; several actions repeat `action=`. */
export function auditQuery(
  f: AuditFilterP8,
  page: {
    before?: number;
    after?: number;
    order?: "asc" | "desc";
    limit?: number;
    count?: boolean;
  } = {},
): string {
  const q = new URLSearchParams();
  for (const a of f.actions ?? []) if (a) q.append("action", a);
  for (const k of [
    "actor",
    "target_type",
    "target_id",
    "since",
    "until",
    "result",
    "q",
  ] as const) {
    const v = f[k];
    if (v) q.set(k, v);
  }
  if (f.q && f.q_actions && f.q_actions.length > 0)
    q.set("q_actions", f.q_actions.join(","));
  if (page.before !== undefined) q.set("before", String(page.before));
  if (page.after !== undefined) q.set("after", String(page.after));
  if (page.order) q.set("order", page.order);
  if (page.limit) q.set("limit", String(page.limit));
  if (page.count) q.set("count", "1");
  return q.toString();
}

/** One page of the Audit log. names, total and totalCapped are absent
 *  from a server that predates them (and from older test doubles). */
export interface AuditPage {
  entries: AuditEntry[];
  nextBefore?: number;
  nextAfter?: number;
  /** Ids on the page resolved to names: an email, a hostname, INC-0006. */
  names?: Record<string, string>;
  /** How many entries the filters match in all (asked for with count). */
  total?: number;
  /** total stopped at the server's cap; there are more. */
  totalCapped?: boolean;
}

export const auditP8Api = {
  stats: (since?: string) =>
    request<AuditStats>(
      `/api/v1/audit/stats${since ? `?since=${encodeURIComponent(since)}` : ""}`,
    ),
  /** Verifies the chain and records the check (POST, so it is on record). */
  verify: () =>
    request<{
      verified: boolean;
      rows_checked: number;
      head_seq: number;
      verified_at: string;
      detail?: string;
    }>("/api/v1/audit/verify", { method: "POST" }),
  /** One page, newest first (before=) or oldest first (order=asc / after=).
   *  count asks for how many entries the filters match in all (total). */
  list: (
    f: AuditFilterP8,
    page: {
      before?: number;
      after?: number;
      order?: "asc";
      limit?: number;
      count?: boolean;
    } = {},
  ): Promise<AuditPage> => {
    const qs = auditQuery(f, page);
    return request<{
      entries: AuditEntry[] | null;
      next_before?: number;
      next_after?: number;
      names?: Record<string, string> | null;
      total?: number;
      total_capped?: boolean;
    }>(`/api/v1/audit${qs ? `?${qs}` : ""}`).then((r) => ({
      entries: r.entries ?? [],
      nextBefore: r.next_before,
      nextAfter: r.next_after,
      names: r.names ?? {},
      total: r.total,
      totalCapped: r.total_capped ?? false,
    }));
  },
  /** Everyone the log names as an actor, for the Actor filter. */
  actors: () =>
    request<{ actors: string[] | null }>("/api/v1/audit/actors").then(
      (r) => r.actors ?? [],
    ),
  /** The CSV download for these filters, in the view's order; the browser
   *  fetches it, and saves it under auditExportName. */
  exportURL: (f: AuditFilterP8, order?: "asc" | "desc") => {
    const qs = auditQuery(f, order ? { order } : {});
    return withViewerTimeZone(`/api/v1/audit/export.csv${qs ? `?${qs}` : ""}`);
  },
};

/* === GB8: remote session notes ============================================= */

export interface RemoteSessionNote {
  id: string;
  session_id: string;
  author_email: string;
  body: string;
  created_at: string;
}

/** The longest note the server keeps, in characters. */
export const REMOTE_NOTE_MAX = 2000;
/** The most characters one clipboard paste types on the device. */
export const REMOTE_PASTE_MAX = 2000;

export const remoteNotesApi = {
  list: (sessionId: string) =>
    request<{ notes: RemoteSessionNote[] | null }>(
      `/api/v1/remote/sessions/${encodeURIComponent(sessionId)}/notes`,
    ).then((r) => r.notes ?? []),
  add: (sessionId: string, body: string) =>
    request<RemoteSessionNote>(
      `/api/v1/remote/sessions/${encodeURIComponent(sessionId)}/notes`,
      { method: "POST", body: JSON.stringify({ body }) },
    ),
};

/* === GB9 + GC3: compliance and report packs ================================ */
// gaps-p8: compliance control owners and outside evidence (GB9), and the
// report-pack extras (GC3): CSV/ZIP format, preview, contents, link delivery
// and file retention. Merged into api-p8.ts with the rest of the package.

/** The member who answers for one control. */
export interface ControlOwner {
  framework_id: string;
  control_ref: string;
  owner_id: string;
  owner_email: string;
  owner_name?: string;
  assigned_at: string;
  assigned_by_email?: string;
}

/** One uploaded outside-evidence document (never its content). */
export interface ControlEvidenceDoc {
  id: string;
  framework_id: string;
  control_ref: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  note?: string;
  uploaded_at: string;
  uploaded_by_email?: string;
}

export interface ComplianceExtras {
  owners: ControlOwner[];
  evidence: ControlEvidenceDoc[];
  limits: { max_bytes: number; extensions: string[] };
}

/** The key the console joins owners and documents to controls on. */
export function controlKey(frameworkId: string, ref: string): string {
  return `${frameworkId}\u0000${ref}`;
}

export const complianceExtrasApi = {
  get: () => request<ComplianceExtras>("/api/v1/compliance/extras"),

  /** Assigns (ownerId) or clears (null) a control's owner. */
  setOwner: (frameworkId: string, ref: string, ownerId: string | null) =>
    request<{ owner: ControlOwner | null }>(
      "/api/v1/compliance/control-owner",
      {
        method: "PUT",
        body: JSON.stringify({
          framework_id: frameworkId,
          ref,
          owner_id: ownerId,
        }),
      },
    ),

  /** Uploads one document; the body is the file itself. */
  upload: (frameworkId: string, ref: string, file: File, note = "") => {
    const q = new URLSearchParams({
      framework: frameworkId,
      ref,
      filename: file.name,
    });
    if (note.trim()) q.set("note", note.trim());
    return request<ControlEvidenceDoc>(
      `/api/v1/compliance/evidence?${q.toString()}`,
      {
        method: "POST",
        body: file,
        headers: { "Content-Type": file.type || "application/octet-stream" },
      },
    );
  },

  remove: (id: string) =>
    request<void>(`/api/v1/compliance/evidence/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
};

/** Where a document downloads from (the download is audited). */
export function evidenceDownloadURL(id: string): string {
  return `/api/v1/compliance/evidence/${encodeURIComponent(id)}`;
}

/** The upload limits, checked in the browser before anything is sent;
 *  the server checks again. Returns the problem, or undefined. */
export function uploadProblem(
  file: File | undefined,
  limits: { max_bytes: number; extensions: string[] },
): string | undefined {
  if (!file) return "Choose a file.";
  const dot = file.name.lastIndexOf(".");
  const ext = dot >= 0 ? file.name.slice(dot).toLowerCase() : "";
  if (!limits.extensions.includes(ext))
    return "Only PDF, PNG, JPEG, DOCX, XLSX, TXT and CSV files can be uploaded.";
  if (file.size === 0) return "The file is empty.";
  if (file.size > limits.max_bytes)
    return `The file is larger than ${Math.round(limits.max_bytes / 1048576)} MB.`;
  return undefined;
}

// --- Report packs (GC3) -----------------------------------------------------

export type PackFormat = "pdf" | "csv_zip";

/** One line of a framework's "What's included". */
export interface PackContentItem {
  ref: string;
  title: string;
  status: ControlStatus;
  covered: boolean;
  outside_docs?: number;
}

export interface PackPreview {
  framework_id: string;
  framework_name: string;
  authority: string;
  from: string;
  to: string;
  recorded_days: number;
  summary: {
    total: number;
    satisfied: number;
    gaps: number;
    manual: number;
    unknown: number;
  };
  pages: { title: string; lines: string[] }[];
  contents: PackContentItem[];
  csv_files: string[];
}

export interface ReportPackSettings {
  keep_days: number;
  link_days: number;
  updated_at?: string;
  updated_by_email?: string;
}

export interface ReportPackLink {
  id: string;
  pack_id: string;
  recipient: string;
  created_at: string;
  expires_at: string;
  downloads: number;
  last_download_at?: string;
  /** When an owner or admin revoked it; a revoked link no longer works. */
  revoked_at?: string;
  /** "email": sent by a schedule; "shared": made on demand and copied by an
   *  owner or admin (RP-2), `recipient` then being the label they gave it.
   *  Absent from a server that predates shared links (all emailed). */
  kind?: "email" | "shared";
  /** Who made a shared link. */
  created_by_email?: string;
}

/** A link just made (RP-2): the only time its address is ever shown. */
export interface SharedPackLink {
  link: ReportPackLink;
  /** The redemption path, under the console's address. */
  path: string;
  /** The full address when the server knows its public URL. */
  url?: string;
}

/** Whether a link still works: not revoked and not expired. */
export function linkLive(l: ReportPackLink, now = Date.now()): boolean {
  return !l.revoked_at && new Date(l.expires_at).getTime() > now;
}

/* --- R2: the report-pack trust chain (G-83 / G-85 / G-87) ------------------- */

/** The deployment's pack-signing identity, or "not signed" here. */
export interface ReportPackSigningKey {
  signed: boolean;
  /** The key's id ("ed25519:" + 16 hex), present when signed. */
  key_id?: string;
  /** The raw 32-byte public half, base64. Public material. */
  public_key?: string;
  note?: string;
}

/** One reviewer's recorded stance on a pack (G-85): "attested" or
 *  "not_assessed". Absence of a row is the third state -- "not
 *  assessed" is what a pack shows until someone records one. */
export interface ReportPackAttestation {
  id: string;
  pack_id: string;
  reviewer: string;
  reviewer_email?: string;
  status: "attested" | "not_assessed";
  note?: string;
  recorded_at: string;
}

/** A saved report configuration (G-87) and one superseded version of it.
 *  The config is free-form JSON the consumer understands; the server
 *  stores it byte for byte and bumps the version when it changes. */
export interface ReportProfile {
  id: string;
  name: string;
  config: Record<string, unknown>;
  version: number;
  created_by?: string;
  updated_by?: string;
  created_at: string;
  updated_at: string;
}

export interface ReportProfileVersion {
  version: number;
  config: Record<string, unknown>;
  created_by?: string;
  created_at: string;
}

export const reportPackTrustApi = {
  /** GET /report-packs/signing-key: what offline verification needs. */
  signingKey: () =>
    request<ReportPackSigningKey>("/api/v1/report-packs/signing-key"),
  attest: (
    packId: string,
    body: { status: "attested" | "not_assessed"; note?: string },
  ) =>
    request<ReportPackAttestation>(
      `/api/v1/report-packs/${encodeURIComponent(packId)}/attest`,
      {
        method: "POST",
        body: JSON.stringify(body),
      },
    ),
  attestations: (packId: string) =>
    request<{ attestations: ReportPackAttestation[] }>(
      `/api/v1/report-packs/${encodeURIComponent(packId)}/attestations`,
    ).then((r) => r.attestations ?? []),
  profiles: () =>
    request<{ profiles: ReportProfile[] }>("/api/v1/report-profiles").then(
      (r) => r.profiles ?? [],
    ),
  createProfile: (body: { name: string; config: Record<string, unknown> }) =>
    request<ReportProfile>("/api/v1/report-profiles", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  profile: (id: string) =>
    request<ReportProfile>(`/api/v1/report-profiles/${encodeURIComponent(id)}`),
  updateProfile: (
    id: string,
    body: { name?: string; config?: Record<string, unknown> },
  ) =>
    request<ReportProfile>(
      `/api/v1/report-profiles/${encodeURIComponent(id)}`,
      {
        method: "PUT",
        body: JSON.stringify(body),
      },
    ),
  deleteProfile: (id: string) =>
    request<void>(`/api/v1/report-profiles/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  profileVersions: (id: string) =>
    request<{ versions: ReportProfileVersion[] }>(
      `/api/v1/report-profiles/${encodeURIComponent(id)}/versions`,
    ).then((r) => r.versions ?? []),
};

export const reportPackExtrasApi = {
  preview: (frameworkId: string, from?: string, to?: string) => {
    const q = new URLSearchParams({ framework: frameworkId });
    if (from) q.set("from", from);
    if (to) q.set("to", to);
    return request<PackPreview>(`/api/v1/report-packs/preview?${q.toString()}`);
  },
  settings: () => request<ReportPackSettings>("/api/v1/report-packs/settings"),
  setSettings: (s: { keep_days: number; link_days: number }) =>
    request<ReportPackSettings>("/api/v1/report-packs/settings", {
      method: "PUT",
      body: JSON.stringify(s),
    }),
  links: () =>
    request<{ links: ReportPackLink[] }>("/api/v1/report-packs/links").then(
      (r) => r.links ?? [],
    ),
  /** Makes an expiring link to one pack, to copy and pass on (owner or
   *  admin; audited). No email is sent. */
  shareLink: (packId: string, body: { days: number; label?: string }) =>
    request<SharedPackLink>(
      `/api/v1/report-packs/${encodeURIComponent(packId)}/links`,
      {
        method: "POST",
        body: JSON.stringify(body),
      },
    ),
  /** Stops one link working at once (owner or admin; audited). */
  revokeLink: (id: string) =>
    request<ReportPackLink>(
      `/api/v1/report-packs/links/${encodeURIComponent(id)}/revoke`,
      {
        method: "POST",
      },
    ),
};

/** The keep-for choices the server accepts, in days. */
export const PACK_KEEP_CHOICES: { days: number; label: string }[] = [
  { days: 90, label: "90 days" },
  { days: 365, label: "1 year" },
  { days: 1095, label: "3 years" },
  { days: 2555, label: "7 years" },
];

/** "Files are kept for 3 years" from the setting. */
export function keepLabel(days: number): string {
  return (
    PACK_KEEP_CHOICES.find((c) => c.days === days)?.label ?? `${days} days`
  );
}

/** Where any pack file downloads from, whatever its format. */
export function packFileURL(id: string): string {
  return `/api/v1/report-packs/${encodeURIComponent(id)}/file`;
}

/* === GC10: retention ======================================================== */

/*
 * gaps-p8, GC10: retention and privacy extras -- the deletion log, when the
 * sweep runs next, recording retention, the data-request log and ZIP
 * export, employee notice versions, and the scoped legal hold.
 */

export interface RetentionSweep {
  /** How often the sweep runs (it also runs once at every server start). */
  interval_hours: number;
  runs_at_start: boolean;
  /** Absent until the sweep has passed over this workspace once. */
  last_run_at?: string;
  next_run_at?: string;
}

export interface RetentionExtras {
  sweep: RetentionSweep;
  recordings: {
    /** False: nothing captures a session recording yet. */
    available: boolean;
    enabled: boolean;
    retention_days: number;
  };
  data_requests_90d: number;
  notice: {
    version: number;
    published_at: string;
    published_by_email: string;
  } | null;
}

export interface RetentionRun {
  ran_at: string;
  events: number;
  evidence: number;
  incidents: number;
  archived_events: number;
  employee_reports: number;
  capped: string[] | null;
  /** "workspace", "scoped" or "" -- the hold in force during the pass. */
  held: string;
}

export type DsarKind = "export" | "export_zip" | "erase";
export type DsarOutcome = "exported" | "erased" | "withheld";

export interface DsarRequest {
  id: string;
  kind: DsarKind;
  /** Absent once the person was erased. */
  subject?: string;
  subject_erased: boolean;
  requested_at: string;
  requested_by_email: string;
  outcome: DsarOutcome;
  row_count: number;
}

export interface NoticeVersion {
  version: number;
  published_at: string;
  published_by_email: string;
  contact_email: string;
  extra_text: string;
}

export type LegalHoldScopeKind = "workspace" | "scoped";

export interface LegalHoldScopeInput {
  scope: LegalHoldScopeKind;
  people?: string[];
  device_ids?: string[];
}

export const retentionExtrasApi = {
  extras: () => request<RetentionExtras>("/api/v1/retention/extras"),

  /** Passes that deleted something, newest first (all=true: every pass). */
  deletionLog: (all = false) =>
    request<{ runs: RetentionRun[] | null; last_run_at?: string }>(
      `/api/v1/retention/deletion-log${all ? "?all=1" : ""}`,
    ).then((r) => ({ runs: r.runs ?? [], last_run_at: r.last_run_at })),

  dsarRequests: (days = 90) =>
    request<{ requests: DsarRequest[] | null; total: number; days: number }>(
      `/api/v1/dsar/requests?days=${days}`,
    ).then((r) => ({
      requests: r.requests ?? [],
      total: r.total,
      days: r.days,
    })),

  noticeVersions: () =>
    request<{ versions: NoticeVersion[] | null }>(
      "/api/v1/notice/versions",
    ).then((r) => r.versions ?? []),

  /** Places (or re-words) the hold with a scope. Owner only, stepped up. */
  setLegalHold: (reason: string, scope: LegalHoldScopeInput) =>
    request<{ legal_hold: LegalHold }>("/api/v1/retention/legal-hold", {
      method: "PUT",
      body: JSON.stringify({ reason, ...scope }),
    }).then((r) => r.legal_hold),

  /**
   * The person's export as a ZIP (the JSON, the readable summary and a
   * manifest with SHA-256s), saved by the browser. Admin only and audited.
   * A POST, so the address never lands in a URL.
   */
  downloadDsarZip: async (identifier: string): Promise<void> => {
    let res: Response;
    try {
      res = await fetch("/api/v1/dsar/export.zip", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/zip",
        },
        body: JSON.stringify({ identifier }),
      });
    } catch {
      throw new ApiError(0, NETWORK_ERROR);
    }
    if (!res.ok) {
      let msg = `Could not build the ZIP (${res.status})`;
      try {
        const body = (await res.json()) as { error?: string };
        if (body.error) msg = body.error;
      } catch {
        /* not JSON */
      }
      throw new ApiError(res.status, msg);
    }
    const blob = await res.blob();
    const name =
      /filename="([^"]+)"/.exec(
        res.headers.get("Content-Disposition") ?? "",
      )?.[1] ?? "dsar.zip";
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.click();
    URL.revokeObjectURL(url);
  },
};

/* === GC5 + GC6: agent security and approvals ================================ */

/**
 * gaps-p8 client: GC5 (agent security detail) and GC6 (approval policy
 * breadth). Mirrors internal/server/api/p8_agentsecurity.go and
 * p8_approvals.go.
 */

/* --- GC5 ------------------------------------------------------------------ */

export type AgentUpdateMode = "automatic" | "hold_at_pilot";

export interface AgentSecurityPolicy {
  auto_rotate: boolean;
  rotate_every_days: 30 | 90 | 180 | 365;
  auto_rotate_since?: string;
  update_mode: AgentUpdateMode;
  held_at?: string;
  held_by_email?: string;
  updated_at?: string;
}

export interface StaleCertDevice {
  device_id: string;
  hostname: string;
  expired_at: string;
  last_seen?: string;
}

export interface DeviceCertSummary {
  devices: number;
  with_cert: number;
  expired: number;
  expiring_7d: number;
  soonest_expiry?: string;
  soonest_expiry_device?: string;
  soonest_expiry_device_id?: string;
  next_renewal?: string;
  latest_expiry?: string;
  pending_renewal: number;
  stale: StaleCertDevice[];
  ca_expiry?: string;
}

export interface ServerCertificate {
  host?: string;
  subject: string;
  names: string[];
  issuer: string;
  not_before: string;
  not_after: string;
  self_signed: boolean;
  source: string;
  covers_host: boolean;
}

export interface RotationClocks {
  secrets_rotated_at?: string;
  certs_rotated_at?: string;
  codes_rotated_at?: string;
}

export interface AgentSecurityDetail {
  policy: AgentSecurityPolicy;
  rotation: RotationClocks;
  certificates: DeviceCertSummary;
  device_cert_validity_days: number;
  /** Null when this console process does not load the agent listener's
   *  certificate. */
  server_certificate: ServerCertificate | null;
  next_auto_rotation?: string;
  available: boolean;
}

export type RotateScope = "all" | "codes" | "certificates";

export interface AgentPolicyChange {
  auto_rotate?: boolean;
  rotate_every_days?: number;
  update_mode?: AgentUpdateMode;
  reason?: string;
}

export const agentSecurityDetailApi = {
  get: () => request<AgentSecurityDetail>("/api/v1/security/agent/detail"),
  /** 200 with the policy, or 202 when turning the schedule on waits for a
   *  second person. */
  setPolicy: (change: AgentPolicyChange) =>
    request<{ policy: AgentSecurityPolicy } | PendingChange>(
      "/api/v1/security/agent/policy",
      { method: "PUT", body: JSON.stringify(change) },
    ),
  /** One kind of agent secret, or all of them. */
  rotate: (scope: RotateScope, reason: string) =>
    request<unknown>("/api/v1/security/agent/rotate", {
      method: "POST",
      body: JSON.stringify({ scope, reason }),
    }),
};

/* --- GC6 ------------------------------------------------------------------ */

export type PublishScope = "all_rings" | "beyond_pilot";
export type NotifyRoles = "owners_admins" | "owners";

export interface ChangeApprovalPolicy {
  expiry_hours: 24 | 72 | 168;
  publish_scope: PublishScope;
  security_locked: boolean;
  notify_roles: NotifyRoles;
  updated_at?: string;
}

export interface ChangePolicyRoute {
  kind: "slack" | "teams" | "email" | "webhook" | "pagerduty" | string;
  enabled: boolean;
  failing: boolean;
}

export interface ChangePolicyRead {
  policy: ChangeApprovalPolicy;
  routes: ChangePolicyRoute[];
  approvers: number;
  kind: string;
  /** How many other active members could approve an Owner/Admin grant this
   *  caller asks for (round 4: any other member). Absent from older servers. */
  grant_admin_approvers?: number;
}

export type ChangePolicyChange = Partial<
  Pick<
    ChangeApprovalPolicy,
    "expiry_hours" | "publish_scope" | "security_locked" | "notify_roles"
  >
>;

export const changePolicyApi = {
  get: () => request<ChangePolicyRead>("/api/v1/change-approvals/policy"),
  set: (change: ChangePolicyChange) =>
    request<{ policy: ChangeApprovalPolicy }>(
      "/api/v1/change-approvals/policy",
      {
        method: "PUT",
        body: JSON.stringify(change),
      },
    ),
};

/* --- Wording -------------------------------------------------------------- */

/** "24 h", "72 h", "7 d". */
export function expiryLabel(hours: number): string {
  return hours >= 168 && hours % 24 === 0 ? `${hours / 24} d` : `${hours} h`;
}

/** Whole days from now until iso, never negative; undefined without one. */
export function daysUntil(
  iso: string | undefined,
  now = Date.now(),
): number | undefined {
  if (!iso) return undefined;
  return Math.max(0, Math.ceil((new Date(iso).getTime() - now) / 86_400_000));
}

const ROUTE_WORD: Record<string, string> = {
  slack: "Slack",
  teams: "Teams",
  email: "an email list",
  webhook: "a webhook",
  pagerduty: "PagerDuty",
};

/**
 * "Each approver's own email and bell, plus Slack" — who hears that a change
 * is waiting, from the policy's roles and the enabled routes that carry the
 * kind.
 */
export function approverChannels(read: ChangePolicyRead): string {
  const who =
    read.policy.notify_roles === "owners" ? "Owners" : "Owners and Admins";
  const kinds = Array.from(
    new Set(
      read.routes
        .filter((r) => r.enabled)
        .map((r) => ROUTE_WORD[r.kind] ?? r.kind),
    ),
  );
  const base = `${who}: their own bell and email`;
  return kinds.length === 0 ? base : `${base}, plus ${kinds.join(" and ")}`;
}

/** What the certificate stat's tooltip says, from real data only. */
export function certStatHint(d: AgentSecurityDetail): string {
  const c = d.certificates;
  const parts = [
    `Each device renews its own ${d.device_cert_validity_days}-day certificate half-way through, the next time it reports.`,
  ];
  if (c.next_renewal)
    parts.push(
      `The next renewal is due ${new Date(c.next_renewal).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })}.`,
    );
  if (c.expired > 0)
    parts.push(
      `${c.expired} device${c.expired === 1 ? " has" : "s have"} an expired certificate and must re-enrol.`,
    );
  return parts.join(" ");
}

/**
 * The sentence for a 202 "waits for a second person" answer (gaps-p8,
 * GC6), or undefined for any other response. Pages that save a role,
 * an invitation or an integration show it instead of "saved".
 */
const WAITING_FOR_APPROVAL =
  "This change waits for a second Owner or Admin to approve it in Change approvals; nothing has changed yet.";
/** An Owner/Admin grant (role.grant_admin): since round 4 any other member
 *  of the workspace can be the second person. */
export const WAITING_FOR_MEMBER =
  "This change waits for another member of this workspace to approve it in Change approvals; nothing has changed yet.";

export function waitingForApproval(result: unknown): string | undefined {
  if (result && typeof result === "object" && "approval_id" in result) {
    return (result as { action?: unknown }).action === "role.grant_admin"
      ? WAITING_FOR_MEMBER
      : WAITING_FOR_APPROVAL;
  }
  return undefined;
}

/** The notice tone for a page's result line: a held change is a warning,
 *  never a success check (D5); anything else is the success it reports. */
export function resultTone(result: string): "success" | "warning" {
  return result === WAITING_FOR_APPROVAL || result === WAITING_FOR_MEMBER
    ? "warning"
    : "success";
}

/**
 * The sentence for a save that applied except for its Owner or Admin part
 * (M1): an SSO or SAML save whose default role or group mapping would make
 * people Owners or Admins answers 200 with `pending_approval`, holding that
 * part for a second person. Undefined when nothing was held. The server
 * writes the sentence (it knows which role was kept); a failure to queue
 * it comes back as `error`.
 */
export function heldPartMessage(result: unknown): string | undefined {
  if (!result || typeof result !== "object") return undefined;
  const p = (result as { pending_approval?: unknown }).pending_approval;
  if (!p || typeof p !== "object") return undefined;
  const { message, error } = p as { message?: unknown; error?: unknown };
  if (typeof error === "string" && error) return error;
  if (typeof message === "string" && message) return message;
  return "Saved. The part that makes people Owners or Admins waits for another member of this workspace in Change approvals.";
}

/**
 * The sentence for an API key or service account whose Owner or Admin level
 * waits for a second person (202). The server's own message says what
 * happens next (for a key: ask again once approved, to get the token).
 */
export function heldAccountMessage(result: unknown): string | undefined {
  if (!result || typeof result !== "object" || !("approval_id" in result))
    return undefined;
  const m = (result as { message?: unknown }).message;
  return typeof m === "string" && m
    ? m
    : "This waits for another member of this workspace to approve it in Change approvals; nothing was created yet.";
}

/** The audit CSV's file name, by the viewer's own date: the server's
 *  Content-Disposition names the UTC day, which near midnight is not the
 *  day the person exported it on (Govern/Admin live test). */
export function auditExportName(now: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `audit-log-${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}.csv`;
}
