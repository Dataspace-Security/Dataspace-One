/**
 * API calls for three P1 DLP areas: discovery remediation (PRD 39), the
 * self-service portal's requests (PRD 40) and insider-risk indicators
 * (PRD 4 and 5). Kept together because each is a thin set of reads and a few
 * writes; the rules live on the server.
 */

import { request } from "./api";

const json = (body: unknown): RequestInit => ({ body: JSON.stringify(body) });

/* --- Self-service requests (PRD 40) ------------------------------------- */

export type ServiceRequestKind = "usb_access" | "dlp_exception" | "software";
export type ServiceRequestStatus =
  "pending" | "approved" | "denied" | "withdrawn";

export interface ServiceRequest {
  id: string;
  kind: ServiceRequestKind;
  requester_email: string;
  requester_pseudonymous?: boolean;
  subject: string;
  justification: string;
  duration?: string;
  hostname?: string;
  policy_name?: string;
  source_ref?: string;
  language: string;
  status: ServiceRequestStatus;
  decided_by_email?: string;
  decided_at?: string;
  decision_note?: string;
  created_at: string;
  /** What approving it carried out (the server's approval_executions). */
  execution?: ApprovalExecution;
}

export interface ApprovalExecution {
  status: "running" | "done" | "skipped" | "failed";
  target_type?: string;
  target_ids: string[];
  message?: string;
  expires_at?: string;
}

export interface NewServiceRequest {
  kind: ServiceRequestKind;
  subject: string;
  justification: string;
  duration?: string;
  device_id?: string;
  policy_id?: string;
  source_ref?: string;
  language?: string;
}

export interface PortalInfo {
  show_own_events: boolean;
  languages: string[];
  kinds: ServiceRequestKind[];
}

export const serviceRequestsApi = {
  portal: () => request<PortalInfo>("/api/v1/me/portal"),
  mine: () =>
    request<{ requests: ServiceRequest[] }>("/api/v1/me/service-requests"),
  create: (body: NewServiceRequest) =>
    request<ServiceRequest>("/api/v1/me/service-requests", {
      method: "POST",
      ...json(body),
    }),
  withdraw: (id: string) =>
    request<ServiceRequest>(
      `/api/v1/me/service-requests/${encodeURIComponent(id)}/withdraw`,
      { method: "POST" },
    ),
  queue: (status = "") =>
    request<{ requests: ServiceRequest[] }>(
      `/api/v1/service-requests${status ? `?status=${encodeURIComponent(status)}` : ""}`,
    ),
  decide: (id: string, approve: boolean, note: string) =>
    request<ServiceRequest>(
      `/api/v1/service-requests/${encodeURIComponent(id)}/decide`,
      { method: "POST", ...json({ approve, note }) },
    ),
  settings: () =>
    request<{ show_own_events: boolean }>("/api/v1/self-service/settings"),
  putSettings: (show_own_events: boolean) =>
    request<{ show_own_events: boolean }>("/api/v1/self-service/settings", {
      method: "PUT",
      ...json({ show_own_events }),
    }),
};

/** The deep link an end-user prompt opens: /my-requests/new?kind=…&policy=…
 *  &device=…&ref=…. Unknown kinds are dropped rather than trusted. */
export function prefillFromQuery(search: string): Partial<NewServiceRequest> {
  const q = new URLSearchParams(search);
  const out: Partial<NewServiceRequest> = {};
  const kind = q.get("kind");
  if (
    kind === "usb_access" ||
    kind === "dlp_exception" ||
    kind === "software"
  ) {
    out.kind = kind;
  }
  const uuid = /^[0-9a-f-]{36}$/i;
  const policy = q.get("policy");
  if (policy && uuid.test(policy)) out.policy_id = policy;
  const device = q.get("device");
  if (device && uuid.test(device)) out.device_id = device;
  const ref = q.get("ref");
  if (ref) out.source_ref = ref.slice(0, 200);
  const subject = q.get("subject");
  if (subject) out.subject = subject.slice(0, 200);
  return out;
}

/* --- Discovery remediation (PRD 39) ------------------------------------- */

export type RemediationAction =
  | "encrypt"
  | "label"
  | "move"
  | "quarantine"
  | "delete"
  | "notify_owner"
  // A cloud or database connector's own actions: the server routes a
  // connector finding to its connector (remediation_connectors.go).
  | "remove_public_link"
  | "restrict_external"
  | "apply_label";

/** What remediation can do about one cloud or database finding. */
export interface ConnectorFindingRemediation {
  source: "connector";
  connector: { id: string; name: string; kind: string; remediate: boolean };
  available_actions: RemediationAction[];
  owner?: string;
  connector_actions: {
    id: string;
    action: string;
    status: string;
    detail?: string;
    path: string;
    created_at: string;
  }[];
}

export interface RemediationFilter {
  label?: string;
  device_id?: string;
  dataset?: string;
  path_contains?: string;
  finding_ids?: string[];
}

export interface RemediationPreview {
  action: RemediationAction;
  matched: number;
  eligible: number;
  max_targets: number;
  over_limit: boolean;
  sample_paths: string[];
  devices: { device_id: string; hostname: string; os: string; files: number }[];
  skipped: { reason: string; files: number }[];
  needs_approval: boolean;
  undo_days?: number;
  /** "connector" when the files are a cloud or database connector's. */
  source?: "connector";
  connectors?: {
    name: string;
    kind: string;
    remediate: boolean;
    files: number;
  }[];
}

export interface RemediationRow {
  id: string;
  batch_id?: string;
  finding_id?: string;
  device_id: string;
  hostname?: string;
  path: string;
  label: string;
  action: RemediationAction;
  status: string;
  result_path?: string;
  quarantine_id?: string;
  error?: string;
  reason: string;
  requested_by_email?: string;
  created_at: string;
  completed_at?: string;
  undo_until?: string;
  undone_at?: string;
  undoable: boolean;
}

export interface RemediationSettings {
  move_dest_windows: string;
  move_dest_macos: string;
  move_dest_linux: string;
  undo_days: number;
  owner_deadline_days: number;
  max_bulk_targets: number;
}

export interface ExposureRow {
  label: string;
  before: number;
  remediated: number;
  kept: number;
  exposed: number;
}

export const remediationApi = {
  preview: (
    action: RemediationAction,
    filter: RemediationFilter,
    label?: string,
  ) =>
    request<RemediationPreview>("/api/v1/remediation/preview", {
      method: "POST",
      ...json({ action, filter, label }),
    }),
  run: (
    action: RemediationAction,
    filter: RemediationFilter,
    reason: string,
    expectCount: number,
    label?: string,
  ) =>
    request<{ status: string; batch_id: string; approval?: { id: string } }>(
      "/api/v1/remediation/run",
      {
        method: "POST",
        ...json({ action, filter, reason, expect_count: expectCount, label }),
      },
    ),
  actions: (query = "") =>
    request<{ actions: RemediationRow[] }>(
      `/api/v1/remediation/actions${query}`,
    ),
  /** One finding's remediation; for a connector finding, its connector's. */
  finding: (id: string) =>
    request<
      Partial<ConnectorFindingRemediation> & { actions: RemediationRow[] }
    >(`/api/v1/findings/${encodeURIComponent(id)}/remediation`),
  undo: (id: string, reason: string) =>
    request<RemediationRow>(
      `/api/v1/remediation/actions/${encodeURIComponent(id)}/undo`,
      { method: "POST", ...json({ reason }) },
    ),
  exposure: () =>
    request<{ labels: ExposureRow[]; before: number; exposed: number }>(
      "/api/v1/remediation/exposure",
    ),
  settings: () => request<RemediationSettings>("/api/v1/remediation/settings"),
  putSettings: (s: RemediationSettings) =>
    request<RemediationSettings>("/api/v1/remediation/settings", {
      method: "PUT",
      ...json(s),
    }),
};

export const ACTION_LABELS: Record<RemediationAction, string> = {
  encrypt: "Encrypt in place",
  label: "Apply a label",
  move: "Move to the secure folder",
  quarantine: "Quarantine",
  delete: "Delete (needs a second person)",
  notify_owner: "Ask the owner",
  remove_public_link: "Remove the public link",
  restrict_external: "Stop sharing outside the organisation",
  apply_label: "Apply the provider's label",
};

/** The actions an endpoint (device) finding offers. */
export const DEVICE_ACTIONS: RemediationAction[] = [
  "encrypt",
  "label",
  "move",
  "quarantine",
  "delete",
  "notify_owner",
];

/* --- Insider-risk indicators (PRD 4/5) ----------------------------------- */

export interface RepeatOffender {
  user_ref: string;
  user_pseudonymous?: boolean;
  incidents: number;
  channels: string[];
  first_seen: string;
  last_seen: string;
  latest_incident_id: string;
}

export interface Anomaly {
  id: string;
  detector: string;
  title: string;
  user_ref: string;
  user_pseudonymous?: boolean;
  day: string;
  observed: number;
  baseline: number;
  unit: "events" | "megabytes";
  status: "open" | "reviewed" | "dismissed";
  reviewed_by?: string;
  review_note?: string;
}

export interface ChainIncident {
  id: string;
  number?: number;
  channel: string;
  user_ref: string;
  risk_score: number;
  status: string;
  first_seen: string;
  same_person: boolean;
  same_file: boolean;
}

export interface ChainStep {
  event_id: string;
  occurred_at: string;
  channel: string;
  operation: string;
  hostname: string;
  user_ref: string;
  object_path: string;
  verdict: string;
  incident_id?: string;
}

export interface TimelineEntry {
  at: string;
  kind: "event" | "incident" | "anomaly";
  channel?: string;
  operation?: string;
  hostname?: string;
  user_ref?: string;
  object_path?: string;
  sha256?: string;
  verdict?: string;
  label?: string;
  risk_score?: number;
  detector?: string;
  status?: string;
  id: string;
  incident_id?: string;
}

export const insiderApi = {
  repeatOffenders: () =>
    request<{
      people: RepeatOffender[];
      window_days: number;
      threshold: number;
      notice: string;
    }>("/api/v1/insider-risk/repeat-offenders"),
  anomalies: (status = "open") =>
    request<{ anomalies: Anomaly[]; notice: string }>(
      `/api/v1/insider-risk/anomalies?status=${encodeURIComponent(status)}`,
    ),
  detect: () =>
    request<{ new: number }>("/api/v1/insider-risk/anomalies/detect", {
      method: "POST",
    }),
  review: (id: string, status: "reviewed" | "dismissed", note: string) =>
    request<{ id: string; status: string }>(
      `/api/v1/insider-risk/anomalies/${encodeURIComponent(id)}/review`,
      { method: "POST", ...json({ status, note }) },
    ),
  chain: (incidentId: string) =>
    request<{
      incidents: ChainIncident[];
      steps: ChainStep[];
      cross_channel: boolean;
      window_hours: number;
      notice: string;
    }>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/chain`),
  personTimeline: (by: { incident?: string; anomaly?: string }) =>
    request<{
      user_ref: string;
      user_pseudonymous?: boolean;
      entries: TimelineEntry[];
      repeat_offender: boolean;
      days: number;
      notice: string;
    }>(
      `/api/v1/timeline/person?${by.incident ? `incident=${encodeURIComponent(by.incident)}` : `anomaly=${encodeURIComponent(by.anomaly ?? "")}`}`,
    ),
  fileTimeline: (by: { incident?: string; sha256?: string }) =>
    request<{
      sha256: string;
      entries: TimelineEntry[];
      channels: number;
      notice: string;
    }>(
      `/api/v1/timeline/file?${by.sha256 ? `sha256=${encodeURIComponent(by.sha256)}` : `incident=${encodeURIComponent(by.incident ?? "")}`}`,
    ),
};

/** The Rule 23 sentence every insider-risk view shows, in case the server's
 *  copy is not loaded yet. Keep in step with api.RuleNotice. */
export const RULE_23_NOTICE =
  "These are indicators for a person to review, not findings. Nothing here blocks, disciplines or reports anyone on its own; risk changes what the product does only through a policy condition an administrator wrote.";
