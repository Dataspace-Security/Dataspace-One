import { request } from "./api";

/**
 * Employee privacy settings, coaching notes and the employee
 * false-positive count.
 *
 * - Pseudonyms: off by default. While on, lists show "User 7F3A2C" in place
 *   of the person. Only an owner switches them, because turning them off
 *   shows every analyst every name.
 * - Four-eyes reveal (PRD 38): while pseudonyms are on, seeing who a case is
 *   about needs one member to ask, with a reason, and a different member to
 *   approve; the name then shows for the reveal window. On by default; an
 *   owner can switch it off, and then opening a case shows the name.
 * - Coaching: the short "why this matters" notes a block or warn message
 *   links to, in English and Hindi. Shown on the device from text the agent
 *   carries; nothing is fetched to read one. The workspace can switch them
 *   off and reword any note; both reach devices with the next publish.
 * - Employee reports: per policy, how many of its decisions the people it
 *   stopped reported as false positives. Read by the tuning view.
 */

export interface PrivacySettings {
  coaching_enabled: boolean;
  pseudonymise_users: boolean;
  /** False when the deployment has no key-encryption key to seal the
   *  pseudonym key with; the switch cannot be turned on. */
  pseudonyms_available: boolean;
  /** The caller holds people.identify. Under four-eyes it shows nothing. */
  may_identify: boolean;
  /** A name is shown only after a second person approves a request. */
  reveal_requires_approval: boolean;
  /** How long an approved reveal shows the name, in hours (1 to 168). */
  reveal_window_hours: number;
  updated_at?: string;
}

export type RevealStatus =
  | "pending"
  | "approved"
  | "denied"
  | "cancelled"
  | "expired";

export interface RevealRequest {
  id: string;
  incident_id: string;
  requested_by: string;
  requested_by_email?: string;
  reason: string;
  requested_at: string;
  expires_at: string;
  status: RevealStatus;
  decided_by?: string;
  decided_by_email?: string;
  decided_at?: string;
  decision_note?: string;
  reveal_until?: string;
  /** The caller asked. */
  mine: boolean;
  /** The caller may approve or deny it: a different person, signed in. */
  can_decide: boolean;
}

/** One weekly period the agents do not watch, in device-local time. */
export interface MonitoringWindow {
  /** "mon".."sun"; none means every day. */
  days?: string[];
  /** "HH:MM", 24-hour. */
  start: string;
  end: string;
}

/** What the workspace's agents must not watch at all (PRD 38). */
export interface MonitoringScope {
  paths?: string[];
  hosts?: string[];
  windows?: MonitoringWindow[];
  /** Set on save: whether the change went out in a new bundle. */
  bundle_published?: boolean;
}

/** The DPDP employee-monitoring record, generated from the settings. */
export interface RecordOfProcessing {
  generated_at: string;
  workspace: string;
  purpose: string;
  data_subjects: string;
  monitoring: {
    channels: string[];
    every_channel: boolean;
    enabled_policies: number;
    managed_devices: number;
    data_categories: string[];
  };
  evidence: {
    modes: Record<string, number>;
    ai_transcripts: boolean;
    evidence_viewers: string[];
  };
  retention: {
    event_days: number;
    evidence_days: number;
    incident_days: number;
    lake_days: number;
    is_default: boolean;
  };
  identity: {
    pseudonymised: boolean;
    reveal_needs_two_people: boolean;
    reveal_window_hours?: number;
    who_can_reveal: string[];
    see_names_directly: string[];
  };
  exclusions: { paths: string[]; hosts: string[]; windows: MonitoringWindow[] };
  transparency: { notice_published: boolean; contact?: string };
}

export interface IncidentReveals {
  requires_approval: boolean;
  reveal_window_hours: number;
  requests: RevealRequest[];
}

export interface CoachingText {
  title: string;
  text: string;
}

export interface CoachingOverride {
  topic: string;
  text_en: string;
  text_hi: string;
  updated_at: string;
}

export interface CoachingNote {
  topic: string;
  kind: "data" | "situation";
  en: CoachingText;
  hi: CoachingText;
  override?: CoachingOverride;
}

export interface CoachingCatalogue {
  enabled: boolean;
  max_chars: number;
  notes: CoachingNote[];
}

export interface PolicyEmployeeReports {
  policy_id: string;
  policy_name?: string;
  /** Events the employee reported as a false positive in the window. */
  employee_fp_reports: number;
  with_comment: number;
  last_reported_at: string;
}

export const privacyApi = {
  settings: () => request<PrivacySettings>("/api/v1/privacy"),
  setSettings: (
    patch: Partial<
      Pick<
        PrivacySettings,
        | "coaching_enabled"
        | "pseudonymise_users"
        | "reveal_requires_approval"
        | "reveal_window_hours"
      >
    >,
  ) =>
    request<PrivacySettings>("/api/v1/privacy", {
      method: "PUT",
      body: JSON.stringify(patch),
    }),
  coaching: () => request<CoachingCatalogue>("/api/v1/coaching"),
  setCoachingOverride: (topic: string, textEN: string, textHI: string) =>
    request<{ topic: string; text_en: string; text_hi: string }>(
      `/api/v1/coaching/${encodeURIComponent(topic)}`,
      {
        method: "PUT",
        body: JSON.stringify({ text_en: textEN, text_hi: textHI }),
      },
    ),
  /** Opens a case to see who it is about. Audited as a reveal. */
  revealIncident: (id: string) =>
    request<{ user_ref: string; identity_revealed: boolean }>(
      `/api/v1/incidents/${encodeURIComponent(id)}/reveal`,
      { method: "POST", body: "{}" },
    ),
  /** The case's reveal requests, and whether a reveal needs two people. */
  revealRequests: (incidentID: string) =>
    request<IncidentReveals>(
      `/api/v1/incidents/${encodeURIComponent(incidentID)}/reveal-requests`,
    ),
  /** Asks to see who a case is about. Audited; a second person decides. */
  requestReveal: (incidentID: string, reason: string) =>
    request<RevealRequest>(
      `/api/v1/incidents/${encodeURIComponent(incidentID)}/reveal-requests`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),
  /** Every request in the workspace waiting for a second person. */
  pendingReveals: () =>
    request<{ requests: RevealRequest[] }>("/api/v1/reveal-requests"),
  decideReveal: (id: string, approve: boolean, note = "") =>
    request<{ request: RevealRequest; user_ref?: string }>(
      `/api/v1/reveal-requests/${encodeURIComponent(id)}/${approve ? "approve" : "deny"}`,
      { method: "POST", body: JSON.stringify({ note }) },
    ),
  cancelReveal: (id: string) =>
    request<RevealRequest>(
      `/api/v1/reveal-requests/${encodeURIComponent(id)}/cancel`,
      { method: "POST", body: "{}" },
    ),
  monitoringExclusions: () =>
    request<MonitoringScope>("/api/v1/privacy/monitoring-exclusions"),
  setMonitoringExclusions: (scope: MonitoringScope) =>
    request<MonitoringScope>("/api/v1/privacy/monitoring-exclusions", {
      method: "PUT",
      body: JSON.stringify(scope),
    }),
  recordsOfProcessing: () =>
    request<RecordOfProcessing>("/api/v1/privacy/records-of-processing"),
  employeeReports: (days = 30) =>
    request<{ since: string; days: number; policies: PolicyEmployeeReports[] }>(
      `/api/v1/false-positive-reports/summary?days=${days}`,
    ),
};

/** overrideState says what a note's override does to the shipped text. */
export function overrideState(
  note: Pick<CoachingNote, "override">,
): "default" | "english" | "hindi" | "both" {
  const en = !!note.override?.text_en;
  const hi = !!note.override?.text_hi;
  if (en && hi) return "both";
  if (en) return "english";
  if (hi) return "hindi";
  return "default";
}
