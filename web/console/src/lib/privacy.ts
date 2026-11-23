import { request } from "./api";

/**
 * Employee privacy settings, coaching notes and the employee
 * false-positive count.
 *
 * - Pseudonyms: off by default. While on, lists show "User 7F3A2C" until an
 *   analyst opens or assigns the case (audited as a reveal). Only an owner
 *   switches them, because turning them off shows every analyst every name.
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
  /** The caller sees real names whatever the setting (people.identify). */
  may_identify: boolean;
  updated_at?: string;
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
      Pick<PrivacySettings, "coaching_enabled" | "pseudonymise_users">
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
