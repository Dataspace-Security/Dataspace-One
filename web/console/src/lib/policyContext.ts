/**
 * Policy context conditions (PRD 3.2), scheduled activation and conflict
 * warnings (PRD 3.1), and the classification lifecycle (PRD 1.4): the guided
 * editor's form fields for them, the mapping to and from the stored document,
 * and the API calls their settings pages make.
 *
 * Kept beside policyForm.ts rather than inside it so the two can be read on
 * their own: policyForm owns the clause order and pass-through contract, and
 * calls in here for the context clauses (contextClauses, absorbContext) and
 * the schedule keys (scheduleKeys, readSchedule).
 */
import { request } from "./api";

type Raw = Record<string, unknown>;

export const WEEK_DAYS = [
  "mon",
  "tue",
  "wed",
  "thu",
  "fri",
  "sat",
  "sun",
] as const;
export const DAY_LABELS: Record<string, string> = {
  mon: "Mon",
  tue: "Tue",
  wed: "Wed",
  thu: "Thu",
  fri: "Fri",
  sat: "Sat",
  sun: "Sun",
};
export const RISK_BANDS = ["low", "medium", "high", "critical"] as const;
export const COMPLIANCE_CHECKS = [
  "disk_encryption",
  "agent_healthy",
  "os_patched",
] as const;
export const COMPLIANCE_LABELS: Record<string, string> = {
  disk_encryption: "Disk encryption on",
  agent_healthy: "Agent healthy",
  os_patched: "OS patched recently",
};

export interface TimeWindowRow {
  days: string[];
  start: string;
  end: string;
}

/** The context fields of the editor's state (EditorState extends this). */
export interface ContextState {
  /** time.business_hours: "" any time, inside or outside the working week. */
  businessHours: "" | "inside" | "outside";
  /** time.windows: the rule's own weekly windows, device-local. */
  timeWindows: TimeWindowRow[];
  /**
   * network: "" anywhere; "on" or "off" the corporate network; "not_on" is
   * not{on}, which also catches a device that cannot tell.
   */
  network: "" | "on" | "off" | "not_on";
  locationSites: string[];
  locationCountries: string[];
  /** risk.min_band; "" for any risk. */
  minRisk: string;
  complianceChecks: string[];
  /** fails: the device fails any check; passes: it passes them all. */
  complianceMode: "fails" | "passes";
  ownerUsers: string[];
  /** Directory groups as the owning department (owner.groups). */
  ownerGroups: string[];
  /** Scheduled activation, RFC 3339 or "". */
  activeFrom: string;
  activeUntil: string;
}

export function emptyContextState(): ContextState {
  return {
    businessHours: "",
    timeWindows: [],
    network: "",
    locationSites: [],
    locationCountries: [],
    minRisk: "",
    complianceChecks: [],
    complianceMode: "fails",
    ownerUsers: [],
    ownerGroups: [],
    activeFrom: "",
    activeUntil: "",
  };
}

/** The clauses the context fields produce, keyed for buildMatch's ordering. */
export function contextClauses(s: ContextState): Array<[string, Raw]> {
  const out: Array<[string, Raw]> = [];
  const windows = s.timeWindows.filter((w) => w.start && w.end);
  if (s.businessHours || windows.length) {
    const time: Raw = {};
    if (s.businessHours) time.business_hours = s.businessHours === "inside";
    if (windows.length) {
      time.windows = windows.map((w) => {
        const row: Raw = { start: w.start, end: w.end };
        if (w.days.length) row.days = w.days;
        return row;
      });
    }
    out.push(["time", { time }]);
  }
  if (s.network === "on")
    out.push(["network", { network: { corporate: true } }]);
  if (s.network === "off")
    out.push(["network", { network: { corporate: false } }]);
  if (s.network === "not_on") {
    out.push(["network", { not: { network: { corporate: true } } }]);
  }
  if (s.locationSites.length || s.locationCountries.length) {
    const location: Raw = {};
    if (s.locationSites.length) location.sites = s.locationSites;
    if (s.locationCountries.length) {
      location.countries = s.locationCountries.map((c) => c.toUpperCase());
    }
    out.push(["location", { location }]);
  }
  if (s.minRisk) out.push(["risk", { risk: { min_band: s.minRisk } }]);
  if (s.complianceChecks.length) {
    out.push([
      "compliance",
      {
        compliance: {
          checks: s.complianceChecks,
          compliant: s.complianceMode === "passes",
        },
      },
    ]);
  }
  if (s.ownerUsers.length || s.ownerGroups.length) {
    const owner: Raw = {};
    if (s.ownerUsers.length) owner.users = s.ownerUsers;
    if (s.ownerGroups.length) owner.groups = s.ownerGroups;
    out.push(["owner", { owner }]);
  }
  return out;
}

function isObject(v: unknown): v is Raw {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function strList(v: unknown): string[] | undefined {
  if (v === undefined) return [];
  return Array.isArray(v) && v.every((x) => typeof x === "string")
    ? (v as string[])
    : undefined;
}

function only(o: Raw, allowed: readonly string[]): boolean {
  return Object.keys(o).every((k) => allowed.includes(k));
}

/**
 * Tries to read one top-level clause as a context clause. Returns its key,
 * undefined when it is a context clause the form cannot show (it then passes
 * through), or null when it is not a context clause at all.
 */
export function absorbContext(
  c: Raw,
  s: ContextState,
  used: Set<string>,
): string | undefined | null {
  const keys = Object.keys(c).filter(
    (k) => c[k] !== undefined && c[k] !== null,
  );
  if (keys.length !== 1) return null;
  const key = keys[0]!;
  const v = c[key];
  switch (key) {
    case "time": {
      if (
        !isObject(v) ||
        !only(v, ["business_hours", "windows"]) ||
        used.has("time")
      )
        return undefined;
      const rows: TimeWindowRow[] = [];
      if (v.windows !== undefined) {
        if (!Array.isArray(v.windows)) return undefined;
        for (const w of v.windows) {
          if (!isObject(w) || !only(w, ["days", "start", "end"]))
            return undefined;
          const days = strList(w.days);
          if (!days || typeof w.start !== "string" || typeof w.end !== "string")
            return undefined;
          rows.push({ days, start: w.start, end: w.end });
        }
      }
      if (
        v.business_hours !== undefined &&
        typeof v.business_hours !== "boolean"
      )
        return undefined;
      used.add("time");
      s.businessHours =
        v.business_hours === undefined
          ? ""
          : v.business_hours
            ? "inside"
            : "outside";
      s.timeWindows = rows;
      return "time";
    }
    case "network": {
      if (
        !isObject(v) ||
        !only(v, ["corporate"]) ||
        typeof v.corporate !== "boolean" ||
        used.has("network")
      ) {
        return undefined;
      }
      used.add("network");
      s.network = v.corporate ? "on" : "off";
      return "network";
    }
    case "not": {
      // Only not{network: corporate true} is a context clause; every other
      // not is the rest of the form's to read.
      if (!isObject(v) || Object.keys(v).join() !== "network") return null;
      const n = v.network;
      if (
        !isObject(n) ||
        !only(n, ["corporate"]) ||
        n.corporate !== true ||
        used.has("network")
      ) {
        return undefined;
      }
      used.add("network");
      s.network = "not_on";
      return "network";
    }
    case "location": {
      if (
        !isObject(v) ||
        !only(v, ["sites", "countries"]) ||
        used.has("location")
      )
        return undefined;
      const sites = strList(v.sites);
      const countries = strList(v.countries);
      if (!sites || !countries) return undefined;
      used.add("location");
      s.locationSites = sites;
      s.locationCountries = countries;
      return "location";
    }
    case "risk": {
      if (
        !isObject(v) ||
        !only(v, ["min_band"]) ||
        typeof v.min_band !== "string" ||
        used.has("risk")
      ) {
        return undefined;
      }
      used.add("risk");
      s.minRisk = v.min_band;
      return "risk";
    }
    case "compliance": {
      if (
        !isObject(v) ||
        !only(v, ["checks", "compliant"]) ||
        used.has("compliance")
      )
        return undefined;
      const checks = strList(v.checks);
      if (!checks || typeof v.compliant !== "boolean") return undefined;
      used.add("compliance");
      s.complianceChecks = checks;
      s.complianceMode = v.compliant ? "passes" : "fails";
      return "compliance";
    }
    case "owner": {
      if (!isObject(v) || !only(v, ["users", "groups"]) || used.has("owner"))
        return undefined;
      const users = strList(v.users);
      const groups = strList(v.groups);
      if (!users || !groups) return undefined;
      used.add("owner");
      s.ownerUsers = users;
      s.ownerGroups = groups;
      return "owner";
    }
    default:
      return null;
  }
}

/** Document-level keys the schedule writes. */
export const SCHEDULE_KEYS = ["active_from", "active_until"] as const;

/** The schedule keys for buildDocument; omitted when unset (omitempty). */
export function scheduleKeys(s: ContextState): Raw {
  const out: Raw = {};
  if (s.activeFrom) out.active_from = s.activeFrom;
  if (s.activeUntil) out.active_until = s.activeUntil;
  return out;
}

/** Reads the schedule from a stored document into the state. */
export function readSchedule(doc: Raw, s: ContextState): void {
  if (typeof doc.active_from === "string") s.activeFrom = doc.active_from;
  if (typeof doc.active_until === "string") s.activeUntil = doc.active_until;
}

/** Problems the form can see before the server does. */
export function contextProblems(s: ContextState): string[] {
  const out: string[] = [];
  const clock = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;
  for (const w of s.timeWindows) {
    if ((w.start || w.end) && (!clock.test(w.start) || !clock.test(w.end))) {
      out.push("A time window needs a start and an end as 24-hour HH:MM.");
      break;
    }
  }
  for (const c of s.locationCountries) {
    if (!/^[A-Za-z]{2}$/.test(c)) {
      out.push(`“${c}” is not a two-letter country code.`);
      break;
    }
  }
  if (
    s.activeFrom &&
    s.activeUntil &&
    Date.parse(s.activeUntil) <= Date.parse(s.activeFrom)
  ) {
    out.push("The schedule ends before it starts.");
  }
  return out;
}

/** Plain words for the context, for the step summary. */
export function contextSummary(s: ContextState): string[] {
  const parts: string[] = [];
  if (s.businessHours === "inside") parts.push("in business hours");
  if (s.businessHours === "outside") parts.push("outside business hours");
  if (s.timeWindows.length)
    parts.push(
      `${s.timeWindows.length} time window${s.timeWindows.length === 1 ? "" : "s"}`,
    );
  if (s.network === "on") parts.push("on the corporate network");
  if (s.network === "off") parts.push("off the corporate network");
  if (s.network === "not_on")
    parts.push("not known to be on the corporate network");
  if (s.locationSites.length || s.locationCountries.length) {
    parts.push(`at ${[...s.locationSites, ...s.locationCountries].join(", ")}`);
  }
  if (s.minRisk) parts.push(`user risk ${s.minRisk} or higher`);
  if (s.complianceChecks.length) {
    parts.push(
      s.complianceMode === "fails"
        ? "non-compliant devices"
        : "compliant devices",
    );
  }
  if (s.ownerUsers.length || s.ownerGroups.length)
    parts.push("files owned by named people");
  return parts;
}

/** datetime-local value for an RFC 3339 time, in the browser's zone. */
export function toLocalInput(rfc3339: string): string {
  if (!rfc3339) return "";
  const d = new Date(rfc3339);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** RFC 3339 (UTC) for a datetime-local value, "" when empty or invalid. */
export function fromLocalInput(local: string): string {
  if (!local) return "";
  const d = new Date(local);
  return Number.isNaN(d.getTime())
    ? ""
    : d.toISOString().replace(/\.\d{3}Z$/, "Z");
}

// --- Conflict analysis ------------------------------------------------------

export interface PolicyFinding {
  kind: "shadowed" | "contradictory";
  policy_id: string;
  policy_name: string;
  other_id: string;
  other_name: string;
  message: string;
}

export interface PolicySchedule {
  active_from?: string;
  active_until?: string;
  state: "scheduled" | "active" | "expired";
}

export interface PolicyAnalysis {
  findings: PolicyFinding[];
  schedules: Record<string, PolicySchedule>;
}

export const SCHEDULE_STATE_LABEL: Record<PolicySchedule["state"], string> = {
  scheduled: "Scheduled",
  active: "In its window",
  expired: "Schedule ended",
};

/** The warnings that involve one policy. */
export function findingsFor(
  findings: PolicyFinding[],
  id: string,
): PolicyFinding[] {
  return findings.filter((f) => f.policy_id === id || f.other_id === id);
}

// --- Settings ---------------------------------------------------------------

export interface CorporateSubnet {
  cidr: string;
  site?: string;
  country?: string;
}

export interface PolicyContextSettings {
  configured: boolean;
  business_days: string[];
  business_start: string;
  business_end: string;
  business_timezone: string;
  corporate_subnets: CorporateSubnet[];
  dns_suffixes: string[];
  vpn_interfaces: string[];
  sites: { name: string; country: string }[];
  patch_max_age_days: number;
  updated_at?: string;
}

export interface ClassificationSettings {
  label_inheritance: boolean;
  review_days: number | null;
  downgrade_approval: boolean;
  updated_at?: string;
}

export interface ClassificationRule {
  id: string;
  name: string;
  label: string;
  users: string[];
  groups: string[];
  processes: string[];
  enabled: boolean;
}

export interface FileLabel {
  id: string;
  device_id: string;
  hostname?: string;
  path: string;
  sha256?: string;
  label: string;
  source: string;
  set_by_email?: string;
  justification?: string;
  review_due_at?: string;
  reviewed_at?: string;
  updated_at: string;
  expired: boolean;
}

export interface LabelChange {
  id: string;
  device_id: string;
  hostname?: string;
  path: string;
  sha256?: string;
  from_label?: string;
  to_label: string;
  source: string;
  rule_id?: string;
  inherited_from?: string;
  actor: string;
  justification?: string;
  change_approval_id?: string;
  occurred_at: string;
}

export const LABEL_SOURCE_LABEL: Record<string, string> = {
  content: "Content",
  floor: "Label file or vendor label",
  rule: "Classification rule",
  inherited: "Copied from a labelled file",
  manual: "Set in the console",
  review: "Reviewed and kept",
};

export const contextApi = {
  analysis: () => request<PolicyAnalysis>("/api/v1/policies/analysis"),
  settings: () =>
    request<PolicyContextSettings>("/api/v1/settings/policy-context"),
  saveSettings: (s: Omit<PolicyContextSettings, "configured" | "updated_at">) =>
    request<PolicyContextSettings>("/api/v1/settings/policy-context", {
      method: "PUT",
      body: JSON.stringify(s),
    }),
};

export const classificationApi = {
  settings: () =>
    request<ClassificationSettings>("/api/v1/classification/settings"),
  saveSettings: (s: {
    label_inheritance: boolean;
    review_days: number | null;
  }) =>
    request<ClassificationSettings>("/api/v1/classification/settings", {
      method: "PUT",
      body: JSON.stringify(s),
    }),
  rules: () =>
    request<{ rules: ClassificationRule[] }>(
      "/api/v1/classification/rules",
    ).then((r) => r.rules),
  saveRule: (r: Omit<ClassificationRule, "id"> & { id?: string }) =>
    request<ClassificationRule>(
      r.id
        ? `/api/v1/classification/rules/${r.id}`
        : "/api/v1/classification/rules",
      { method: r.id ? "PUT" : "POST", body: JSON.stringify(r) },
    ),
  deleteRule: (id: string) =>
    request<{ deleted: boolean }>(`/api/v1/classification/rules/${id}`, {
      method: "DELETE",
    }),
  history: (q: { device_id?: string; path?: string; sha256?: string }) => {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(q)) if (v) params.set(k, v);
    return request<{ history: LabelChange[]; current: FileLabel | null }>(
      `/api/v1/labels/history?${params.toString()}`,
    );
  },
  reviews: (expired = false) =>
    request<{ labels: FileLabel[]; expired: number }>(
      `/api/v1/labels/reviews${expired ? "?expired=true" : ""}`,
    ),
  review: (id: string, nextReviewAt: string | null, note: string) =>
    request<FileLabel>(`/api/v1/labels/${id}/review`, {
      method: "POST",
      body: JSON.stringify({ next_review_at: nextReviewAt, note }),
    }),
};
