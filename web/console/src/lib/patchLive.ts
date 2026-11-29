import { request } from "./api";
import type { PatchDeployment } from "./api";
import type { PatchTone } from "./patch";
import { severityLabel } from "./patchNeeded";

/**
 * The one Patches page: types mirroring internal/server/patch (compliance.go,
 * kev.go, rules.go, settings.go, controls.go, fleetrings.go) and the pure
 * rules the page and Home apply to them. The server computes every number;
 * nothing here recomputes compliance, so Home, the page header and the device
 * page show the same figure.
 */

/* --- Wire types -------------------------------------------------------- */

export interface PatchCompliance {
  /** Compliant of total, rounded; null when there are no devices. */
  percent: number | null;
  compliant: number;
  total: number;
  missing: number;
  unknown: number;
  not_reporting: number;
  excepted: number;
  approved_packages: number;
  kev_outstanding: number;
  reboot_pending: number;
  freshness_hours: number;
  group?: string;
  computed_at: string;
}

export interface KEVEntry {
  cve: string;
  vendor_project: string;
  product: string;
  vulnerability_name: string;
  date_added?: string;
  due_date?: string;
  known_ransomware?: string;
}

export interface PatchPromotion {
  ring: number;
  ring_name: string;
  soaked: boolean;
  soak_ends_at?: string;
  considered: number;
  succeeded: number;
  failed: number;
  success_pct: number;
  promote: boolean;
  awaiting_person?: boolean;
  outside_window?: boolean;
  reason: string;
}

export interface PatchDeploymentRef {
  deployment_id: string;
  name: string;
  state: string;
  state_reason: string;
  current_ring: number;
  rings: number;
  ring_name: string;
  ring_mode: string;
  speed: string;
  source: string;
  counts: Record<string, number>;
  promotion?: PatchPromotion;
}

export type UpdateStatus =
  | "needed"
  | "approved"
  | "deploying"
  | "installed"
  | "failed"
  | "deferred"
  | "not_applicable";

export interface PatchUpdate {
  package_id: string;
  title: string;
  vendor: string;
  /** windows, macos or linux, from the signed manifest (gaps-p7); absent
   *  from an older server or a manifest that names none. */
  os?: string;
  kind: string;
  version: string;
  kb: string;
  severity: string;
  classification: string;
  /** quarantined | approved */
  package_state: string;
  approvals: number;
  approved_by: string[];
  approvals_required: number;
  release_date: string;
  created_at: string;
  cves: string[];
  kev: KEVEntry[];
  kev_due?: string;
  status: UpdateStatus;
  applicable: number;
  missing: number;
  unconfirmed: number;
  installed: number;
  excepted: number;
  groups: string[];
  deployment?: PatchDeploymentRef;
  deferred_until?: string;
  defer_reason?: string;
  controls: number;
}

export interface KEVImport {
  id: string;
  catalog_version: string;
  date_released: string;
  entries: number;
  skipped?: number;
  sha256: string;
  imported_by: string;
  imported_at: string;
}

export interface PatchUpdates {
  compliance: PatchCompliance;
  updates: PatchUpdate[];
  groups: string[];
  classifications: string[];
  /** OSes among the updates, for the OS filter (gaps-p7). */
  oses?: string[];
  kev_import: KEVImport | null;
}

export interface AutoApproveRule {
  id: string;
  name: string;
  enabled: boolean;
  classifications: string[];
  severities: string[];
  kev_only: boolean;
  delay_hours: number;
  max_ring: number;
  max_ring_name: string;
  speed: string;
  created_by: string;
  created_at: string;
  last_run_at?: string;
  last_result?: string;
}

export type RuleInput = Pick<
  AutoApproveRule,
  | "name"
  | "enabled"
  | "classifications"
  | "severities"
  | "kev_only"
  | "delay_hours"
  | "max_ring"
  | "speed"
>;

export interface RebootSettings {
  configured: boolean;
  /** never | window | deferrable */
  mode: string;
  max_deferrals: number;
  max_defer_hours: number;
  defer_step_minutes: number;
  window_start: string;
  window_end: string;
  countdown_minutes: number;
  updated_by?: string;
  updated_at?: string;
}

export interface CompensatingControl {
  id: string;
  cve: string;
  package_id: string;
  endpoint_ids: string[];
  control: string;
  description: string;
  owner: string;
  review_date: string;
  created_by: string;
  created_at: string;
  retired_at?: string;
  /** active | review_overdue | retired */
  status: string;
}

export type ControlInput = Pick<
  CompensatingControl,
  | "cve"
  | "package_id"
  | "endpoint_ids"
  | "control"
  | "description"
  | "owner"
  | "review_date"
>;

export interface DevicePatchStatus {
  endpoint_id: string;
  hostname: string;
  groups: string[];
  /** compliant | missing | unknown */
  state: string;
  reason: string;
  missing: string[];
  excepted: string[];
  inventory_at?: string;
  last_seen?: string;
  reboot_pending: boolean;
  reboot_pending_since?: string;
  reboot_deferrals: number;
  reboot_forced_at?: string;
  missing_patches: PatchUpdate[];
  excepted_patches: PatchUpdate[];
}

/** 202 from a change that went behind a second person. */
export interface PendingChange {
  approval_id: string;
  status: string;
  message: string;
}

/* --- API ----------------------------------------------------------------- */

const enc = encodeURIComponent;
const groupQuery = (group?: string) =>
  group ? `?group=${encodeURIComponent(group)}` : "";

export const patchLiveApi = {
  compliance: (group?: string) =>
    request<PatchCompliance>(`/api/v1/patch/compliance${groupQuery(group)}`),
  updates: (group?: string) =>
    request<PatchUpdates>(`/api/v1/patch/updates${groupQuery(group)}`),
  setMeta: (id: string, meta: { classification?: string; cves?: string[] }) =>
    request(`/api/v1/patch/packages/${enc(id)}/meta`, {
      method: "PUT",
      body: JSON.stringify(meta),
    }),
  defer: (id: string, until: string, reason: string) =>
    request(`/api/v1/patch/packages/${enc(id)}/defer`, {
      method: "POST",
      body: JSON.stringify({ until, reason }),
    }),
  clearDeferral: (id: string, reason: string) =>
    request(`/api/v1/patch/packages/${enc(id)}/defer`, {
      method: "POST",
      body: JSON.stringify({ clear: true, reason }),
    }),
  expedite: (id: string, reason: string) =>
    request<{ deployment?: PatchDeployment } & Partial<PendingChange>>(
      `/api/v1/patch/packages/${enc(id)}/expedite`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),
  pull: (id: string, toRing: number, reason: string) =>
    request<{ cancelled: number; kept: number; deployment: PatchDeployment }>(
      `/api/v1/patch/deployments/${enc(id)}/pull`,
      { method: "POST", body: JSON.stringify({ to_ring: toRing, reason }) },
    ),
  /** The CISA file is JSON, so it is sent as the body as it is. */
  importKEV: (file: Blob) =>
    file
      .text()
      .then((text) =>
        request<KEVImport>("/api/v1/patch/kev", { method: "POST", body: text }),
      ),
  rules: () =>
    request<{ rules: AutoApproveRule[] }>("/api/v1/patch/rules").then(
      (r) => r.rules,
    ),
  createRule: (r: RuleInput) =>
    request<AutoApproveRule>("/api/v1/patch/rules", {
      method: "POST",
      body: JSON.stringify(r),
    }),
  updateRule: (id: string, r: RuleInput) =>
    request<AutoApproveRule>(`/api/v1/patch/rules/${enc(id)}`, {
      method: "PUT",
      body: JSON.stringify(r),
    }),
  deleteRule: (id: string) =>
    request<void>(`/api/v1/patch/rules/${enc(id)}`, { method: "DELETE" }),
  reboot: () => request<RebootSettings>("/api/v1/patch/settings/reboot"),
  setReboot: (r: Omit<RebootSettings, "configured">) =>
    request<RebootSettings>("/api/v1/patch/settings/reboot", {
      method: "PUT",
      body: JSON.stringify(r),
    }),
  controls: (all = false) =>
    request<{ controls: CompensatingControl[]; kinds: Record<string, string> }>(
      `/api/v1/patch/controls${all ? "?all=1" : ""}`,
    ),
  createControl: (c: ControlInput) =>
    request<CompensatingControl>("/api/v1/patch/controls", {
      method: "POST",
      body: JSON.stringify(c),
    }),
  updateControl: (id: string, c: ControlInput) =>
    request<CompensatingControl>(`/api/v1/patch/controls/${enc(id)}`, {
      method: "PUT",
      body: JSON.stringify(c),
    }),
  retireControl: (id: string, reason: string) =>
    request<CompensatingControl>(`/api/v1/patch/controls/${enc(id)}/retire`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  device: (id: string) =>
    request<DevicePatchStatus>(`/api/v1/patch/devices/${enc(id)}`),
};

/* --- Filters and deep links -------------------------------------------- */

export const STATUSES: readonly UpdateStatus[] = [
  "needed",
  "approved",
  "deploying",
  "installed",
  "failed",
  "deferred",
];

export interface UpdateFilter {
  /** "" = every status that still matters (not "not applicable"). */
  status: string;
  severity: string;
  classification: string;
  group: string;
}

export const DEFAULT_FILTER: UpdateFilter = {
  status: "needed",
  severity: "",
  classification: "",
  group: "",
};

/** The Patches page's tabs, each its own address under /patches/. */
export const PATCH_TABS = [
  "needed",
  "deployments",
  "approvals",
  "automation",
  "catalogue",
] as const;
export type PatchTab = (typeof PATCH_TABS)[number];

export function isPatchTab(v: string | undefined): v is PatchTab {
  return (PATCH_TABS as readonly string[]).includes(v ?? "");
}

/**
 * The old sub-pages, each onto the tab that now holds what it showed, so a
 * bookmark or an old link still lands on what it meant.
 */
export const LEGACY_VIEWS: Readonly<Record<string, PatchTab>> = {
  needed: "needed",
  catalog: "catalogue",
  approve: "approvals",
  deploy: "deployments",
};

/** The address a legacy sub-page redirects to. */
export function legacyRedirect(view: string): string {
  return `/patches/${LEGACY_VIEWS[view] ?? "needed"}`;
}

/** The filter a URL's query string describes. */
export function filterFromQuery(params: URLSearchParams): UpdateFilter {
  return {
    status: params.get("status") ?? DEFAULT_FILTER.status,
    severity: params.get("severity") ?? "",
    classification: params.get("classification") ?? "",
    group: params.get("group") ?? "",
  };
}

/** The query string for a filter (defaults left out). */
export function filterToQuery(f: UpdateFilter): URLSearchParams {
  const q = new URLSearchParams();
  if (f.status !== DEFAULT_FILTER.status) q.set("status", f.status);
  if (f.severity) q.set("severity", f.severity);
  if (f.classification) q.set("classification", f.classification);
  if (f.group) q.set("group", f.group);
  return q;
}

/**
 * The rows a filter shows. Status "all" is every patch the fleet could
 * need, "not applicable" included; "" is every status but that one. The
 * device-group filter is applied by the server (it changes the counts), so
 * it is not re-applied here.
 */
export function filterUpdates(
  rows: readonly PatchUpdate[],
  f: UpdateFilter,
): PatchUpdate[] {
  return rows.filter((r) => {
    if (f.status === "all") {
      // everything
    } else if (f.status === "") {
      if (r.status === "not_applicable") return false;
    } else if (r.status !== f.status) {
      return false;
    }
    if (f.severity && r.severity.toLowerCase() !== f.severity) return false;
    if (f.classification && r.classification !== f.classification) return false;
    return true;
  });
}

/**
 * The Needed list's search, over the rows already loaded: a package's
 * title, KB, vendor, id or any of its CVEs, case-insensitive. Blank keeps
 * every row.
 */
export function searchUpdates(
  rows: readonly PatchUpdate[],
  query: string,
): PatchUpdate[] {
  const q = query.trim().toLowerCase();
  if (!q) return [...rows];
  return rows.filter((r) =>
    [r.title, r.kb, r.vendor, r.package_id, ...r.cves].some((v) =>
      (v ?? "").toLowerCase().includes(q),
    ),
  );
}

/** How many rows each status has, for the filter's counts. */
export function statusCounts(
  rows: readonly PatchUpdate[],
): Record<string, number> {
  const out: Record<string, number> = {};
  for (const r of rows) out[r.status] = (out[r.status] ?? 0) + 1;
  return out;
}

/* --- Words and tones ----------------------------------------------------- */

const STATUS_LABELS: Record<string, string> = {
  needed: "Needed",
  approved: "Approved",
  deploying: "Deploying",
  installed: "Installed",
  failed: "Failed",
  deferred: "Deferred",
  not_applicable: "Not applicable",
  all: "All",
};

export function statusLabel(s: string): string {
  return STATUS_LABELS[s] ?? s;
}

export function statusTone(s: string): PatchTone {
  switch (s) {
    case "installed":
      return "good";
    case "failed":
      return "critical";
    case "needed":
      return "serious";
    case "deferred":
      return "warning";
    default:
      return "info";
  }
}

const CLASS_LABELS: Record<string, string> = {
  security: "Security",
  critical: "Critical",
  feature: "Feature",
  driver: "Driver",
  third_party: "Third-party",
};

/** The classifications in the console's order. */
export const CLASSIFICATIONS = Object.keys(CLASS_LABELS);

export function classificationLabel(c: string): string {
  return CLASS_LABELS[c] ?? c;
}

/** "Installed on 3 of 5, 1 not confirmed" for a row. */
export function coverageLine(r: PatchUpdate): string {
  if (r.applicable === 0) return "applies to no device";
  const parts = [`missing on ${r.missing} of ${r.applicable}`];
  if (r.unconfirmed > 0) parts.push(`${r.unconfirmed} not confirmed yet`);
  if (r.excepted > 0) parts.push(`${r.excepted} under a compensating control`);
  return parts.join(" · ");
}

/** What the row's actions are, given its state and the caller's rights. */
export function rowActions(
  r: PatchUpdate,
  can: { approve: boolean; deploy: boolean },
): ("approve" | "deploy" | "defer" | "expedite")[] {
  const out: ("approve" | "deploy" | "defer" | "expedite")[] = [];
  const open = r.status !== "installed" && r.status !== "not_applicable";
  if (can.approve && r.package_state === "quarantined" && open)
    out.push("approve");
  if (
    can.deploy &&
    r.package_state === "approved" &&
    (r.status === "approved" ||
      r.status === "failed" ||
      r.status === "deferred")
  )
    out.push("deploy");
  if (can.approve && open && r.status !== "deploying") out.push("defer");
  if (can.deploy && r.kev.length > 0 && open) out.push("expedite");
  return out;
}

/** "KEV: due 11 Dec" for the badge's title, or "" for a non-KEV patch. */
export function kevLine(r: Pick<PatchUpdate, "kev" | "kev_due">): string {
  if (r.kev.length === 0) return "";
  const cves = r.kev.map((k) => k.cve).join(", ");
  const ransom = r.kev.some((k) => k.known_ransomware === "Known")
    ? " · used by ransomware"
    : "";
  return `Known exploited (CISA KEV): ${cves}${r.kev_due ? ` · CISA due ${r.kev_due}` : ""}${ransom}`;
}

/**
 * The header's headline: "82% fully patched" or why there is no figure.
 * A figure only means something against a catalogue: with no approved
 * package yet, every device is vacuously "compliant", and "100% fully
 * patched" would be a 100 on an empty exam.
 */
export function complianceHeadline(c: PatchCompliance): string {
  if (c.total === 0) return "No devices yet";
  if (c.approved_packages === 0) return "No catalogue yet";
  if (c.percent === null) return "No figure yet";
  return `${c.percent}% fully patched`;
}

/**
 * The compliance tile: a percentage only when there is one to give. With
 * no devices, no approved patch or no figure yet the value is "—" and the
 * caption says why, in three words.
 */
export function complianceKpi(c: PatchCompliance): {
  value: string;
  note: string;
} {
  if (c.total === 0) return { value: "—", note: "No devices yet" };
  if (c.approved_packages === 0)
    return { value: "—", note: "No catalogue yet" };
  if (c.percent === null) return { value: "—", note: "No figure yet" };
  return { value: `${c.percent}%`, note: complianceDetail(c) };
}

/** The header's detail line. */
export function complianceDetail(c: PatchCompliance): string {
  if (c.total === 0) return "Devices appear here once they are enrolled.";
  if (c.approved_packages === 0)
    return "There is no approved patch to be missing yet: the catalogue is empty.";
  const parts = [
    `${c.compliant} of ${c.total} devices have every approved patch`,
  ];
  if (c.missing > 0) parts.push(`${c.missing} missing one`);
  if (c.unknown > 0)
    parts.push(
      `${c.unknown} not confirmed (no fresh inventory${c.not_reporting > 0 ? `, ${c.not_reporting} never reported` : ""})`,
    );
  if (c.excepted > 0)
    parts.push(`${c.excepted} compliant under a compensating control`);
  return parts.join(" · ");
}

export function complianceTone(c: PatchCompliance): PatchTone {
  if (c.percent === null || c.approved_packages === 0) return "info";
  if (c.percent >= 90) return "good";
  if (c.percent >= 60) return "warning";
  return "critical";
}

/** A device's restart line for the device drawer. */
export function rebootLine(
  d: Pick<
    DevicePatchStatus,
    | "reboot_pending"
    | "reboot_pending_since"
    | "reboot_deferrals"
    | "reboot_forced_at"
  >,
): string {
  if (!d.reboot_pending) return "No restart pending";
  if (d.reboot_forced_at) return "Restart scheduled";
  const deferred =
    d.reboot_deferrals > 0
      ? `, put off ${d.reboot_deferrals} time${d.reboot_deferrals === 1 ? "" : "s"}`
      : "";
  return `Restart pending${deferred}`;
}

const CONTROL_STATUS: Record<string, [string, PatchTone]> = {
  active: ["Active", "good"],
  review_overdue: ["Review overdue", "critical"],
  retired: ["Retired", "info"],
};

export function controlStatusLabel(s: string): string {
  return CONTROL_STATUS[s]?.[0] ?? s;
}

export function controlStatusTone(s: string): PatchTone {
  return CONTROL_STATUS[s]?.[1] ?? "info";
}

/** The fleet rings, as the Rollout page names them. Names only: the
 *  1/10/50% figures are hash cutoffs, not shares of the fleet. */
export const FLEET_RINGS = [
  "pilot",
  "canary",
  "early",
  "broad",
  "general",
] as const;

/** "Critical security updates to the pilot ring after 24 h". */
export function ruleSummary(r: RuleInput): string {
  const sev = r.severities.length
    ? r.severities.map(severityLabel).join(" or ") + " "
    : "";
  const cls = r.classifications.length
    ? r.classifications
        .map((c) => classificationLabel(c).toLowerCase())
        .join(" or ") + " updates"
    : "updates";
  const kev = r.kev_only ? " that fix a known-exploited CVE" : "";
  const ring = FLEET_RINGS[r.max_ring] ?? `ring ${r.max_ring}`;
  const delay = r.delay_hours > 0 ? ` after ${r.delay_hours} h` : " at once";
  return `${sev}${cls}${kev} to the ${ring} ring${delay}`;
}
