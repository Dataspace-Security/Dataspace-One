import { request } from "./api";

/** A site whose devices share downloaded packages with each other. */
export interface PeerSharingSite {
  site: string;
  port: number;
  cache_mb: number;
  devices: number;
  updated_at?: string;
  updated_by?: string;
}

/** A device serving package bytes to the other devices at its site. */
export interface PatchRelay {
  device_id: string;
  hostname: string;
  site: string;
  port: number;
  gateway: boolean;
  cache_mb: number;
  /** The address it last reported; empty until it has. */
  address?: string;
  /** Where peers fetch from; empty while the address is unknown. */
  url?: string;
  created_at?: string;
  created_by?: string;
}
import type { PatchDeployment, PatchPrestage } from "./api";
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

/** The points each part of the priority score contributed. */
export interface PriorityFactors {
  kev: number;
  cvss: number;
  epss: number;
  criticality: number;
  breadth: number;
  cvss_from_severity?: boolean;
  asset?: string;
}

/**
 * One line naming why a patch scored what it did, e.g.
 * "KEV 30 · CVSS 24.5 · EPSS 19 · critical device 15 · 3 devices 2". Parts
 * that added nothing are left out.
 */
export function priorityWhy(
  r: Pick<PatchUpdate, "priority_factors" | "missing">,
): string {
  const f = r.priority_factors;
  if (!f) return "";
  const parts: string[] = [];
  if (f.kev > 0) parts.push(`known exploited ${f.kev}`);
  if (f.cvss > 0)
    parts.push(`${f.cvss_from_severity ? "severity" : "CVSS"} ${f.cvss}`);
  if (f.epss > 0) parts.push(`EPSS ${f.epss}`);
  if (f.criticality > 0 && f.asset)
    parts.push(`${f.asset} device ${f.criticality}`);
  if (f.breadth > 0)
    parts.push(
      `${r.missing} device${r.missing === 1 ? "" : "s"} missing ${f.breadth}`,
    );
  return parts.join(" · ");
}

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
  /** How this row is found, installed, checked and recovered. */
  methods?: {
    discovery: string;
    deploy: string;
    verify: string;
    recovery: string;
  };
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
  /** Required install date from the severity SLA or the KEV due date. */
  deadline?: string;
  /** Highest imported CVSS among this package's CVEs. Absent means no score file named them. */
  cvss?: number;
  cvss_version?: string;
  epss?: number;
  epss_percentile?: number;
  /** The documented 0-100 priority score (server patch/priority.go). */
  priority?: number;
  priority_factors?: PriorityFactors;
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

export interface ScoreImport {
  entries: number;
  skipped?: number;
  source?: string;
  imported_at: string;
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
  /** "upload" (a file an administrator gave) or "cisa" (fetched from cisa.gov). */
  source?: "upload" | "cisa";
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
  /** Narrowing (PRD 44): empty means any. A product matches in the title. */
  vendors?: string[];
  products?: string[];
  version_min?: string;
  version_max?: string;
  /** arrival (delay_hours after the patch arrives) or patch_tuesday. */
  trigger?: "arrival" | "patch_tuesday";
  patch_tuesday_offset_days?: number;
  patch_tuesday_tz?: string;
  /** A known-exploited fix skips the wait and goes at emergency speed. */
  kev_fast_track?: boolean;
  kev_max_ring?: number;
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
  | "vendors"
  | "products"
  | "version_min"
  | "version_max"
  | "trigger"
  | "patch_tuesday_offset_days"
  | "patch_tuesday_tz"
  | "kev_fast_track"
  | "kev_max_ring"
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
  /** The next maintenance window on this device's calendar, when one is set. */
  next_window?: {
    name?: string;
    timezone: string;
    open: boolean;
    at: string;
    label: string;
  };
  missing_patches: PatchUpdate[];
  excepted_patches: PatchUpdate[];
  /** Packages of deployments still waiting for approval that this device
   *  downloads (or has downloaded) ahead of time; nothing installs yet. */
  prestage?: PatchPrestage[];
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

/** An update a Linux machine's own package repository offers (local cache). */
export interface RepoUpdate {
  package: string;
  manager: string;
  candidate: string;
  installed?: string;
  devices: number;
  hostnames: string[];
  in_catalog: boolean;
  /** The Windows Update update id (windows_update rows). */
  ref?: string;
  /** A display name when it differs from package (an fwupd device). */
  name?: string;
}

/**
 * A native-source package request (server patch/native.go): installed on
 * the endpoint by the OS's own tool from the vendor's source, pinned to an
 * exact version.
 */
export interface NativePackageInput {
  source: string;
  name: string;
  version?: string;
  kb?: string;
  severity: string;
  channel?: string;
  remote?: string;
  vendor_recovery?: boolean;
}

/** The sources a native package can come from. */
export const NATIVE_SOURCES = [
  "apt",
  "dnf",
  "yum",
  "zypper",
  "snap",
  "flatpak",
  "windows_update",
  "fwupd",
] as const;

/**
 * The native package that brings a repository-update row in, pinned to
 * what the machines were offered; undefined when the source cannot be
 * installed natively (apk, pacman, macOS softwareupdate) or the row lacks
 * what it needs (a Windows Update row without its update id).
 */
export function nativeFromRepoUpdate(
  u: RepoUpdate,
): NativePackageInput | undefined {
  switch (u.manager) {
    case "apt":
    case "dnf":
    case "yum":
    case "zypper":
      return {
        source: u.manager,
        name: u.package,
        version: u.candidate,
        severity: "moderate",
      };
    case "fwupd":
      return {
        source: "fwupd",
        name: u.package,
        version: u.candidate,
        severity: "moderate",
      };
    case "windows_update":
      if (!u.ref || !/^KB\d+$/i.test(u.candidate)) return undefined;
      return {
        source: "windows_update",
        name: u.ref,
        kb: u.candidate,
        severity: "important",
      };
  }
  return undefined;
}

/** Windows Update for Business deferrals for one fleet ring. */
export interface WUfBRing {
  quality_days: number;
  feature_days: number;
}

/** The tenant's Windows channel settings (server patch/windows_channels.go). */
export interface WindowsChannels {
  wufb_enabled: boolean;
  rings: WUfBRing[];
  configmgr_defer_os: boolean;
  updated_by?: string;
  updated_at?: string;
}

export const patchLiveApi = {
  repoUpdates: () =>
    request<{ updates: RepoUpdate[] }>("/api/v1/patch/repo-updates"),
  createNative: (n: NativePackageInput) =>
    request<{ package_id: string; title: string; state: string }>(
      "/api/v1/patch/native-packages",
      { method: "POST", body: JSON.stringify(n) },
    ),
  windowsChannels: () =>
    request<{ settings: WindowsChannels; ring_names: string[] }>(
      "/api/v1/patch/settings/windows-channels",
    ),
  setWindowsChannels: (s: WindowsChannels) =>
    request<{ settings: WindowsChannels; ring_names: string[] }>(
      "/api/v1/patch/settings/windows-channels",
      { method: "PUT", body: JSON.stringify(s) },
    ),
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
  importCVEScores: (file: Blob) =>
    file.text().then((text) =>
      request<ScoreImport>("/api/v1/patch/cve-scores", {
        method: "POST",
        body: text,
      }),
    ),
  fetchKEV: () =>
    request<KEVImport>("/api/v1/patch/kev/fetch", { method: "POST" }),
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
  deviceHistory: (id: string) =>
    request<{ history: PatchEndpointHistoryEntry[] }>(
      `/api/v1/patch/devices/${enc(id)}/history`,
    ).then((r) => r.history ?? []),
  requestDeviceRestart: (id: string, reason: string) =>
    request<{ requested_at: string }>(
      `/api/v1/patch/devices/${enc(id)}/restart`,
      {
        method: "POST",
        body: JSON.stringify({ reason }),
      },
    ),
  approvalSettings: () =>
    request<ApprovalPolicySettings>("/api/v1/patch/settings/approval"),
  setApprovalSettings: (s: ApprovalPolicySettings) =>
    request<ApprovalPolicySettings>("/api/v1/patch/settings/approval", {
      method: "PUT",
      body: JSON.stringify(s),
    }),
  patchSettings: () =>
    request<PatchGeneralSettings>("/api/v1/patch/settings/general"),
  setPatchSettings: (s: {
    unverified_after_hours: number;
    auto_repair?: boolean;
    pre_download?: boolean;
  }) =>
    request<PatchGeneralSettings>("/api/v1/patch/settings/general", {
      method: "PUT",
      body: JSON.stringify(s),
    }),
  maintenanceWindows: () =>
    request<{ windows: MaintenanceWindow[] }>(
      "/api/v1/patch/maintenance-windows",
    ).then((r) => r.windows ?? []),
  createMaintenanceWindow: (
    w: Omit<
      MaintenanceWindow,
      "id" | "tenant_id" | "created_at" | "updated_at"
    >,
  ) =>
    request<MaintenanceWindow>("/api/v1/patch/maintenance-windows", {
      method: "POST",
      body: JSON.stringify(w),
    }),
  deleteMaintenanceWindow: (id: string) =>
    request<void>(`/api/v1/patch/maintenance-windows/${enc(id)}`, {
      method: "DELETE",
    }),
  networkLimits: () =>
    request<NetworkLimitsResponse>("/api/v1/patch/network-limits"),
  distributionPoints: () =>
    request<
      Array<{
        site: string;
        base_url: string;
        updated_at: string;
        fetches?: number;
      }>
    >("/api/v1/patch/distribution-points"),
  setDistributionPoint: (site: string, baseURL: string) =>
    request<{ site: string; base_url: string }>(
      `/api/v1/patch/distribution-points/${enc(site)}`,
      { method: "PUT", body: JSON.stringify({ base_url: baseURL }) },
    ),
  /** Patch relays (feature 35): devices serving package bytes to their site. */
  relays: () => request<{ relays: PatchRelay[] }>("/api/v1/patch/relays"),
  setRelay: (
    deviceID: string,
    body: { port?: number; gateway: boolean; cache_mb?: number },
  ) =>
    request<PatchRelay>(`/api/v1/patch/relays/${enc(deviceID)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  /** Device-to-device sharing, per site (0429). */
  peerSharing: () =>
    request<{ sites: PeerSharingSite[] }>("/api/v1/patch/peer-sharing"),
  setPeerSharing: (site: string, body: { port?: number; cache_mb?: number }) =>
    request<{ site: string }>(`/api/v1/patch/peer-sharing/${enc(site)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  removePeerSharing: (site: string) =>
    request<void>(`/api/v1/patch/peer-sharing/${enc(site)}`, {
      method: "DELETE",
    }),
  removeRelay: (deviceID: string) =>
    request<void>(`/api/v1/patch/relays/${enc(deviceID)}`, {
      method: "DELETE",
    }),
  deleteDistributionPoint: (site: string) =>
    request<void>(`/api/v1/patch/distribution-points/${enc(site)}`, {
      method: "DELETE",
    }),
  setFleetDownloadCap: (download_cap_kbps: number) =>
    request<unknown>("/api/v1/patch/network-limits/fleet", {
      method: "PUT",
      body: JSON.stringify({ download_cap_kbps }),
    }),
  setSiteNetworkLimit: (
    site: string,
    body: {
      download_cap_kbps: number;
      speed_limit_kbps: number;
      override_parent: boolean;
    },
  ) =>
    request<unknown>(`/api/v1/patch/network-limits/sites/${enc(site)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  exceptions: () =>
    request<{ exceptions: PatchException[] }>("/api/v1/patch/exceptions").then(
      (r) => r.exceptions ?? [],
    ),
  createException: (body: CreatePatchExceptionInput) =>
    request<PatchException>("/api/v1/patch/exceptions", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  deleteException: (id: string) =>
    request<void>(`/api/v1/patch/exceptions/${enc(id)}`, { method: "DELETE" }),
  fleetTrend: (from: string, to: string) =>
    request<{ trend: FleetDailyRow[] }>(
      `/api/v1/patch/reports/fleet-trend?from=${enc(from)}&to=${enc(to)}`,
    ).then((r) => r.trend ?? []),
  library: (q = "") =>
    request<{ entries: LibraryEntry[] }>(
      `/api/v1/admin/patch/library${q ? `?q=${enc(q)}` : ""}`,
    ).then((r) => r.entries ?? []),
  imports: () =>
    request<{ bundles: AdminBundle[] }>("/api/v1/admin/patch/imports").then(
      (r) => r.bundles ?? [],
    ),
  receipts: () =>
    request<{ receipts: TransferReceipt[] }>(
      "/api/v1/admin/patch/imports/receipts",
    ).then((r) => r.receipts ?? []),
  reconcileTransfers: () =>
    request<{ total_receipts: number; matched: number; unmatched: number }>(
      "/api/v1/admin/patch/imports/reconcile",
      { method: "POST" },
    ),
  evidence: () =>
    request<{ evidence: EvidenceRecord[] }>(
      "/api/v1/admin/patch/evidence",
    ).then((r) => r.evidence ?? []),
  acqRequests: () =>
    request<{ requests: AcquisitionRequest[] }>(
      "/api/v1/admin/patch/requests",
    ).then((r) => r.requests ?? []),
  keys: () =>
    request<{
      keys: Array<{
        key_id: string;
        public_key: string;
        sources: string[];
        status: string;
      }>;
    }>("/api/v1/patch/keys").then((r) => r.keys ?? []),
  registerKey: (body: { public_key: string; sources: string[] }) =>
    request<{ key_id: string }>("/api/v1/patch/keys", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  acqPolicy: () =>
    request<AcqPolicyState>("/api/v1/admin/patch/acquisition-policy"),
  setAcqPolicy: (body: {
    policy: AcqPolicy;
    reason?: string;
    require_two_person?: boolean;
  }) =>
    request<AcqPolicyState>("/api/v1/admin/patch/acquisition-policy", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  approveAcqPolicy: (pendingId: string) =>
    request<AcqPolicyState>("/api/v1/admin/patch/acquisition-policy/approve", {
      method: "POST",
      body: JSON.stringify({ pending_id: pendingId }),
    }),
  rejectAcqPolicy: (pendingId: string, reason: string) =>
    request<{ status: string }>(
      "/api/v1/admin/patch/acquisition-policy/reject",
      {
        method: "POST",
        body: JSON.stringify({ pending_id: pendingId, reason }),
      },
    ),
  runNowAcqPolicy: () =>
    request<AcqPolicyState>("/api/v1/admin/patch/acquisition-policy/run-now", {
      method: "POST",
      body: "{}",
    }),
  acqReports: () =>
    request<{ reports: AcqStatusReport[]; stale: boolean }>(
      "/api/v1/admin/patch/acquisition-reports",
    ),
  createAcqRequest: (body: {
    apps?: Array<{ winget_id: string; version?: string; arch?: string }>;
    kbs?: Array<{ kb: string; product?: string; arch?: string }>;
  }) =>
    request<AcquisitionRequest>("/api/v1/admin/patch/requests", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  approveAcqRequest: (id: string) =>
    request<AcquisitionRequest>(
      `/api/v1/admin/patch/requests/${enc(id)}/approve`,
      {
        method: "POST",
        body: "{}",
      },
    ),
};

export interface AcqPolicyWindows {
  product: string;
  build: number;
  arch: string;
  classification: string;
  enabled: boolean;
}

export interface AcqPolicyApp {
  source: string;
  id: string;
  arch: string[];
  channel: string;
  enabled: boolean;
  note: string;
}

export interface AcqPolicySource {
  id: string;
  type: string;
  enabled: boolean;
  added_by: string;
  note: string;
  url?: string;
}

export interface AcqPolicy {
  windows: AcqPolicyWindows[];
  apps: AcqPolicyApp[];
  sources: AcqPolicySource[];
  limits: {
    max_download_gb_per_run: number;
    keep_last_n_versions: number;
  };
}

export interface AcqPolicyState {
  file: {
    policy_version: number;
    edited_by: string;
    edited_at: string;
    sha256: string;
    policy: AcqPolicy;
  };
  run_now_requested_at?: string;
  run_now_requested_by?: string;
  pending?: {
    id: string;
    proposed_by: string;
    proposed_at: string;
    reason?: string;
    state: string;
  };
  policy_signing_key_id?: string;
  requires_approval?: boolean;
  /** True only when this server is allowed to fetch from Microsoft and winget. */
  outbound_enabled?: boolean;
}

export interface AcqStatusReport {
  id: string;
  source: string;
  host: string;
  started_at: string;
  finished_at: string;
  outcome: string;
  error?: string;
  new_count: number;
  skipped_count: number;
  bundle_id?: string;
  verified: boolean;
  key_id?: string;
  received_at: string;
}

export interface ApprovalPolicySettings {
  min_approvers: number;
  separation_of_duties: boolean;
  deadline_low_hours?: number;
  deadline_medium_hours?: number;
  deadline_high_hours?: number;
  deadline_critical_hours?: number;
}

export interface PatchGeneralSettings {
  configured: boolean;
  unverified_after_hours: number;
  auto_repair?: boolean;
  /** Default for new deployments: devices download before approval. */
  pre_download?: boolean;
  updated_by?: string;
  updated_at?: string;
}

export interface PatchEndpointHistoryEntry {
  id: string;
  endpoint_id: string;
  deployment_id?: string;
  package_id?: string;
  state: string;
  exit_code?: number;
  detail?: string;
  reported_at: string;
}

export interface MaintenanceWindow {
  id: string;
  name: string;
  group_id?: string;
  days: string[];
  window_start: string;
  window_end: string;
  timezone: string;
  restart_allowed: boolean;
}

export interface NetworkLimitsResponse {
  fleet_download_cap_kbps: number;
  sites: Array<{
    id: string;
    site?: string;
    download_cap_kbps: number;
    speed_limit_kbps: number;
    override_parent: boolean;
  }>;
}

export interface PatchException {
  id: string;
  scope: "endpoint" | "group";
  endpoint_id?: string;
  group_id?: string;
  package_id: string;
  owner: string;
  reason: string;
  expires_at: string;
  reinstall_on_expiry: boolean;
  created_by: string;
  created_at: string;
}

export interface CreatePatchExceptionInput {
  scope: "endpoint" | "group";
  endpoint_id?: string;
  group_id?: string;
  package_id: string;
  owner: string;
  reason: string;
  expires_at: string;
  reinstall_on_expiry: boolean;
}

export interface FleetDailyRow {
  date: string;
  compliant: number;
  missing: number;
  updates_available: number;
  out_of_support: number;
  restart_needed: number;
  failed: number;
  not_compliant: number;
  offline: number;
  inventory_stale: number;
  lost_after_install: number;
  waiting_first_checkin: number;
  retired: number;
  total: number;
  compliance_pct?: number;
}

export interface LibraryEntry {
  id: string;
  winget_id: string;
  version: string;
  publisher: string;
  package_name: string;
  installer_type: string;
}

export interface AdminBundle {
  bundle_id: string;
  source: string;
  state: string;
  filename: string;
  package_count: number;
  received_at: string;
  error?: string;
}

export interface TransferReceipt {
  id: string;
  filename: string;
  file_sha256: string;
  size: number;
  adapter: string;
  sent_at: string;
  received_at: string;
  bundle_id?: string;
}

export interface EvidenceRecord {
  id: string;
  bundle_id?: string;
  evidence_type: string;
  file_sha256: string;
  file_size: number;
  scan_result?: string;
  recorded_at: string;
}

export interface AcquisitionRequest {
  request_id: string;
  state: string;
  requested_by: string;
  requested_at: string;
  note?: string;
}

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

const SEVERITY_RANK: Record<string, number> = {
  critical: 0,
  important: 1,
  moderate: 2,
  low: 3,
};

function daysPast(deadline: string | undefined, now: Date): number {
  if (!deadline) return 0;
  const due = Date.parse(`${deadline}T00:00:00Z`);
  if (Number.isNaN(due)) return 0;
  return Math.max(0, Math.floor((now.getTime() - due) / 86_400_000));
}

/** Packages at least one device still misses, known-exploited first, then
 *  the highest imported CVSS, then severity, then days past the install
 *  deadline. A row with no CVSS sorts after one that has a score. */
export function exposureRows(
  rows: readonly PatchUpdate[],
  now: Date,
): PatchUpdate[] {
  return rows
    .filter((r) => r.missing > 0)
    .slice()
    .sort((a, b) => {
      const kev = Number(b.kev.length > 0) - Number(a.kev.length > 0);
      if (kev) return kev;
      const cvss = (b.cvss ?? -1) - (a.cvss ?? -1);
      if (cvss) return cvss;
      const sev =
        (SEVERITY_RANK[a.severity] ?? 4) - (SEVERITY_RANK[b.severity] ?? 4);
      if (sev) return sev;
      return daysPast(b.deadline, now) - daysPast(a.deadline, now);
    });
}

export function daysPastDeadline(
  deadline: string | undefined,
  now: Date,
): number {
  return daysPast(deadline, now);
}

/** The Patches page's tabs, each its own address under /patches/. */
export const PATCH_TABS = [
  "needed",
  "deployments",
  "catalogue",
  "automation",
  "operations",
  "reports",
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
  library: "catalogue",
  imports: "catalogue",
  windows: "automation",
  exceptions: "automation",
  deploy: "deployments",
};

/** The address a legacy sub-page redirects to. */
export function legacyRedirect(view: string): string {
  switch (view) {
    case "approve":
      return "/requests?tab=patches";
    case "exposure":
      return "/patches/needed?view=exposure";
    case "library":
      return "/patches/catalogue#library";
    case "imports":
      return "/patches/catalogue#imports";
    case "windows":
      return "/patches/automation#windows";
    case "exceptions":
      return "/patches/automation#exceptions";
    default:
      return `/patches/${LEGACY_VIEWS[view] ?? "needed"}`;
  }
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
  configuration: "Configuration",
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

/**
 * "Security patch updates are waiting" — the one-line fact the update banner
 * and the dashboard's attention row share, so the two cannot diverge. It
 * says only what the Patches page's own tiles say: a live device missing
 * at least one approved patch, and a known-exploited fix some device still
 * lacks. A fully up-to-date fleet, an empty catalogue, or a fleet with no
 * devices yet yields nothing to ask.
 */
export function patchUpdatesWaiting(
  c: PatchCompliance | null | undefined,
): string | undefined {
  if (!c || c.approved_packages === 0 || c.total === 0) return undefined;
  const parts: string[] = [];
  if (c.missing > 0)
    parts.push(
      `${c.missing} of ${c.total} devices are missing at least one approved patch`,
    );
  if (c.kev_outstanding > 0)
    parts.push(
      `${c.kev_outstanding} known-exploited fix${c.kev_outstanding === 1 ? "" : "es"} still missing on some devices`,
    );
  if (parts.length === 0) return undefined;
  return parts.join(" · ");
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
  const from = r.vendors?.length ? ` from ${r.vendors.join(" or ")}` : "";
  const product = r.products?.length ? ` for ${r.products.join(" or ")}` : "";
  const range =
    r.version_min || r.version_max
      ? ` (version ${r.version_min || "any"} to ${r.version_max || "any"})`
      : "";
  const ring = FLEET_RINGS[r.max_ring] ?? `ring ${r.max_ring}`;
  const offset = r.patch_tuesday_offset_days ?? 0;
  const delay =
    r.trigger === "patch_tuesday"
      ? offset > 0
        ? ` ${offset} day${offset === 1 ? "" : "s"} after Patch Tuesday`
        : " on Patch Tuesday"
      : r.delay_hours > 0
        ? ` after ${r.delay_hours} h`
        : " at once";
  const fast = r.kev_fast_track ? "; known-exploited fixes go at once" : "";
  return `${sev}${cls}${from}${product}${range}${kev} to the ${ring} ring${delay}${fast}`;
}
