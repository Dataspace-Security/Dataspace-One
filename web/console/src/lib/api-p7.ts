import { request } from "./api";
import type { PatchDeployment } from "./api";

/**
 * Fleet endpoints (gaps-p7): device facts, device group, install a patch on
 * one device, the patch rescan, the software catalogue, and file-integrity
 * watched paths and change review. Types mirror internal/server/api/fleet.go
 * and internal/server/store/fleet.go.
 */

/* --- Device facts ------------------------------------------------------- */

export interface DeviceFacts {
  device_id: string;
  /** False while the device's agent has never sent facts (an older agent). */
  reported: boolean;
  /** Shown under the workspace's pseudonym setting. */
  primary_user: string;
  primary_user_pseudonym?: boolean;
  primary_user_at?: string;
  ip_address: string;
  /** "on", "off", or "" when the agent could not tell. */
  disk_encryption: "" | "on" | "off";
  disk_encryption_method: string;
  disk_free_bytes: number;
  disk_total_bytes: number;
  agent_cpu_percent?: number;
  agent_cpu_at?: string;
  collected_at?: string;
  reported_at?: string;
  /** Only for the roles that read tamper state. */
  tamper?: {
    reported: boolean;
    protected: boolean;
    detected: boolean;
    at?: string;
  };
}

export interface GroupChange {
  hostname: string;
  from?: string;
  from_name?: string;
  to?: string;
  to_name?: string;
  unchanged?: boolean;
}

export interface InstallOnDeviceResult {
  mode: "triggered" | "deployment";
  trigger?: {
    trigger_id: string;
    requested: number;
    ignore_window: boolean;
    endpoints: string[];
  };
  deployment?: PatchDeployment & { approvals_required?: number };
}

/* --- Patch rescan --------------------------------------------------------- */

export interface CommandBatch {
  queued_at?: string;
  devices: number;
  answered: number;
  failed: number;
}

export interface PatchScan {
  requested: number;
  offline: number;
  latest: CommandBatch;
}

/* --- Software ------------------------------------------------------------- */

export type SoftwareStatus = "approved" | "blocked";
export type SoftwareRisk = "" | "low" | "medium" | "high";

export interface SoftwarePolicy {
  id: string;
  name: string;
  publisher: string;
  status: SoftwareStatus;
  category: string;
  risk: SoftwareRisk;
  note: string;
  updated_by_email: string;
  updated_at: string;
}

export interface SoftwareInstall {
  device_id: string;
  hostname: string;
  os: string;
  version: string;
  first_seen: string;
  last_seen: string;
}

export interface SoftwareApp {
  name: string;
  publisher: string;
  devices: number;
  versions: { version: string; devices: number }[];
  /** The newest version installed anywhere in the fleet. */
  newest: string;
  /** Devices on a version older than `newest`. */
  outdated: number;
  oses: string[];
  first_seen: string;
  policy?: SoftwarePolicy;
  installs: SoftwareInstall[];
  installs_capped?: boolean;
}

export interface SoftwareScan {
  live: number;
  reporting: number;
  recent: number;
  latest_at?: string;
}

export interface SoftwareSummary {
  apps: SoftwareApp[];
  scan: SoftwareScan;
  /** The server read its row limit: the figures cover the first max_rows
   *  installs, not the whole fleet. */
  capped?: boolean;
  max_rows?: number;
}

/* --- File integrity ------------------------------------------------------- */

export type FimOp = "created" | "modified" | "deleted" | "permissions";
export const FIM_OPS: FimOp[] = [
  "created",
  "modified",
  "deleted",
  "permissions",
];

export interface FimWatch {
  id: string;
  device_group_id: string | null;
  group_name: string;
  path: string;
  ops: FimOp[];
  scan_sensitive: boolean;
  enabled: boolean;
  changes: number;
  devices: number;
  created_at: string;
  updated_at: string;
}

export interface FimWatches {
  capability_enabled: boolean;
  days: number;
  watches: FimWatch[];
  from_security_controls: string[];
  can_edit: boolean;
}

export interface FimMatch {
  detector: string;
  count: number;
  confidence?: number;
}

export interface FimChange {
  device_id: string;
  hostname?: string;
  day: string;
  path: string;
  kind: "changed" | "created" | "deleted" | "permissions";
  category: string;
  count: number;
  suppressed_count: number;
  suppressed?: string;
  first_at: string;
  last_at: string;
  sha256_before?: string;
  sha256_after?: string;
  mode_before?: string;
  mode_after?: string;
  owner?: string;
  matches?: FimMatch[] | null;
  review_state?: "" | "needs_review" | "reviewed";
  reviewed_by_email?: string;
  reviewed_at?: string;
}

export type FimLoad<T> = T | { forbidden: true };

const json = (body: unknown): RequestInit => ({ body: JSON.stringify(body) });

async function forbiddenAs<T>(p: Promise<T>): Promise<FimLoad<T>> {
  try {
    return await p;
  } catch (err) {
    if (
      err &&
      typeof err === "object" &&
      "status" in err &&
      (err as { status: number }).status === 403
    ) {
      return { forbidden: true };
    }
    throw err;
  }
}

export const fleetApi = {
  deviceFacts: (id: string) =>
    request<DeviceFacts>(`/api/v1/devices/${encodeURIComponent(id)}/facts`),
  listDeviceFacts: () =>
    request<{ facts: DeviceFacts[] }>("/api/v1/devices/facts").then(
      (r) => r.facts ?? [],
    ),
  setDeviceGroup: (id: string, groupId: string | null, reason: string) =>
    request<GroupChange>(`/api/v1/devices/${encodeURIComponent(id)}/group`, {
      method: "PUT",
      ...json({ group_id: groupId, reason }),
    }),
  installPatchOnDevice: (id: string, packageId: string, reason: string) =>
    request<InstallOnDeviceResult>(
      `/api/v1/devices/${encodeURIComponent(id)}/patches/${encodeURIComponent(packageId)}/install`,
      { method: "POST", ...json({ reason }) },
    ),
  patchScan: () => request<PatchScan>("/api/v1/patch/scan"),
  startPatchScan: () =>
    request<PatchScan>("/api/v1/patch/scan", { method: "POST", ...json({}) }),
  softwareSummary: (q = "") =>
    request<SoftwareSummary>(
      `/api/v1/software/summary${q ? `?q=${encodeURIComponent(q)}` : ""}`,
    ),
  softwarePolicy: () =>
    request<{ policy: SoftwarePolicy[] }>("/api/v1/software/policy").then(
      (r) => r.policy ?? [],
    ),
  putSoftwarePolicy: (p: {
    name: string;
    publisher: string;
    status: SoftwareStatus;
    category?: string;
    risk?: SoftwareRisk;
    note?: string;
    /** Required to change an app already on the list; without it the
     *  server answers 409 software_policy_exists with the entry. */
    replace?: boolean;
  }) =>
    request<SoftwarePolicy>("/api/v1/software/policy", {
      method: "PUT",
      ...json(p),
    }),
  deleteSoftwarePolicy: (id: string) =>
    request<void>(`/api/v1/software/policy/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  fimWatches: (days = 7) =>
    forbiddenAs(request<FimWatches>(`/api/v1/fim/watches?days=${days}`)),
  addFimWatch: (w: {
    path: string;
    device_group_id: string | null;
    ops: FimOp[];
    scan_sensitive: boolean;
  }) =>
    request<FimWatch>("/api/v1/fim/watches", { method: "POST", ...json(w) }),
  updateFimWatch: (
    id: string,
    u: { ops?: FimOp[]; scan_sensitive?: boolean; enabled?: boolean },
  ) =>
    request<FimWatch>(`/api/v1/fim/watches/${encodeURIComponent(id)}`, {
      method: "PUT",
      ...json(u),
    }),
  removeFimWatch: (id: string) =>
    request<void>(`/api/v1/fim/watches/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  fimChanges: (
    days = 7,
    view: "" | "review" | "sensitive" = "",
    deviceId?: string,
  ) => {
    const q = new URLSearchParams({ days: String(days) });
    if (view) q.set("view", view);
    if (deviceId) q.set("device_id", deviceId);
    return forbiddenAs(
      request<{
        capability_enabled: boolean;
        days: number;
        changes: FimChange[];
      }>(`/api/v1/fim/changes?${q}`),
    );
  },
  reviewFimChange: (
    c: Pick<FimChange, "device_id" | "day" | "path" | "kind">,
  ) =>
    request<FimChange>("/api/v1/fim/changes/review", {
      method: "POST",
      ...json({
        device_id: c.device_id,
        day: c.day,
        path: c.path,
        kind: c.kind,
      }),
    }),
};

/* --- Pure helpers (tested in api-p7.test.ts) ---------------------------- */

/** "212 GB of 476 GB" and the used share, or undefined when not reported. */
export function diskWords(
  f?: DeviceFacts,
): { text: string; freePct: number } | undefined {
  if (!f?.reported || !f.disk_total_bytes) return undefined;
  const gb = (n: number) => `${Math.round(n / 1024 ** 3)} GB`;
  return {
    text: `${gb(f.disk_free_bytes)} free of ${gb(f.disk_total_bytes)}`,
    freePct: Math.round((f.disk_free_bytes / f.disk_total_bytes) * 100),
  };
}

/** The label the header and Health card give disk encryption. */
export function encryptionWords(
  f?: DeviceFacts,
): { label: string; tone: "success" | "danger" | "neutral" } | undefined {
  if (!f?.reported) return undefined;
  if (f.disk_encryption === "on") return { label: "On", tone: "success" };
  if (f.disk_encryption === "off") return { label: "Off", tone: "danger" };
  return { label: "Unknown", tone: "neutral" };
}

/** The Person a device's facts name, or undefined when none is known. */
export function personOf(f?: DeviceFacts): string | undefined {
  return f?.reported && f.primary_user ? f.primary_user : undefined;
}

/** "ACME\\sanjay.b" → "sanjay.b" for a list cell (devices.html); the full
 *  account stays in the cell's title. */
export function shortUser(u: string): string {
  const i = u.lastIndexOf("\\");
  return i >= 0 ? u.slice(i + 1) : u;
}

/** What a software app's status chip says, from its policy and versions. */
export function softwareStatus(a: SoftwareApp): {
  key: "unapproved" | "outdated" | "approved" | "current" | "unreviewed";
  label: string;
  tone: "danger" | "warning" | "success" | "neutral";
  reason?: string;
} {
  if (a.policy?.status === "blocked")
    return {
      key: "unapproved",
      label: "Unapproved",
      tone: "danger",
      reason: a.policy.category || undefined,
    };
  if (a.outdated > 0)
    return {
      key: "outdated",
      label: `${a.outdated} outdated`,
      tone: "warning",
      reason: "Behind the newest version in your fleet",
    };
  if (a.policy?.status === "approved")
    return {
      key: "approved",
      label: "Approved",
      tone: "success",
      reason: a.policy.category || undefined,
    };
  return { key: "current", label: "Up to date", tone: "success" };
}

/** A FIM change's "needs review" state. */
export function needsReview(c: FimChange): boolean {
  return c.review_state === "needs_review";
}

/** Short hash "3f9a…0c21". */
export function shortHash(h?: string): string {
  if (!h) return "—";
  return h.length > 12 ? `${h.slice(0, 4)}…${h.slice(-4)}` : h;
}

/** "Today, 10:42", "Yesterday, 16:31" or "25 Nov, 16:31". */
export function dayTime(iso: string, now = new Date()): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const time = d.toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
  });
  const sameDay = (a: Date, b: Date) =>
    a.getFullYear() === b.getFullYear() &&
    a.getMonth() === b.getMonth() &&
    a.getDate() === b.getDate();
  if (sameDay(d, now)) return `Today, ${time}`;
  const y = new Date(now);
  y.setDate(y.getDate() - 1);
  if (sameDay(d, y)) return `Yesterday, ${time}`;
  return `${d.toLocaleDateString("en-GB", { day: "numeric", month: "short" })}, ${time}`;
}

/** "Today" / "Yesterday" / "25 Nov" for a YYYY-MM-DD day. */
export function dayWords(day: string, now = new Date()): string {
  const [y, m, d] = day.split("-").map(Number);
  if (!y || !m || !d) return day;
  const date = new Date(y, m - 1, d);
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  const diff = Math.round((today.getTime() - date.getTime()) / 86_400_000);
  if (diff === 0) return "Today";
  if (diff === 1) return "Yesterday";
  return date.toLocaleDateString("en-GB", { day: "numeric", month: "short" });
}
