import { ApiError, request } from "./api";
import { reasonHeaders } from "./stepUp";

/**
 * IT operations, consent first (Phase 8): the risky capabilities an owner
 * switches on under Security controls, device isolation, retrieving the
 * original file behind an incident, and quiet file-integrity monitoring.
 *
 * Every capability starts off for a workspace, has its own permissions, and
 * every use is audited on the server. The wording and the arithmetic the
 * pages show live here as plain functions so the tests can hold them still.
 */

/* --- Types: mirror internal/server/api (capabilities, isolation, retrieval, fim) */

export type CapabilityName =
  | "device_isolation"
  | "file_retrieval"
  | "remote_connect"
  | "script.run"
  | "fim";

export interface IsolationAllow {
  host: string;
  port?: number;
  note?: string;
}

export interface IsolationOptions {
  allow: IsolationAllow[];
  allow_dns: boolean;
  max_hours: number;
}

export interface RetrievalOptions {
  notify_employee: boolean;
  max_mb: number;
  keep_days: number;
}

export interface FimOptions {
  extra_paths: string[];
}

export interface Capability {
  name: CapabilityName | string;
  label: string;
  description: string;
  enabled: boolean;
  changed_at?: string;
  changed_by_email?: string;
  options: Record<string, unknown>;
  permissions: string[];
  /** Which of `permissions` the person looking holds. */
  held: string[];
}

export interface Capabilities {
  /** The person looking is the owner: only they may switch these. */
  can_change: boolean;
  capabilities: Capability[];
}

export type IsolationStatus =
  "pending" | "active" | "released" | "expired" | "failed";

export type ReleaseMethod = "console" | "offline_code" | "expiry" | "uninstall";

export interface Isolation {
  id: string;
  device_id: string;
  status: IsolationStatus;
  reason: string;
  requested_by_email?: string;
  requested_at: string;
  expires_at: string;
  applied_at?: string;
  backend?: string;
  released_at?: string;
  released_by_email?: string;
  release_reason?: string;
  release_method?: ReleaseMethod;
  last_error?: string;
  /** Who on the device can still reach this console and its proxy while
   * isolated, as the device reported it; absent from agents that predate
   * the report. */
  control_path_scope?: ControlPathScope;
}

/** protocol.IsolationScope: who on an isolated device can still reach the
 * console and the proxy the agent rides to it. */
export type ControlPathScope = "agent" | "root" | "account" | "all";

/**
 * What to say about an applied isolation's control path: a short label, the
 * one-sentence hint behind it, and whether it is a way out of the isolation.
 * Undefined while the isolation is not in force.
 */
export function controlPathScopeWords(
  i: Pick<Isolation, "status" | "control_path_scope">,
): { label: string; hint: string; open: boolean } | undefined {
  if (i.status !== "active") return undefined;
  switch (i.control_path_scope) {
    case "agent":
      return {
        label: "Console path: agent only",
        hint: "Only the agent's own service on this device can reach this console and the proxy it uses; every other program is blocked.",
        open: false,
      };
    case "root":
      return {
        label: "Console path: open to root programs",
        hint: "This device's firewall can only limit this console and the agent's proxy to programs running as root, so any root program on it can still use them, and through the proxy reach the internet.",
        open: true,
      };
    case "account":
      return {
        label: "Console path: open to the agent's account",
        hint: "This device's firewall can only limit this console and the agent's proxy to programs running as the agent's user account, so any of them can still use them, and through the proxy reach the internet.",
        open: true,
      };
    case "all":
      return {
        label: "Console path: open to every program",
        hint: "This device's firewall cannot single out the agent, so every program on it can still reach this console and the agent's proxy, and through the proxy the internet.",
        open: true,
      };
  }
  return {
    label: "Console path: not reported",
    hint: "This agent version does not report who can reach this console and its proxy while isolated, and agents that old leave both open to every program on the device.",
    open: true,
  };
}

export interface DeviceIsolationState {
  capability_enabled: boolean;
  can_isolate: boolean;
  can_release: boolean;
  max_hours: number;
  current: Isolation | null;
  history: Isolation[];
}

export interface ReleaseCode {
  code: string;
  expires_at: string;
  isolation_id: string;
}

export type RetrievalStatus = "requested" | "uploaded" | "failed" | "expired";

export interface Retrieval {
  id: string;
  incident_id: string;
  event_id: string;
  device_id: string;
  hostname?: string;
  path: string;
  reason: string;
  status: RetrievalStatus;
  requested_by_email?: string;
  requested_at: string;
  expires_at: string;
  size_bytes?: number;
  sha256?: string;
  uploaded_at?: string;
  error?: string;
  /** What the analyst asked for when requesting the file. */
  employee_notified: boolean;
  /** What the agent reported: true when a notice was shown on the device,
   *  false when it could not show one, null/absent until it has answered. */
  agent_notified?: boolean | null;
  /** Why no notice was shown: no_session, locked, failed, timeout or
   *  no_notifier. Null when one was shown or none was asked for. */
  notify_reason?: string | null;
}

export interface RetrievalCandidate {
  event_id: string;
  path: string;
  device_id: string;
  hostname?: string;
  occurred_at: string;
}

export interface IncidentRetrievals {
  capability_enabled: boolean;
  can_retrieve: boolean;
  can_download: boolean;
  notify_employee: boolean;
  max_mb: number;
  retrievals: Retrieval[];
  candidates: RetrievalCandidate[];
}

export type FimKind = "changed" | "created" | "deleted";

export interface FimGroup {
  device_id: string;
  hostname?: string;
  path: string;
  kind: FimKind | string;
  category: string;
  count: number;
  suppressed_count: number;
  suppressed?: "package_manager" | "agent_update" | string;
  first_at: string;
  last_at: string;
}

export interface FimDay {
  day: string;
  devices: number;
  changes: number;
  suppressed: number;
  groups: FimGroup[];
}

export interface FimSummary {
  capability_enabled: boolean;
  days: FimDay[];
}

/** What the FIM page loads: the summary, or "you may not read it". */
export type FimLoad = { forbidden: true } | ({ forbidden: false } & FimSummary);

/* --- Calls ------------------------------------------------------------------ */

const dev = (id: string) => `/api/v1/devices/${encodeURIComponent(id)}`;

export const itOpsApi = {
  capabilities: () => request<Capabilities>("/api/v1/security/capabilities"),
  setCapability: (
    name: string,
    enabled: boolean,
    options?: Record<string, unknown>,
  ) =>
    request<Capability>(
      `/api/v1/security/capabilities/${encodeURIComponent(name)}`,
      {
        method: "PUT",
        body: JSON.stringify(options ? { enabled, options } : { enabled }),
      },
    ),

  isolation: (deviceId: string) =>
    request<DeviceIsolationState>(`${dev(deviceId)}/isolation`),
  /**
   * The reason travels as the step-up reason too, so a session whose second
   * factor is fresh is not asked for it again by the step-up prompt.
   */
  isolate: (deviceId: string, reason: string, durationHours: number) =>
    request<Isolation>(`${dev(deviceId)}/isolation`, {
      method: "POST",
      headers: reasonHeaders(reason),
      body: JSON.stringify({
        reason: reason.trim(),
        duration_hours: durationHours,
      }),
    }),
  release: (deviceId: string, reason: string) =>
    request<Isolation>(`${dev(deviceId)}/isolation/release`, {
      method: "POST",
      body: JSON.stringify({ reason: reason.trim() }),
    }),
  releaseCode: (deviceId: string) =>
    request<ReleaseCode>(`${dev(deviceId)}/isolation/release-code`, {
      method: "POST",
    }),

  retrievals: (incidentId: string) =>
    request<IncidentRetrievals>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/retrievals`,
    ),
  requestRetrieval: (incidentId: string, eventId: string, reason: string) =>
    request<Retrieval>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/retrievals`,
      {
        method: "POST",
        body: JSON.stringify({ event_id: eventId, reason: reason.trim() }),
      },
    ),

  fimSummary: async (days = 7, deviceId?: string): Promise<FimLoad> => {
    const q = new URLSearchParams({ days: String(days) });
    if (deviceId) q.set("device_id", deviceId);
    try {
      const s = await request<FimSummary>(`/api/v1/fim/summary?${q}`);
      return { forbidden: false, ...s };
    } catch (err) {
      if (err instanceof ApiError && err.status === 403)
        return { forbidden: true };
      throw err;
    }
  },
};

/**
 * Downloads a retrieved file. Not through request(): the body is the file,
 * not JSON. The refusal, when there is one, is JSON like every other.
 */
export async function downloadRetrieval(r: Retrieval): Promise<void> {
  let res: Response;
  try {
    res = await fetch(
      `/api/v1/retrievals/${encodeURIComponent(r.id)}/content`,
      { credentials: "same-origin" },
    );
  } catch {
    throw new Error(
      "Can't reach the server. Check your connection and try again.",
    );
  }
  if (!res.ok) {
    let message = `${res.status} ${res.statusText}`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) message = body.error;
    } catch {
      // not JSON
    }
    throw new Error(message);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = baseName(r.path) || "retrieved-file";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/* --- Capabilities ------------------------------------------------------------ */

/** What switching a capability on allows, for the confirmation. */
export function enableConsequence(name: string): string {
  switch (name) {
    case "device_isolation":
      return "People holding device.isolate can cut a device off from every network except this console and the exceptions you list, for up to the maximum you set. Each device lifts it on its own clock when it expires.";
    case "file_retrieval":
      return "People holding file.retrieve can ask a device for the original file named by an event in an open incident. The copy is encrypted, size-capped and deleted when it expires.";
    case "remote_connect":
      return "People holding the remote.* permissions can view or control a device's screen, move files and open a shell, each a separate right.";
    case "script.run":
      return "People holding script.run can run approved scripts on devices.";
    case "fim":
      return "Devices watch a small set of system files (hosts, sudoers, cron, services, start-up items) and send one daily summary of what changed.";
    case "network_scan":
      return "Devices that people holding network_scan.manage choose as scanners (under Devices, Coverage) send an echo request and a connection attempt to a few management ports to each address on their own private subnets, rate-limited, at most a /22 per run. Nothing else is sent to the machines found.";
  }
  return "People holding its permissions can use it on devices.";
}

/** The permissions a capability needs that the person looking does not hold. */
export function missingPermissions(c: Capability): string[] {
  const held = new Set(c.held);
  return c.permissions.filter((p) => !held.has(p));
}

/** One line about who may use a capability, from the viewer's side. */
export function heldLine(c: Capability): string {
  if (c.permissions.length === 0) return "";
  const missing = missingPermissions(c);
  if (missing.length === 0) return "You hold every permission it needs.";
  if (missing.length === c.permissions.length)
    return "You hold none of its permissions.";
  return `You do not hold ${missing.join(", ")}.`;
}

/** Whether a capability has settings this console edits. */
export function hasOptions(name: string): boolean {
  return (
    name === "device_isolation" ||
    name === "file_retrieval" ||
    name === "fim" ||
    name === "network_scan"
  );
}

/** Network discovery scan's settings (0480). */
export type NetworkScanOptions = {
  interval_hours: number;
  rate_per_second: number;
};

export function networkScanOptions(
  o: Record<string, unknown>,
): NetworkScanOptions {
  return {
    interval_hours: num(o.interval_hours, 24),
    rate_per_second: num(o.rate_per_second, 10),
  };
}

export function networkScanProblem(o: NetworkScanOptions): string | undefined {
  if (
    !Number.isInteger(o.interval_hours) ||
    o.interval_hours < 6 ||
    o.interval_hours > 720
  )
    return "Scan every 6 to 720 hours.";
  if (
    !Number.isInteger(o.rate_per_second) ||
    o.rate_per_second < 1 ||
    o.rate_per_second > 50
  )
    return "The rate is 1 to 50 probes a second.";
  return undefined;
}

const num = (v: unknown, d: number) =>
  typeof v === "number" && Number.isFinite(v) ? v : d;

export function isolationOptions(o: Record<string, unknown>): IsolationOptions {
  const allow = Array.isArray(o.allow)
    ? (o.allow as unknown[])
        .filter(
          (a): a is IsolationAllow =>
            !!a &&
            typeof a === "object" &&
            typeof (a as IsolationAllow).host === "string",
        )
        .map((a) => ({
          host: a.host,
          ...(a.port ? { port: a.port } : {}),
          ...(a.note ? { note: a.note } : {}),
        }))
    : [];
  return {
    allow,
    allow_dns: o.allow_dns === true,
    max_hours: num(o.max_hours, 72),
  };
}

export function retrievalOptions(o: Record<string, unknown>): RetrievalOptions {
  return {
    notify_employee: o.notify_employee === true,
    max_mb: num(o.max_mb, 25),
    keep_days: num(o.keep_days, 7),
  };
}

export function fimOptions(o: Record<string, unknown>): FimOptions {
  return {
    extra_paths: Array.isArray(o.extra_paths)
      ? (o.extra_paths as unknown[]).filter(
          (p): p is string => typeof p === "string",
        )
      : [],
  };
}

/** Lines typed into a box, trimmed, blanks dropped. */
export function lines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
}

const HOST =
  /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;
const IPV4 = /^(\d{1,3})(?:\.(\d{1,3})){3}(?:\/(\d{1,2}))?$/;
const IPV6 = /^[0-9A-Fa-f:.]+(?:\/\d{1,3})?$/;

/** Whether a host is an IP address, a CIDR block or a host name. */
export function validHost(host: string): boolean {
  const h = host.trim();
  if (!h || h.length > 253) return false;
  if (IPV4.test(h)) {
    const [addr, bits] = h.split("/");
    if (addr!.split(".").some((o) => Number(o) > 255)) return false;
    return bits === undefined || Number(bits) <= 32;
  }
  if (h.includes(":")) return IPV6.test(h);
  return HOST.test(h);
}

/** Why the isolation settings cannot be saved, or undefined. */
export function isolationProblem(o: IsolationOptions): string | undefined {
  if (o.allow.length > 32) return "List at most 32 exceptions.";
  for (const a of o.allow) {
    if (!validHost(a.host))
      return `“${a.host}” is not an IP address, a CIDR block or a host name.`;
    if (
      a.port !== undefined &&
      (!Number.isInteger(a.port) || a.port < 1 || a.port > 65535)
    )
      return `The port for ${a.host} must be between 1 and 65535.`;
    if ((a.note ?? "").length > 100)
      return `Keep the note for ${a.host} under 100 characters.`;
  }
  if (!Number.isInteger(o.max_hours) || o.max_hours < 1 || o.max_hours > 168)
    return "The longest isolation must be between 1 and 168 hours.";
  return undefined;
}

export function retrievalProblem(o: RetrievalOptions): string | undefined {
  if (!Number.isInteger(o.max_mb) || o.max_mb < 1 || o.max_mb > 100)
    return "The size cap must be between 1 and 100 MB.";
  if (!Number.isInteger(o.keep_days) || o.keep_days < 1 || o.keep_days > 30)
    return "Keep copies between 1 and 30 days.";
  return undefined;
}

export function fimProblem(o: FimOptions): string | undefined {
  if (o.extra_paths.length > 50) return "List at most 50 extra paths.";
  const bad = o.extra_paths.find((p) => p.length > 1024);
  if (bad) return "A path is longer than 1024 characters.";
  return undefined;
}

/* --- Isolation --------------------------------------------------------------- */

/** The time boxes offered, capped at the workspace's longest. */
export function durationOptions(maxHours: number): number[] {
  const base = [1, 4, 24, 72, 168];
  const out = base.filter((h) => h <= maxHours);
  if (maxHours >= 1 && !out.includes(maxHours) && maxHours < 168)
    out.push(maxHours);
  return out.sort((a, b) => a - b);
}

export function hoursWords(h: number): string {
  if (h % 24 === 0) {
    const d = h / 24;
    return d === 1 ? "1 day" : d === 7 ? "1 week" : `${d} days`;
  }
  return h === 1 ? "1 hour" : `${h} hours`;
}

export const ISOLATE_REASON_MIN = 10;
export const REASON_MAX = 500;

/** Why an isolate or retrieval reason is not yet acceptable. */
export function reasonProblem(
  reason: string,
  min = ISOLATE_REASON_MIN,
): string | undefined {
  const n = reason.trim().length;
  if (n < min) return `Write at least ${min} characters (${n} so far).`;
  if (n > REASON_MAX) return `Keep it under ${REASON_MAX} characters.`;
  return undefined;
}

export function isolationStatusLabel(s: IsolationStatus | string): string {
  switch (s) {
    case "pending":
      return "waiting for the device";
    case "active":
      return "isolated";
    case "released":
      return "released";
    case "expired":
      return "expired";
    case "failed":
      return "failed";
  }
  return s;
}

export function isolationTone(
  s: IsolationStatus | string,
): "critical" | "warning" | "neutral" | "success" {
  switch (s) {
    case "active":
      return "critical";
    case "pending":
    case "failed":
      return "warning";
    case "released":
      return "success";
  }
  return "neutral";
}

export function releaseMethodLabel(m?: ReleaseMethod | string): string {
  switch (m) {
    case "console":
      return "released from the console";
    case "offline_code":
      return "released on the device with a code";
    case "expiry":
      return "lifted itself when it expired";
    case "uninstall":
      return "removed when the agent was uninstalled";
  }
  return "";
}

/* --- Retrieval --------------------------------------------------------------- */

export function baseName(path: string): string {
  const parts = path.split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] ?? "";
}

export function retrievalStatusLabel(s: RetrievalStatus | string): string {
  switch (s) {
    case "requested":
      return "waiting for the device";
    case "uploaded":
      return "received";
    case "failed":
      return "failed";
    case "expired":
      return "expired, deleted";
  }
  return s;
}

export function retrievalTone(
  s: RetrievalStatus | string,
): "warning" | "success" | "neutral" | "critical" {
  switch (s) {
    case "requested":
      return "warning";
    case "uploaded":
      return "success";
    case "failed":
      return "critical";
  }
  return "neutral";
}

/** What the analyst is told before asking for the original. */
export function retrievalTerms(r: {
  notify_employee: boolean;
  max_mb: number;
}): string {
  return (
    `Files over ${r.max_mb} MB are refused. The copy is encrypted, kept until it expires and then deleted, and every download is audited. ` +
    (r.notify_employee ? NOTIFY_PER_OS : NOTIFY_OFF)
  );
}

/** What will happen, per OS. Only the Windows agent can put a notice on the
 *  screen; on Linux and macOS the notice goes to the agent's log. */
export const NOTIFY_PER_OS =
  "On Windows a notice is shown on the device when a copy is taken. On other systems no notice is shown yet.";

export const NOTIFY_OFF = "This workspace does not show the person a notice.";

export const NOTIFY_HINT =
  "Only the Windows agent can put a notice on the device's screen, and the device reports whether it did. That shows a notice appeared, not that anyone read it. On Linux and macOS no notice is shown yet.";

const NOTICE_REASONS: Record<string, string> = {
  no_session: "no one was signed in",
  locked: "screen locked",
  no_notifier: "no desktop notifier on this OS yet",
  failed: "the notice failed",
  timeout: "the notice timed out",
};

/** What actually happened, after the device answered. Empty until it has.
 *  A notice shown proves it appeared; it never says anyone read it. */
export function retrievalNoticeSentence(r: {
  employee_notified: boolean;
  agent_notified?: boolean | null;
  notify_reason?: string | null;
}): string {
  if (!r.employee_notified) {
    return "No notice was shown (this workspace does not tell them).";
  }
  if (r.agent_notified === true) return "A notice was shown on the device.";
  if (r.agent_notified === false) {
    const why = r.notify_reason ? NOTICE_REASONS[r.notify_reason] : undefined;
    return why ? `No notice was shown (${why}).` : "No notice was shown.";
  }
  return "";
}

export function shortHash(h?: string): string {
  return h ? `${h.slice(0, 12)}…` : "";
}

/* --- FIM --------------------------------------------------------------------- */

const plural = (n: number, one: string, many = `${one}s`) =>
  `${n.toLocaleString()} ${n === 1 ? one : many}`;

/** "3 files changed on 2 devices; 5 changes made by package updates are hidden." */
export function fimDaySentence(d: FimDay): string {
  const visible = d.groups.filter((g) => g.count > g.suppressed_count);
  const files = new Set(visible.map((g) => `${g.device_id}\u0000${g.path}`))
    .size;
  const devices = new Set(visible.map((g) => g.device_id)).size;
  const head =
    files === 0
      ? "Nothing changed that needs a look"
      : `${plural(files, "file")} changed on ${plural(devices, "device")}`;
  if (d.suppressed === 0) return `${head}.`;
  return `${head}; ${plural(d.suppressed, "change")} made by package or agent updates ${d.suppressed === 1 ? "is" : "are"} hidden.`;
}

/** A group whose every change was made by a package manager or the agent. */
export function fullySuppressed(g: FimGroup): boolean {
  return g.count > 0 && g.suppressed_count >= g.count;
}

export function fimKindLabel(k: string): string {
  switch (k) {
    case "changed":
      return "changed";
    case "created":
      return "added";
    case "deleted":
      return "removed";
  }
  return k;
}

export function suppressedLabel(s?: string): string {
  switch (s) {
    case "package_manager":
      return "package update";
    case "agent_update":
      return "agent update";
  }
  return s ?? "";
}
