import { request } from "./api";
import type { PendingChange } from "./changeApprovals";

/**
 * Security controls: tamper protection, uninstall codes and the switch that
 * rotates every agent secret (internal/server/api/tamper.go,
 * docs/TAMPER_PROTECTION.md).
 *
 * The page's wording and arithmetic live here as plain functions, so the
 * tests can hold them to what the agent actually does without rendering.
 */

/* --- Types: mirror internal/server/store/tamper.go ------------------------ */

export interface RotationProgress {
  rotated_at?: string;
  /** Every active (not retired) device. */
  devices: number;
  /** Hold a certificate issued since the rotation. */
  renewed: number;
  /** Report the current uninstall-code generation. */
  codes_current: number;
  /** Hold the current signed settings document. */
  settings_current: number;
}

export interface AgentSecurity {
  /** False for a workspace that has never switched protection: off, no key. */
  configured: boolean;
  tamper_protection: boolean;
  version: number;
  code_generation: number;
  secrets_rotated_at?: string;
  updated_at?: string;
  /** gaps-p8 (GC5): the separate rotation clocks. */
  certs_rotated_at?: string;
  codes_rotated_at?: string;
  progress: RotationProgress;
  /** How a rotation is applied: directly, or after a second person. */
  approval_mode: "direct" | "two_person";
  /** False on a deployment with no key encryption key. */
  available: boolean;
}

export type TamperKind =
  | "config_tampered"
  | "service_tampered"
  | "uninstall_refused"
  | "uninstall_authorized"
  | "session_helper_missing";

export interface TamperReport {
  id: string;
  device_id: string;
  hostname: string;
  kind: TamperKind | string;
  detail?: string;
  generation?: number;
  occurred_at: string;
  received_at: string;
  acknowledged_at?: string;
}

export interface TamperSummary {
  devices_tampered: number;
  open_reports: number;
  recent: TamperReport[];
}

export interface DeviceAgentState {
  settings_seq: number;
  code_generation: number;
  /** The Windows service hardening is in place. Never true elsewhere. */
  tamper_protected: boolean;
  tamper_detected: boolean;
  tamper_reason?: string;
  tamper_since?: string;
  updated_at?: string;
}

export interface DeviceTamper {
  tamper_protection: boolean;
  current_generation: number;
  /** Whether the agent has ever reported its protection state. */
  reported: boolean;
  state: DeviceAgentState;
  reports: TamperReport[];
}

export interface RevealedCode {
  code: string;
  generation: number;
  current_generation: number;
  device_generation: number;
  note?: string;
}

export const agentSecurityApi = {
  get: () => request<AgentSecurity>("/api/v1/security/agent"),
  setProtection: (on: boolean) =>
    request<AgentSecurity>("/api/v1/security/agent", {
      method: "PUT",
      body: JSON.stringify({ tamper_protection: on }),
    }),
  /** 200 with the new settings, or 202 when a second person must approve. */
  rotate: (reason: string) =>
    request<AgentSecurity | PendingChange>("/api/v1/security/agent/rotate", {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  summary: () => request<TamperSummary>("/api/v1/security/tamper"),
  acknowledge: (deviceId?: string) =>
    request<{ acknowledged: number }>("/api/v1/security/tamper/acknowledge", {
      method: "POST",
      body: JSON.stringify(deviceId ? { device_id: deviceId } : {}),
    }),
  deviceTamper: (deviceId: string) =>
    request<DeviceTamper>(
      `/api/v1/devices/${encodeURIComponent(deviceId)}/tamper`,
    ),
  revealCode: (deviceId: string, reason: string) =>
    request<RevealedCode>(
      `/api/v1/devices/${encodeURIComponent(deviceId)}/uninstall-code`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),
};

/* --- What the switch does, per platform ----------------------------------- */

/**
 * One line per platform: what turning tamper protection on does, and what it
 * does not. Written from internal/agent/service/harden*.go and
 * internal/agent/tamper -- there is no kernel component, and saying so is the
 * point.
 */
export const OS_PROTECTION: readonly {
  os: string;
  does: string;
  doesNot: string;
}[] = [
  {
    os: "Windows",
    does: "Administrators can no longer stop, disable or delete the agent's service, and removing it needs the device's code.",
    doesNot:
      "An administrator can still kill the process (it restarts), take ownership of the service, run as SYSTEM or remove it offline.",
  },
  {
    os: "macOS",
    does: "Uninstalling with the agent's own command needs the device's code, and edits to its settings file are undone and reported.",
    doesNot:
      "Root can still launchctl bootout or delete the agent; nothing more is possible without a system extension.",
  },
  {
    os: "Linux",
    does: "Removing the package or running dssone-agent uninstall needs the device's code, and edits to its settings file are undone and reported.",
    doesNot:
      "Root can still systemctl stop or disable the agent, or delete its files, and nothing is reported.",
  },
];

/** The sentence the switch asks before it changes anything: once, naming it. */
export function protectionConfirm(turningOn: boolean): {
  title: string;
  body: string;
  confirm: string;
} {
  return turningOn
    ? {
        title: "Turn tamper protection on for every device?",
        body: "From each device's next heartbeat (within about three minutes), removing its agent needs that device's uninstall code, shown on its page in Devices, and every attempt is reported here. Devices that are off or offline get it when they next check in.",
        confirm: "Turn on",
      }
    : {
        title: "Turn tamper protection off for every device?",
        body: "From each device's next heartbeat, anyone with administrator rights on it can remove the agent without a code, and the Windows service can be stopped again. Devices that are off or offline keep asking for their code until they check in.",
        confirm: "Turn off",
      };
}

/** What "Rotate all agent secrets" will do, said before it is done. */
export function rotateConfirm(
  sec: Pick<AgentSecurity, "approval_mode" | "progress">,
): string {
  const n = sec.progress.devices;
  const fleet = n === 1 ? "the 1 active device" : `all ${n} active devices`;
  const tail =
    sec.approval_mode === "two_person"
      ? " It needs a second person to approve it before anything changes."
      : " It cannot be undone.";
  return (
    `Every uninstall code changes, so codes already handed out stop working; ` +
    `${fleet} renew their certificates and receive new signed settings at their next heartbeat. ` +
    `Devices that are off catch up when they next check in.` +
    tail
  );
}

/* --- Rotation progress ------------------------------------------------------ */

export interface ProgressRow {
  label: string;
  done: number;
  total: number;
  /** 0-100, for the bar. */
  percent: number;
}

/**
 * The three counts a rotation is measured by, renewed / total. Empty before
 * the first rotation: certificates renewed "since" nothing is not a number.
 */
export function rotationRows(p: RotationProgress): ProgressRow[] {
  if (!p.rotated_at) return [];
  const row = (label: string, done: number): ProgressRow => ({
    label,
    done,
    total: p.devices,
    percent: p.devices === 0 ? 100 : Math.round((done / p.devices) * 100),
  });
  return [
    row("Certificates renewed", p.renewed),
    row("Uninstall codes current", p.codes_current),
    row("Signed settings current", p.settings_current),
  ];
}

/** Whether every active device has caught up with the last rotation. */
export function rotationComplete(p: RotationProgress): boolean {
  return (
    !!p.rotated_at &&
    p.renewed >= p.devices &&
    p.codes_current >= p.devices &&
    p.settings_current >= p.devices
  );
}

/* --- Reports ---------------------------------------------------------------- */

const KIND_LABEL: Record<TamperKind, string> = {
  config_tampered: "Settings file changed",
  service_tampered: "Service protection removed",
  uninstall_refused: "Uninstall refused",
  uninstall_authorized: "Uninstalled with a valid code",
  session_helper_missing: "Clipboard helper not running",
};

export function tamperKindLabel(kind: string): string {
  return KIND_LABEL[kind as TamperKind] ?? kind.replace(/_/g, " ");
}

/** An authorised uninstall is a record, not a warning. */
export function tamperKindTone(kind: string): "critical" | "warning" | "info" {
  switch (kind) {
    case "uninstall_authorized":
      return "info";
    case "uninstall_refused":
    case "session_helper_missing":
      return "warning";
    default:
      return "critical";
  }
}

/* --- One device ------------------------------------------------------------- */

/** The device page's headline for its tamper state. */
export function deviceTamperHeadline(
  d: DeviceTamper,
  os: string,
): {
  tone: "good" | "warning" | "critical" | "neutral";
  label: string;
  note: string;
} {
  if (d.state.tamper_detected)
    return {
      tone: "critical",
      label: "Tampering detected",
      note: d.state.tamper_reason
        ? `The agent reported: ${d.state.tamper_reason}. It undid what it could.`
        : "The agent reported tampering and undid what it could.",
    };
  if (!d.tamper_protection)
    return {
      tone: "neutral",
      label: "Not protected",
      note: "Tamper protection is off for this workspace, so this agent can be removed without a code.",
    };
  if (!d.reported)
    return {
      tone: "warning",
      label: "Not yet reported",
      note: "This agent has not reported its protection yet: it is offline, or older than tamper protection.",
    };
  if (d.state.code_generation !== d.current_generation)
    return {
      tone: "warning",
      label: "Catching up",
      note: "Protected, but this device still holds the uninstall code from before the last rotation. It picks up the new one at its next heartbeat.",
    };
  const windows = os.toLowerCase().startsWith("windows");
  return {
    tone: "good",
    label: "Protected",
    note:
      windows && !d.state.tamper_protected
        ? "Removal needs this device's code. The agent has not yet reported its Windows service as hardened; it applies that before its next heartbeat."
        : windows
          ? "Removal needs this device's code, and administrators cannot stop or delete the service."
          : "Removal with the agent's own command or the package needs this device's code. Root can still stop the service.",
  };
}

/** Whether "Show uninstall code" has anything to show: the workspace has a
 *  key once protection has been switched at least once. */
export function hasUninstallCode(
  d: Pick<DeviceTamper, "current_generation">,
): boolean {
  return d.current_generation > 0;
}
