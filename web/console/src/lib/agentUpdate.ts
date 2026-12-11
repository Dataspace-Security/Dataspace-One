import { request, type RingWalk } from "./api";

/**
 * Agent self-update through the rollout rings, on Publish & rollout
 * (internal/server/api/agentupdate.go, internal/server/agentupdate).
 *
 * The same rings a policy bundle rolls through, but tenant-wide: one agent
 * binary per platform. The wording, the arithmetic per ring and the version
 * order live here so the tests can call them without rendering.
 */

/* --- Types: mirror the Go structs ------------------------------------------ */

export type AgentUpdateSpeed = "standard" | "cautious" | "emergency";

export type AgentUpdateRolloutStatus =
  "rolling" | "halted" | "complete" | "superseded" | "rolled_back";

export interface AgentUpdateRow {
  id: string;
  version: string;
  previous_version?: string;
  /** A row created by rolling back: complete at every ring from the start. */
  rollback: boolean;
  ring: number;
  ring_name: string;
  status: AgentUpdateRolloutStatus;
  speed: AgentUpdateSpeed;
  auto_promote: boolean;
  soak_seconds?: number;
  halt_reason?: string;
  started_at: string;
  ring_entered_at: string;
  completed_at?: string;
  /** File name -> SHA-256 of every platform's binary. */
  files: Record<string, string>;
  /** The version a Roll back would restore, for the newest update. */
  rollback_to?: string;
}

export interface AgentRingHealth {
  ring: number;
  devices: number;
  on_version: number;
  updating: number;
  failed: number;
  silent: number;
  refused: number;
  /** Installed from the deb or rpm: their package manager updates them. */
  managed?: number;
  crashed_devices: number;
  total_crashes: number;
  verdict_timeouts: number;
  others: number;
  others_crashed: number;
}

export interface AgentUpdateAssessment {
  ring: number;
  health: AgentRingHealth;
  promote: boolean;
  unhealthy: boolean;
  soaked: boolean;
  soak_ends_at: string;
  awaiting_approval: boolean;
  /** Soaked, but fewer devices reported running it than reporting_needed. */
  awaiting_devices?: boolean;
  /** 2 for the pilot ring; for a later ring 2, or every device if fewer. */
  reporting_needed?: number;
  /** A ring after the pilot with no devices: passed without a soak. */
  skipped?: boolean;
  outside_window?: boolean;
  frozen?: boolean;
  window_opens_at?: string;
  reason: string;
}

export interface AgentUpdateActive extends AgentUpdateRow {
  assessment?: AgentUpdateAssessment;
}

export interface AgentVersionCount {
  ring: number;
  /** "" for devices that never reported a version. */
  version: string;
  devices: number;
}

export interface AgentRingSummary {
  ring: number;
  name: string;
  devices: number;
  /** The version this ring is offered; "" when no update has reached it. */
  target: string;
  versions: AgentVersionCount[];
}

export interface AgentUpdateStateCount {
  state: string;
  target: string;
  devices: number;
}

export interface AgentUpdateStatus {
  /** The server has agent releases and a key to sign offers with. */
  configured: boolean;
  releases: {
    version: string;
    platforms: string[];
    /** "stable" or "beta"; a beta release is not startable on a stable workspace. */
    channel?: string;
    startable?: boolean;
  }[];
  general_version: string;
  active?: AgentUpdateActive;
  recent: AgentUpdateRow[];
  rings: AgentRingSummary[];
  states: AgentUpdateStateCount[];
  /** Devices the rings leave out: not seen for 60 days (quarantined). They
   *  rejoin, and are offered updates, when they next check in. An older
   *  server does not send it. */
  not_seen_devices?: number;
}

/** "2 devices not seen for 60 days are not counted in the rings; …", or
 *  undefined when none are left out. */
export function notSeenRingNote(
  s: Pick<AgentUpdateStatus, "not_seen_devices">,
): string | undefined {
  const n = s.not_seen_devices ?? 0;
  if (n <= 0) return undefined;
  return `${n} device${n === 1 ? "" : "s"} not seen for 60 days ${n === 1 ? "is" : "are"} not counted in the rings; ${n === 1 ? "it rejoins, and is" : "they rejoin, and are"} offered the update, when ${n === 1 ? "it checks" : "they check"} in again.`;
}

export interface DeviceAgentUpdate {
  agent_version: string;
  ring: number;
  ring_name: string;
  state?: string;
  target?: string;
  detail?: string;
  at?: string;
  last_seen_at?: string;
  /** The version the device's ring is offered, when one is. */
  offered?: string;
}

const base = "/api/v1/agent-update";

export const agentUpdateApi = {
  status: () => request<AgentUpdateStatus>(base),
  start: (version: string, speed: AgentUpdateSpeed) =>
    request<AgentUpdateRow>(base, {
      method: "POST",
      body: JSON.stringify({ version, speed }),
    }),
  /** `reason` is why the person promoted by hand; it is recorded on the
   *  agent_update.promote audit row. */
  promote: (id: string, force = false, reason = "") =>
    request<{ ring: number; ring_name: string }>(
      `${base}/${encodeURIComponent(id)}/promote`,
      { method: "POST", body: JSON.stringify({ force, reason }) },
    ),
  /** Promote through every remaining ring, after the pilot ring passed. */
  promoteAll: (id: string, reason = "") =>
    request<RingWalk>(`${base}/${encodeURIComponent(id)}/promote-all`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  halt: (id: string, reason: string) =>
    request<{ status: string; reason: string }>(
      `${base}/${encodeURIComponent(id)}/halt`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),
  rollback: (id: string) =>
    request<AgentUpdateRow>(`${base}/${encodeURIComponent(id)}/rollback`, {
      method: "POST",
    }),
  device: (deviceId: string) =>
    request<DeviceAgentUpdate>(
      `/api/v1/devices/${encodeURIComponent(deviceId)}/agent-update`,
    ),
};

/* --- Speeds ------------------------------------------------------------------ */

/** Mirrors agentupdate.Service.Start: an hour's soak, twice a bundle's. */
export const AGENT_SPEED_INFO: Record<
  AgentUpdateSpeed,
  { label: string; description: string }
> = {
  standard: {
    label: "Standard",
    description:
      "An hour in each ring, widened automatically while the devices that took it stay up and healthy.",
  },
  cautious: {
    label: "Cautious",
    description:
      "The same checks, but each ring waits for someone to widen it here.",
  },
  emergency: {
    label: "Emergency",
    description:
      "No soak and no promotion window: each ring widens as soon as it is checked. It still halts if devices fail to update or go quiet.",
  },
};

export const AGENT_SPEEDS: readonly AgentUpdateSpeed[] = [
  "standard",
  "cautious",
  "emergency",
];

/* --- Versions ---------------------------------------------------------------- */

/**
 * Orders two agent versions, newest last. Dotted numbers compare as numbers
 * ("1.10.0" after "1.9.2"); anything else (a commit build) compares as text
 * after them, which is only a display order -- the server decides what is a
 * downgrade (internal/agentversion).
 */
export function compareVersions(a: string, b: string): number {
  const pa = a.replace(/^v/, "").split(/[.-]/);
  const pb = b.replace(/^v/, "").split(/[.-]/);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? "";
    const y = pb[i] ?? "";
    const nx = /^\d+$/.test(x) ? Number(x) : NaN;
    const ny = /^\d+$/.test(y) ? Number(y) : NaN;
    if (!Number.isNaN(nx) && !Number.isNaN(ny)) {
      if (nx !== ny) return nx - ny;
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return 0;
}

/**
 * The versions an update can start with: the server's releases, newest
 * first, without the one every ring is already on and anything older than
 * it (the server refuses those: a rollback is the way back).
 */
export function startableVersions(s: AgentUpdateStatus): string[] {
  // The general ring's offer reached every ring before it.
  const everywhere = s.rings[s.rings.length - 1]?.target ?? "";
  return s.releases
    .map((r) => r.version)
    .filter(
      (v) => !s.general_version || compareVersions(v, s.general_version) >= 0,
    )
    .filter((v) => v !== everywhere)
    .sort((a, b) => compareVersions(b, a));
}

/**
 * The dismissal key the update banner stores under
 * "dlp.agent-update-banner.dismissed": the day (UTC, like the account
 * banner's), the agent version the banner is asking for, and the patch
 * line it is asking for too -- so the prompt comes back the moment a
 * newer release or a worse patch position lands, and at the next day
 * otherwise. An empty string is a half that had nothing to say; a
 * dismiss under one set of facts does not hide a strip that now says
 * more.
 */
export function agentUpdateDismissKey(
  day: string,
  agentVersion: string | undefined,
  patchLine: string | undefined,
): string {
  return `agent-update-banner:${day}:${agentVersion ?? ""}:${patchLine ?? ""}`;
}

/**
 * "A new agent update is available": the one place that decides it, so the
 * banner and the dashboard's attention row agree. The newest release the
 * fleet can be offered that is strictly newer than what it runs.
 */
export interface AgentUpdateAvailable {
  /** The newest startable release, strictly newer than the fleet's. */
  version: string;
  /** The version the general ring is on (the fleet's own). */
  current: string;
}

export function agentUpdateAvailable(
  s: AgentUpdateStatus,
): AgentUpdateAvailable | undefined {
  // Nothing to ask when the server has no releases to offer, or when no
  // device has reported a version yet: with no fleet version "available"
  // would be a guess, and Rollout already says "no device has reported an
  // agent version yet".
  if (!s.configured || !s.general_version) return undefined;
  // The general ring's offer reached every ring before it, so a release it
  // already carries is not new. A beta release a stable workspace may not
  // start (the server's own "startable" flag) is not offered here.
  const everywhere = s.rings[s.rings.length - 1]?.target ?? "";
  const version = s.releases
    .filter((r) => r.startable !== false)
    .map((r) => r.version)
    .filter((v) => compareVersions(v, s.general_version) > 0)
    .filter((v) => v !== everywhere)
    .sort((a, b) => compareVersions(b, a))[0];
  if (!version) return undefined;
  // A rollout of this version is already in motion: the fleet is being
  // asked for it right now, so the prompt would only say "in progress".
  if (s.active?.version === version) return undefined;
  return { version, current: s.general_version };
}

/* --- Rings ------------------------------------------------------------------- */

export interface AgentRingRow {
  ring: number;
  name: string;
  devices: number;
  /** The version offered here, "" when none has reached it. */
  target: string;
  /** Devices running the target; with no target, the ring's busiest version. */
  onTarget: number;
  /** 0-100 for the bar. */
  percent: number;
  /** "4 on 1.2.0 · 1 on 1.1.0 · 1 not reported", busiest first. */
  versions: string;
}

function versionWords(v: AgentVersionCount): string {
  return v.version
    ? `${v.devices} on ${v.version}`
    : `${v.devices} not reported`;
}

/** The fleet's agent versions, ring by ring, and how far the offer has got. */
export function agentRingRows(s: AgentUpdateStatus): AgentRingRow[] {
  return s.rings.map((r) => {
    const onTarget = r.target
      ? (r.versions.find((v) => v.version === r.target)?.devices ?? 0)
      : 0;
    return {
      ring: r.ring,
      name: r.name,
      devices: r.devices,
      target: r.target,
      onTarget,
      percent: r.devices === 0 ? 0 : Math.round((onTarget / r.devices) * 100),
      versions: r.versions.length
        ? r.versions.map(versionWords).join(" · ")
        : "no devices",
    };
  });
}

/** How many devices report "managed" for a version: updated by their
 *  package manager, and not counted for or against the update. */
export function managedFor(s: AgentUpdateStatus, version: string): number {
  return s.states
    .filter((x) => x.state === "managed" && x.target === version)
    .reduce((n, x) => n + x.devices, 0);
}

/* --- States ------------------------------------------------------------------ */

const STATE_LABEL: Record<string, string> = {
  downloading: "downloading",
  restarting: "restarting into it",
  confirming: "confirming it stays up",
  updated: "updated",
  failed: "update failed",
  refused: "does not update itself",
  managed: "updated by package manager",
};

/** A device's reported update state, as a person reads it. */
export function updateStateLabel(state: string | undefined): string {
  if (!state) return "no update offered yet";
  return STATE_LABEL[state] ?? state;
}

export function updateStateTone(
  state: string | undefined,
): "good" | "warning" | "critical" | "info" | "neutral" {
  switch (state) {
    case "updated":
      return "good";
    case "failed":
      return "critical";
    case "downloading":
    case "restarting":
    case "confirming":
      return "info";
    case "refused":
      return "warning";
    default:
      return "neutral";
  }
}

/** The device page's one line about its agent and its update. */
export function deviceUpdateLine(d: DeviceAgentUpdate): string {
  const running = d.agent_version
    ? `Running ${d.agent_version}`
    : "No version reported yet";
  if (!d.offered)
    return `${running}. No agent update has reached the ${d.ring_name} ring.`;
  if (d.offered === d.agent_version) {
    return d.state === "managed"
      ? `${running}, the version its ring is offered, updated by package manager.`
      : `${running}, the version its ring is offered.`;
  }
  const about =
    d.target && d.target !== d.offered ? ` (about ${d.target})` : "";
  if (d.state === "managed")
    return `${running}. Its ring is offered ${d.offered}; this install is updated by package manager, so it takes it from your package repository.`;
  return `${running}. Its ring is offered ${d.offered}: ${updateStateLabel(d.state)}${about}.`;
}

/** The active update's state line, in the same voice as a bundle rollout's. */
export function agentUpdateState(a: AgentUpdateAssessment | undefined): {
  tone: "success" | "warning" | "info" | "error";
  text: string;
} {
  if (!a) return { tone: "info", text: "Waiting for the next check." };
  if (a.unhealthy)
    return {
      tone: "error",
      text: `Failed its health check: ${a.reason}. The promoter halts it; roll back to take it off the rings it reached.`,
    };
  if (a.awaiting_approval)
    return {
      tone: "info",
      text: `Ready for the next ring: ${a.reason.replace(/ — waiting for someone to widen it$/, "")}. This is a cautious update, so it waits for you.`,
    };
  if (a.outside_window)
    return {
      tone: "info",
      text: `${a.reason}.${a.frozen ? " Promoting by hand needs Promote anyway." : " You can promote it by hand now."}`,
    };
  if (a.promote)
    return { tone: "success", text: `Ready to widen: ${a.reason}.` };
  return { tone: "info", text: `Waiting: ${a.reason}.` };
}

/**
 * What the agent update's Promote confirmation says (the policy rollout's
 * FL-5, for agent versions): which ring or rings it moves to, how many
 * devices that offers it to, the current ring's evidence, an override when
 * forced, and whether it can be rolled back.
 */
export function agentPromoteImpact(
  rings: readonly AgentRingSummary[],
  row: AgentUpdateActive,
  opts: { all?: boolean; force?: boolean } = {},
): { title: string; body: string; confirmLabel: string } {
  const sorted = [...rings].sort((a, b) => a.ring - b.ring);
  const ahead = sorted.filter((r) => r.ring > row.ring);
  const targets = opts.all ? ahead : ahead.slice(0, 1);
  const devices = targets.reduce((n, r) => n + r.devices, 0);
  const plural = (n: number, one: string, many: string) =>
    `${n} ${n === 1 ? one : many}`;
  const where = opts.all
    ? targets.length > 0
      ? `through the ${targets.map((r) => r.name).join(", ")} ring${targets.length === 1 ? "" : "s"}`
      : "through the remaining rings"
    : `to the ${targets[0]?.name ?? "next"} ring`;
  const inThem = opts.all ? "those rings" : "that ring";
  const reach =
    targets.length === 0
      ? ""
      : devices === 0
        ? ` No device is in ${inThem} yet, so nothing is offered ${row.version} now.`
        : ` ${plural(devices, "device is", "devices are")} in ${inThem}, and will be offered ${row.version}${opts.all ? " ring by ring" : ""}.`;
  const a = row.assessment;
  const h = a?.health;
  const evidence = !h
    ? ""
    : h.devices === 0
      ? ` The ${row.ring_name} ring has no devices, so there is no evidence from it.`
      : ` In the ${row.ring_name} ring, ${h.on_version} of ${plural(h.devices, "device", "devices")} run ${row.version}, ${h.failed + h.silent} failed or never came back${
          h.crashed_devices > 0
            ? `, ${plural(h.crashed_devices, "agent", "agents")} crashed`
            : ", none crashed"
        }${a?.soaked ? "" : ", and its soak is not over"}.`;
  const stops = opts.all
    ? " It stops at the first ring a freeze, a closed promotion window or a failed health check holds."
    : "";
  const override = opts.force
    ? " A gate failed, so this is recorded as an override in the audit log."
    : "";
  const undo = row.rollback_to
    ? ` You can roll it back: Roll back offers ${row.rollback_to} to every ring again.`
    : row.previous_version
      ? ` Halt stops it widening; devices that took it keep it until an update replaces it.`
      : " There is no earlier version to roll back to; you can halt it.";
  return {
    title: opts.all
      ? `Promote agent ${row.version} through every remaining ring?`
      : `Promote agent ${row.version} ${where}?`,
    body: `It moves from the ${row.ring_name} ring ${where}.${reach}${evidence}${stops}${override}${undo}`,
    confirmLabel: opts.all
      ? "Promote through all rings"
      : opts.force
        ? "Promote anyway"
        : `Promote to ${targets[0]?.name ?? "the next ring"}`,
  };
}
