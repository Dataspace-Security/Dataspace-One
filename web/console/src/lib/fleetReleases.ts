/**
 * The v2 Releases page's client: every change travelling to the fleet (policy
 * bundle, agent update, patch deployment) as one list, from
 * GET /api/v1/fleet-releases (internal/server/api/fleet_releases.go).
 */
import { request } from "./api";

export type ReleaseType = "policy" | "agent" | "patch";
export type ReleaseStatus =
  "rolling" | "held" | "paused" | "complete" | "stopped";
export type Preset = "standard" | "cautious" | "emergency";

export interface ReleaseCheck {
  name: string;
  passed: boolean;
  detail?: string;
}

export type ReleaseAction =
  "promote" | "pause" | "resume" | "rollback" | "promote-all" | "halt";

export const ACTION_LABEL: Record<ReleaseAction, string> = {
  promote: "Promote",
  pause: "Pause",
  resume: "Resume",
  rollback: "Roll back",
  "promote-all": "Promote to all rings",
  halt: "Stop this release",
};

export interface FleetRelease {
  /** "<type>:<engine id>". The server sends the engine's bare id as `id`;
   *  use releaseKey() for the unique one. */
  id: string;
  type: ReleaseType;
  title: string;
  version?: string;
  scope: string;
  status: ReleaseStatus;
  ring: number;
  ring_name: string;
  preset: Preset;
  reason?: string;
  started_at: string;
  ring_since: string;
  finished_at?: string;
  checks?: ReleaseCheck[];
  approvals?: { by: string; at: string }[];
  started_by?: string;
  /** What a person can do to it now (the server decides). */
  actions?: ReleaseAction[];
  /** Per-ring timeline data for the release-detail chart. */
  chart_data?: {
    ring: number;
    ring_name: string;
    entered_at?: string | null;
    left_at?: string | null;
    devices: number;
    devices_on_version: number;
    /** False-positive reports from this ring since the release started
     *  (policy releases). */
    false_positives?: number;
    /** Agent and patch releases: devices that failed to take it, and those
     *  that neither took it nor failed (pending, or quiet after restart). */
    failed?: number;
    not_back?: number;
  }[];
}

export interface PresetView {
  id: Preset;
  label: string;
  description: string;
  auto_promote: boolean;
  skips_soak: boolean;
  needs_second_approver: boolean;
}

export interface FleetReleases {
  releases: FleetRelease[];
  presets: PresetView[];
  rings: string[];
}

export const TYPE_LABEL: Record<ReleaseType, string> = {
  policy: "Policy",
  agent: "Agent update",
  patch: "Patch",
};

export const STATUS_LABEL: Record<ReleaseStatus, string> = {
  rolling: "Rolling out",
  held: "Held",
  paused: "Paused",
  complete: "Complete",
  stopped: "Stopped",
};

export const releaseKey = (r: FleetRelease) => `${r.type}:${r.id}`;

export const isActive = (r: FleetRelease) =>
  r.status === "rolling" || r.status === "held" || r.status === "paused";

export function fleetReleases(
  query: {
    type?: ReleaseType[];
    status?: ReleaseStatus[];
    limit?: number;
  } = {},
): Promise<FleetReleases> {
  const q = new URLSearchParams();
  if (query.type?.length) q.set("type", query.type.join(","));
  if (query.status?.length) q.set("status", query.status.join(","));
  if (query.limit) q.set("limit", String(query.limit));
  const qs = q.toString();
  return request<FleetReleases>(`/api/v1/fleet-releases${qs ? `?${qs}` : ""}`);
}

/** The active releases grouped by the ring they have reached, pilot first.
 *  Every ring gets a lane, empty or not, so the lanes never lie about the
 *  ring count. */
export function lanes(
  releases: FleetRelease[],
  rings: string[],
): { ring: number; name: string; releases: FleetRelease[] }[] {
  return rings.map((name, ring) => ({
    ring,
    name,
    releases: releases.filter((r) => isActive(r) && r.ring === ring),
  }));
}

/** How many releases need a person: held or paused. The sidebar badge. */
export function needsAttention(releases: FleetRelease[]): number {
  return releases.filter((r) => r.status === "held" || r.status === "paused")
    .length;
}

/** Does one of promote, pause, resume or roll back through the release's own
 *  engine, so its permission checks and two-person rules apply. */
export function releaseAction(
  r: Pick<FleetRelease, "type" | "id">,
  action: ReleaseAction,
  reason: string,
) {
  return request<unknown>(
    `/api/v1/fleet-releases/${encodeURIComponent(`${r.type}:${r.id}`)}/${action}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason }),
    },
  );
}

export interface ReleaseHistoryEntry {
  at: string;
  by?: string;
  action: string;
  /** The move in the console's words: Started, Paused, Promoted... */
  label: string;
  reason?: string;
  ring?: number;
}

const idPath = (r: Pick<FleetRelease, "type" | "id">) =>
  encodeURIComponent(`${r.type}:${r.id}`);

/** The route a release's own page lives at. */
export const releaseHref = (r: Pick<FleetRelease, "type" | "id">) =>
  `/releases/${idPath(r)}`;

export function fleetRelease(key: string): Promise<FleetRelease> {
  return request<FleetRelease>(
    `/api/v1/fleet-releases/${encodeURIComponent(key)}`,
  );
}

export async function releaseHistory(
  key: string,
): Promise<ReleaseHistoryEntry[]> {
  const res = await request<{ history: ReleaseHistoryEntry[] }>(
    `/api/v1/fleet-releases/${encodeURIComponent(key)}/history`,
  );
  return res.history ?? [];
}
