/**
 * gaps-p5: Policies, editor, templates and rollout.
 *
 * The list summary (GA20), simulation breakdown (GA21), discarding a draft
 * (GA22), directory groups (GA23), template provenance (GA25), per-device
 * rollout detail (GA27), the move history (GA28) and per-ring gates (GA29).
 */
import { request } from "./api";

/* --- Policies list summary (GA20) ---------------------------------------- */

export interface PolicySummaryRow {
  id: string;
  description: string;
  template_id?: string;
  /** Events this policy decided in the range, on any device mode. */
  matches: number;
  last_changed_at?: string;
  /** The actor's email; empty when not known. */
  last_changed_by: string;
  last_change?: string;
}

export interface PolicySummary {
  range: "24h" | "7d" | "30d";
  since: string;
  total_matches: number;
  policies: PolicySummaryRow[];
}

export const policySummary = (range: "24h" | "7d" | "30d" = "7d") =>
  request<PolicySummary>(`/api/v1/policies/summary?range=${range}`);

/* --- Simulation breakdown (GA21) ----------------------------------------- */

export interface SimulationDevice {
  device_id: string;
  hostname: string;
  mode: "monitor" | "enforce" | string;
  user?: string;
  matched: number;
  would_stop: number;
}

/* --- Discard a draft (GA22) ---------------------------------------------- */

export interface DraftDiscard {
  from: number;
  to: number;
  discarded: number[];
}

export const discardPolicyDraft = (id: string) =>
  request<DraftDiscard>(`/api/v1/policies/${id}/discard-draft`, {
    method: "POST",
  });

/* --- Directory groups (GA23) --------------------------------------------- */

export interface DirectoryGroup {
  id: string;
  name: string;
  members: number;
  /** Members no device has reported as its signed-in user under a form
   *  that is them: their address, or DOMAIN\name where DOMAIN is mapped to
   *  their verified email domain (Settings › Email domains). A bare login
   *  or an unmapped domain never counts. A rule on the group cannot be
   *  enforced for them yet. */
  unmatched?: number;
}

/** A group's line in the policy editor: how many people. */
export function directoryGroupDetail(g: DirectoryGroup): string {
  return `${g.members} ${g.members === 1 ? "person" : "people"}`;
}

/** The notice under the directory groups for a group a rule cannot reach
 *  everyone in yet -- truthful about who it covers -- or undefined. */
export function directoryGroupWarning(
  g: DirectoryGroup,
  excluded = false,
): string | undefined {
  if (!g.unmatched) return undefined;
  const who = g.unmatched === 1 ? "1 person" : `${g.unmatched} people`;
  const effect = excluded
    ? "can't exclude them yet"
    : "can't be enforced for them yet";
  return `${g.name}: ${who} not yet seen signed in to any device as their address or as a mapped Windows domain (DOMAIN\\name), so this rule ${effect}.`;
}

export const directoryGroups = () =>
  request<{ groups: DirectoryGroup[] }>("/api/v1/directory-groups").then(
    (r) => r.groups ?? [],
  );

/* --- Template provenance and frameworks (GA25) --------------------------- */

export interface TemplateFramework {
  id: string;
  label: string;
  citation: string;
  count: number;
}

export interface TemplateUse {
  template_id: string;
  policy_id: string;
  policy_name: string;
  enabled: boolean;
}

export const templateUses = () =>
  request<{ uses: TemplateUse[] }>("/api/v1/policy-templates/in-use").then(
    (r) => r.uses ?? [],
  );

/* --- Rollout: per-device detail (GA27) ----------------------------------- */

export interface RolloutDevice {
  id: string;
  hostname: string;
  os: string;
  ring: number;
  bundle_version: number;
  on_version: boolean;
  last_seen_at?: string;
  /** When the device started reporting the bundle it runs now. */
  since?: string;
  policies_loaded: boolean;
  events_since_publish: number;
}

export interface RingDetail {
  ring: number;
  name: string;
  devices: number;
  on_bundle: number;
  loaded: number;
  events_since_publish: number;
}

export interface RolloutDevices {
  rollout_id: string;
  bundle_version: number;
  rings: RingDetail[];
  devices: RolloutDevice[];
}

export const rolloutDevices = (id: string) =>
  request<RolloutDevices>(`/api/v1/rollouts/${id}/devices`);

/* --- Rollout: move history (GA28) ---------------------------------------- */

export interface RolloutMove {
  id: string;
  rollout_id: string;
  bundle_version: number;
  kind:
    | "publish"
    | "rollback"
    | "restore"
    | "promote"
    | "complete"
    | "hold"
    | "halt"
    | "pause"
    | "resume";
  from_ring?: number;
  to_ring: number;
  to_ring_name: string;
  from_ring_name?: string;
  devices: number;
  actor_email: string;
  automatic: boolean;
  note: string;
  rolled_back_version?: number;
  at: string;
  rollout_status: string;
  latest: boolean;
}

export interface RolloutHistory {
  moves: RolloutMove[];
  total: number;
  limit: number;
  offset: number;
}

export const rolloutHistory = (limit = 6, offset = 0) =>
  request<RolloutHistory>(
    `/api/v1/rollouts/history?limit=${limit}&offset=${offset}`,
  );

/* --- Rollout: per-ring gates (GA29) -------------------------------------- */

export interface RingGate {
  ring: number;
  name: string;
  next_name: string;
  mode: "auto" | "manual";
  soak_seconds?: number;
  set: boolean;
  updated_at?: string;
}

export interface RingGates {
  gates: RingGate[];
  default_soak_seconds: number;
  can_edit: boolean;
}

export const ringGates = () => request<RingGates>("/api/v1/rollouts/gates");

export const setRingGate = (
  ring: number,
  body: { mode: "auto" | "manual"; soak_seconds?: number | null },
) =>
  request<RingGates>(`/api/v1/rollouts/gates/${ring}`, {
    method: "PUT",
    body: JSON.stringify(body),
  });
