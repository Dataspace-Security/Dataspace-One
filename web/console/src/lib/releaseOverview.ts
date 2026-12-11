/**
 * The Overview's v2 release additions (docs/V2_RELEASE_MODEL_PLAN.md, Phase
 * 5): the "Releases moving now" list, a "Release paused" row for Needs your
 * attention, and the clause the greeting adds when releases are paused. Pure,
 * and only added to: nothing the Overview shows today is removed.
 */
import type { NeedRow } from "./dashboard";
import {
  isActive,
  releaseKey,
  TYPE_LABEL,
  type FleetRelease,
} from "./fleetReleases";

/** Where a paused release is resumed: its own page, which runs that
 *  engine's permission checks. */
const PAGE: Record<FleetRelease["type"], string> = {
  policy: "/rollout",
  agent: "/rollout",
  patch: "/patches",
};

/** The releases still moving or waiting, newest first. */
export function movingNow(releases: readonly FleetRelease[]): FleetRelease[] {
  return releases
    .filter(isActive)
    .sort((a, b) => b.started_at.localeCompare(a.started_at));
}

/** One "Release paused" row per paused release. A held release already has
 *  its own row from the rollout it belongs to, so only pauses are added. */
export function pausedRows(releases: readonly FleetRelease[]): NeedRow[] {
  return releases
    .filter((r) => r.status === "paused")
    .map((r) => ({
      key: `paused:${releaseKey(r)}`,
      tone: "warning" as const,
      label: "Release paused",
      title: `${r.title} paused at the ${r.ring_name} ring`,
      sub:
        r.reason ||
        `${TYPE_LABEL[r.type]} release, waiting for a person to resume it`,
      href: PAGE[r.type],
      action: "Resume",
    }));
}

/** The greeting's added sentence, or "" when nothing is paused. */
export function pausedLede(releases: readonly FleetRelease[]): string {
  const n = releases.filter((r) => r.status === "paused").length;
  if (n === 0) return "";
  return n === 1 ? "1 release is paused." : `${n} releases are paused.`;
}
