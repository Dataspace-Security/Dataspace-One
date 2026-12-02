import type { RingSummary, RollingRollout } from "./api";

/**
 * What the Promote confirmation says before a bundle widens by hand (FL-5):
 * which ring it moves to, how many devices that offers it to, the evidence
 * the current ring holds, and that it can be rolled back. Worked out only
 * from the rollout status the page already read.
 */
export interface PromoteImpact {
  title: string;
  body: string;
  confirmLabel: string;
}

const plural = (n: number, one: string, many: string) =>
  `${n} ${n === 1 ? one : many}`;

export function promoteImpact(
  rings: RingSummary[],
  row: RollingRollout,
  opts: { all?: boolean; force?: boolean } = {},
): PromoteImpact {
  const sorted = [...rings].sort((a, b) => a.ring - b.ring);
  const ahead = sorted.filter((r) => r.ring > row.ring);
  const targets = opts.all ? ahead : ahead.slice(0, 1);
  const devices = targets.reduce((n, r) => n + r.devices, 0);
  const v = `v${row.bundle_version}`;
  const scoped = !!row.device_group_id;

  const where = opts.all
    ? targets.length > 0
      ? `through the ${targets.map((r) => r.name).join(", ")} ring${targets.length === 1 ? "" : "s"}`
      : "through the remaining rings"
    : `to the ${targets[0]?.name ?? "next"} ring`;
  // The ring counts are the fleet's; a group's rollout reaches only the
  // group's devices in those rings.
  const inThem = opts.all ? "those rings" : "that ring";
  const reach =
    targets.length === 0
      ? ""
      : devices === 0
        ? ` No device is in ${inThem} yet, so nothing is offered ${v} now.`
        : scoped
          ? ` ${plural(devices, "device is", "devices are")} in ${inThem} across the fleet; this group's are offered ${v}${opts.all ? " ring by ring" : ""}.`
          : ` ${plural(devices, "device is", "devices are")} in ${inThem}, and will be offered ${v}${opts.all ? " ring by ring" : ""}.`;

  const a = row.assessment;
  const h = a?.health;
  const reporting = h?.reporting_on_version ?? h?.reporting;
  const evidence = !a
    ? ""
    : h && h.devices === 0
      ? ` The ${row.ring_name} ring has no devices, so there is no evidence from it.`
      : h && reporting !== undefined
        ? ` In the ${row.ring_name} ring, ${reporting} of ${plural(h.devices, "device", "devices")} reported on ${v}${
            h.crashed_devices > 0
              ? `, ${plural(h.crashed_devices, "device", "devices")} crashed`
              : ", none crashed"
          }${a.soaked ? "" : ", and its soak is not over"}.`
        : "";

  const stops = opts.all
    ? " It stops at the first ring a freeze, a closed promotion window, or a failed health or impact check holds."
    : "";
  const override = opts.force
    ? " A gate failed, so this is recorded as an override in the audit log."
    : "";
  const undo =
    row.rollback_to !== undefined
      ? ` You can roll it back: Roll back stops ${v} and publishes v${row.rollback_to}'s content again as a new version from the pilot ring.`
      : ` ${v} is the first bundle for this scope, so there is no earlier version to roll back to; you can halt it.`;

  return {
    title: opts.all
      ? `Promote bundle ${v} through every remaining ring?`
      : `Promote bundle ${v} ${where}?`,
    body: `It moves from the ${row.ring_name} ring ${where}.${reach}${evidence}${stops}${override}${undo}`,
    confirmLabel: opts.all
      ? "Promote through all rings"
      : opts.force
        ? "Promote anyway"
        : `Promote to ${targets[0]?.name ?? "the next ring"}`,
  };
}
