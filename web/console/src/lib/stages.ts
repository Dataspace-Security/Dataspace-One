import type {
  ImpactMetric,
  PolicyEvidence,
  PolicyStage,
  PublishSpeed,
  RollingRollout,
  RolloutStatus,
} from "./api";
import type { Badge } from "./protection";

/**
 * How a change reaches the fleet, in the console's words.
 *
 * - A **stage** is how far one policy has got from trial to enforcement:
 *   Simulate (recorded, nobody sees anything), Notify (the user is warned
 *   and can carry on), Enforce (the policy's own verdict).
 * - A **speed** is how one publish spreads: Standard, Cautious (a person
 *   widens every ring) or Emergency (no waiting, second person required).
 * - A rollout is **held** when the impact gate saw a jump in blocks,
 *   warnings, overrides or incidents, and waits for a person.
 */

/* --- Policy stages --------------------------------------------------------- */

export const STAGES: readonly PolicyStage[] = ["simulate", "notify", "enforce"];

export const STAGE_INFO: Record<
  PolicyStage,
  { label: string; short: string; tone: Badge["tone"] }
> = {
  simulate: {
    label: "Simulate",
    short:
      "Records what it would do. Users see nothing and nothing is blocked.",
    tone: "info",
  },
  notify: {
    label: "Notify",
    short:
      "Warns the user what would happen and lets them carry on. No incidents.",
    tone: "warning",
  },
  enforce: {
    label: "Enforce",
    short: "Applies the policy's own verdict.",
    tone: "good",
  },
};

export function stageBadge(stage: PolicyStage | undefined): Badge {
  const s = STAGE_INFO[stage ?? "enforce"];
  return { label: s.label, tone: s.tone, title: s.short };
}

/** The stage after this one, or undefined at enforce. */
export function nextStage(stage: PolicyStage): PolicyStage | undefined {
  const i = STAGES.indexOf(stage);
  return i >= 0 && i < STAGES.length - 1 ? STAGES[i + 1] : undefined;
}

const plural = (n: number, one: string, many: string) =>
  `${n.toLocaleString()} ${n === 1 ? one : many}`;

function since(iso: string, now: number): string {
  const ms = now - new Date(iso).getTime();
  const hours = ms / 3_600_000;
  if (hours < 1) return "under an hour";
  if (hours < 48) return plural(Math.floor(hours), "hour", "hours");
  return plural(Math.floor(hours / 24), "day", "days");
}

/**
 * One line of evidence for a policy in a trial stage: what someone reads
 * before moving it on. Undefined for a policy that has simply been
 * enforcing since before stages existed.
 */
export function evidenceLine(
  ev: PolicyEvidence | undefined,
  now = Date.now(),
): string | undefined {
  if (!ev) return undefined;
  if (ev.stage === "enforce" && !ev.changed_at) return undefined;
  if (!ev.live_since) return "Not on devices yet: publish to start.";
  const how =
    ev.stage === "enforce"
      ? "Enforcing"
      : ev.stage === "notify"
        ? "Notifying"
        : "Simulating";
  const window = `${how} for ${since(ev.live_since, now)}`;
  if (ev.matched === 0) return `${window}: no matches yet.`;
  const parts = [
    `matched ${plural(ev.matched, "time", "times")}`,
    `on ${plural(ev.devices, "device", "devices")}`,
    `by ${plural(ev.users, "user", "users")}`,
  ];
  const extra: string[] = [];
  if (ev.overrides > 0)
    extra.push(`${plural(ev.overrides, "override", "overrides")}`);
  if (ev.declined > 0)
    extra.push(`${ev.declined.toLocaleString()} turned back`);
  if (ev.incidents > 0)
    extra.push(`${plural(ev.incidents, "incident", "incidents")}`);
  return `${window}: ${parts.join(" ")}${extra.length ? ` · ${extra.join(" · ")}` : ""}.`;
}

/* --- Publish speeds -------------------------------------------------------- */

export const SPEEDS: readonly PublishSpeed[] = [
  "standard",
  "cautious",
  "emergency",
];

export const SPEED_INFO: Record<
  PublishSpeed,
  { label: string; description: string }
> = {
  standard: {
    label: "Standard",
    description:
      "Half an hour in each ring, widened automatically while agent health and policy impact stay normal.",
  },
  cautious: {
    label: "Cautious",
    description:
      "The same checks, but each ring waits for someone to widen it from the Rollout page.",
  },
  emergency: {
    label: "Emergency",
    description:
      "No waiting between rings and no impact check: for a block that has to reach every device now. A second person must approve it first.",
  },
};

/** The confirmation sentence's second half: how the publish will spread. */
export function speedSentence(speed: PublishSpeed): string {
  switch (speed) {
    case "cautious":
      return "It starts at the pilot ring and waits there, and at every ring after, for someone to widen it.";
    case "emergency":
      return "It goes to a second person for approval, then moves through every ring without waiting, halting only if agents become unhealthy.";
    default:
      return "It starts at the pilot ring, then canary, and widens ring by ring while agent health and policy impact stay normal.";
  }
}

/**
 * The confirm dialog's warning when the pilot ring has no devices: a pilot
 * ring always needs 2 reporting devices or a manual promote, so with none the
 * publish waits there until someone promotes it. Undefined when the pilot ring
 * has devices, is not listed, or the speed skips the wait (emergency).
 */
export function pilotEmptyWarning(
  rings: readonly { ring: number; devices: number }[] | undefined,
  speed: PublishSpeed,
): string | undefined {
  if (speed === "emergency") return undefined;
  const pilot = rings?.find((r) => r.ring === 0);
  if (!pilot || pilot.devices > 0) return undefined;
  return "The pilot ring has 0 devices (across all scopes), so this publish will wait at the pilot ring until someone promotes it.";
}

/* --- Rings ---------------------------------------------------------------- */

/**
 * How a device lands in each ring, for the ring's Hint. A derived ring is a
 * cutoff on a hash of the device id (store.ringCutoffs: 1%, 10%, 50%), so with
 * a small fleet a ring's real share can be far from its cutoff; the label
 * shows the real share and this says where the cutoff is.
 */
const RING_CUTOFF_HINT: Record<number, string> = {
  0: "Devices land here only when someone pins them from the Devices page.",
  1: "Devices whose id hashes below 1% land here.",
  2: "Devices whose id hashes between 1% and 10% land here.",
  3: "Devices whose id hashes between 10% and 50% land here.",
  4: "Devices whose id hashes at or above 50% land here.",
};

export function ringCutoffHint(ring: number): string | undefined {
  return RING_CUTOFF_HINT[ring];
}

/** A ring with its real share of the fleet: "canary · 3 devices (2%)". No
 *  share with an empty fleet, and "<1%" rather than a 0% that holds devices. */
export function ringShareLabel(
  ring: { name: string; devices: number },
  fleet: number,
): string {
  const count = `${ring.devices} ${ring.devices === 1 ? "device" : "devices"}`;
  if (fleet <= 0) return `${ring.name} · ${count}`;
  const pct = Math.round((ring.devices / fleet) * 100);
  const share = ring.devices > 0 && pct === 0 ? "<1%" : `${pct}%`;
  return `${ring.name} · ${count} (${share})`;
}

/**
 * Where the current bundle stands in one ring, in the rollout page's three
 * words: the ring a moving rollout is in is being checked, rings before it
 * (or every ring, once the last rollout completed) have it, rings after it
 * wait. An empty ring follows the same rule: the rollout passes through it.
 */
export type RingStage = "checking" | "paused" | "delivered" | "waiting";

export function ringStage(
  data: Pick<RolloutStatus, "active" | "recent">,
  ring: number,
): RingStage {
  const complete = (data.recent ?? []).find((r) => r.status === "complete");
  const reachedThrough = data.active ? data.active.ring : complete ? 4 : -1;
  if (data.active && ring === data.active.ring)
    return data.active.status === "paused" ? "paused" : "checking";
  return ring <= reachedThrough ? "delivered" : "waiting";
}

/** The chip for a ring stage: its word and tone. */
export const RING_STAGE_CHIP: Record<
  RingStage,
  { label: string; tone: "warning" | "success" | "neutral" }
> = {
  checking: { label: "Checking", tone: "warning" },
  paused: { label: "Paused", tone: "warning" },
  delivered: { label: "Delivered", tone: "success" },
  waiting: { label: "Waiting", tone: "neutral" },
};

/* --- Rollout state --------------------------------------------------------- */

/** The one-line state of a moving rollout, for its card. */
export function rolloutState(r: RollingRollout): {
  tone: "success" | "warning" | "info";
  text: string;
} {
  const a = r.assessment;
  if (r.status === "paused" || a?.paused)
    return { tone: "warning", text: pausedText(r) };
  if (!a) return { tone: "info", text: "Waiting for the next check." };
  if (a.hold)
    return {
      tone: "warning",
      text: `Held for review. ${capitalise(a.reason.replace(/^held for review: /, ""))}. Promote it anyway if this is what the change was meant to do, or halt or roll it back.`,
    };
  if (cannotSelfPromote(r))
    return {
      tone: "warning",
      text: ownerMustPromoteText(
        r.ring_name,
        a.health.devices,
        a.reporting_needed,
      ),
    };
  if (a.awaiting_devices)
    return {
      tone: "warning",
      text: awaitingDevicesText(r.ring_name, a.reporting_needed),
    };
  if (a.awaiting_approval)
    return {
      tone: "info",
      text: `Ready for the next ring: ${a.reason.replace(/ — waiting for someone to widen it$/, "")}. This is a cautious rollout, so it waits for you.`,
    };
  if (a.outside_window)
    return {
      tone: "info",
      text: `${capitalise(a.reason)}.${a.window_opens_at ? ` It widens on its own from ${new Date(a.window_opens_at).toLocaleString()}` : ""}${a.frozen ? "; promoting by hand needs Promote anyway." : "; you can promote it by hand now."}`,
    };
  if (a.promote)
    return { tone: "success", text: `Ready to widen: ${a.reason}.` };
  if (a.soaked) return { tone: "warning", text: `Held back: ${a.reason}.` };
  return { tone: "info", text: `Waiting: ${a.reason}.` };
}

/** How much of a ring's soak is left, in words; undefined when the server
 *  did not say. */
export function soakLeftWords(r: RollingRollout): string | undefined {
  const s = r.assessment?.soak_remaining_seconds;
  if (s === undefined) return undefined;
  if (s <= 0) return undefined;
  const m = Math.max(1, Math.round(s / 60));
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  return m % 60 ? `${h} h ${m % 60} min` : `${h} h`;
}

/** What the operator reads for a paused rollout, wherever it is shown. */
export function pausedText(r: RollingRollout): string {
  const why = r.pause_reason ? ` (${r.pause_reason})` : "";
  const left = soakLeftWords(r);
  const clock = left
    ? `its soak clock is stopped with ${left} left`
    : r.assessment?.soaked
      ? "its soak was already over"
      : "its soak clock is stopped";
  return `Paused at the ${r.ring_name} ring${why}. It does not widen, and ${clock}; the rings it reached keep being served it. Resume continues from the ${r.ring_name} ring.`;
}

/**
 * A soaked ring short of its reporting floor does not widen on its own; this
 * is what the operator reads, wherever the rollout is shown. The floor: the
 * pilot ring needs 2 reporting devices; a later ring with 0 devices is
 * skipped; any other later ring needs min(2, devices) reporting.
 */
export function awaitingDevicesText(ringName: string, needed = 2): string {
  const need =
    needed === 1
      ? "needs its 1 device to report"
      : `needs ${needed}+ reporting devices`;
  return `Waiting at ${ringName}: ${need} to advance, or promote it manually.`;
}

/**
 * A ring with fewer devices than its reporting floor can never gather the
 * evidence to widen by itself, however long it soaks (FL-6): the pilot ring
 * with no devices, or one device when two must report. The gate card and
 * the ring gates then both say a person must promote it. A later ring with
 * no devices is skipped by the server instead, so it is not one of these.
 */
export function cannotSelfPromote(r: RollingRollout): boolean {
  // A paused rollout promotes neither by itself nor by hand until resumed.
  if (r.status === "paused") return false;
  const a = r.assessment;
  const h = a?.health;
  if (!a || !h || a.skipped || a.reporting_needed === undefined) return false;
  return h.devices < a.reporting_needed;
}

/** What the operator reads for such a ring. */
export function ownerMustPromoteText(
  ringName: string,
  devices: number,
  needed = 2,
): string {
  const has =
    devices === 0
      ? "no devices"
      : `only ${devices} device${devices === 1 ? "" : "s"}`;
  return `The ${ringName} ring has ${has} to report (${needed} must), so it cannot promote by itself: an owner or admin must promote it.`;
}

function capitalise(s: string): string {
  return s ? s[0]!.toUpperCase() + s.slice(1) : s;
}

/** A metric's rate as a reviewer reads it: per device per day. */
export function perDeviceDay(rate: number): string {
  const v = rate * 24;
  if (v === 0) return "0";
  if (v < 0.1) return "<0.1";
  return v >= 10 ? v.toFixed(0) : v.toFixed(1);
}

/** "3.4× earlier versions", "new", or "normal". */
export function impactComparison(m: ImpactMetric): string {
  if (m.count === 0) return "none";
  if (m.baseline_rate === 0) return "none before this version";
  const ratio = m.rate / m.baseline_rate;
  if (ratio < 1.05) return "no higher than before";
  if (ratio >= 100) return "over 100× earlier versions";
  return `${ratio.toFixed(1)}× earlier versions`;
}

export const METRIC_LABEL: Record<string, string> = {
  blocks: "Blocks",
  warnings: "Warnings",
  "user overrides": "User overrides",
  "new incidents": "New incidents",
};

/* --- Promotion windows ----------------------------------------------------- */

export const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/** 600 → "10:00". */
export function hhmm(minute: number): string {
  const h = Math.floor(minute / 60) % 24;
  const m = minute % 60;
  return `${String(minute === 1440 ? 24 : h).padStart(2, "0")}:${String(m).padStart(2, "0")}`;
}

/** "10:00" → 600; undefined when it is not a time. */
export function parseHHMM(s: string): number | undefined {
  const m = /^(\d{1,2}):(\d{2})$/.exec(s.trim());
  if (!m) return undefined;
  const h = Number(m[1]);
  const min = Number(m[2]);
  if (h > 24 || min > 59 || (h === 24 && min > 0)) return undefined;
  return h * 60 + min;
}

/** A day mask (Monday = bit 0) as people write it: "Mon–Fri", "Mon, Wed". */
export function daysLabel(mask: number): string {
  const on = WEEKDAYS.filter((_, i) => mask & (1 << i));
  if (on.length === 7) return "every day";
  if (on.length === 0) return "no days";
  // A single run of consecutive days reads as a range.
  const idx = WEEKDAYS.map((_, i) => i).filter((i) => mask & (1 << i));
  const contiguous = idx.every((d, k) => k === 0 || d === idx[k - 1]! + 1);
  if (contiguous && idx.length > 2)
    return `${WEEKDAYS[idx[0]!]}–${WEEKDAYS[idx[idx.length - 1]!]}`;
  return on.join(", ");
}

/** One line for the Rollout page: what the window is. */
export function windowSummary(w: {
  enabled: boolean;
  start_minute: number;
  end_minute: number;
  days: number;
  timezone: string;
}): string {
  if (!w.enabled)
    return "Rollouts widen whenever their checks pass, at any hour.";
  return `Rollouts widen on their own only ${daysLabel(w.days)}, ${hhmm(w.start_minute)}–${hhmm(w.end_minute)} (${w.timezone}).`;
}
