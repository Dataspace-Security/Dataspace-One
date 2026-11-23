import type {
  ImpactMetric,
  PolicyEvidence,
  PolicyStage,
  PublishSpeed,
  RollingRollout,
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

/* --- Rollout state --------------------------------------------------------- */

/** The one-line state of a moving rollout, for its card. */
export function rolloutState(r: RollingRollout): {
  tone: "success" | "warning" | "info";
  text: string;
} {
  const a = r.assessment;
  if (!a) return { tone: "info", text: "Waiting for the next check." };
  if (a.hold)
    return {
      tone: "warning",
      text: `Held for review. ${capitalise(a.reason.replace(/^held for review: /, ""))}. Promote it anyway if this is what the change was meant to do, or halt or roll it back.`,
    };
  if (a.awaiting_approval)
    return {
      tone: "info",
      text: `Ready for the next ring: ${a.reason.replace(/ — waiting for someone to widen it$/, "")}. This is a cautious rollout, so it waits for you.`,
    };
  if (a.promote)
    return { tone: "success", text: `Ready to widen: ${a.reason}.` };
  if (a.soaked) return { tone: "warning", text: `Held back: ${a.reason}.` };
  return { tone: "info", text: `Waiting: ${a.reason}.` };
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
