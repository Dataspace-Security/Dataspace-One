import type { PolicyStage } from "./api";
import type { Badge } from "./protection";

/**
 * The v2 release model's words for a policy (docs/V2_RELEASE_MODEL_PLAN.md).
 *
 * - **Goal** is what the policy is for: the verdict it reaches once it
 *   enforces (Log, Warn, Justify, Block).
 * - **State** is how far it has got: Off, Monitoring, Warning, Enforcing.
 *
 * State is today's stage under a plainer name (simulate -> Monitoring,
 * notify -> Warning, enforce -> Enforcing) plus Off for a disabled policy.
 * Nothing here changes what is stored or compiled; it only names it.
 */

export type PolicyState = "off" | "monitoring" | "warning" | "enforcing";
export type PolicyGoal = "log" | "warn" | "justify" | "block";

/** The State steps in order, Off first. */
export const STATES: readonly PolicyState[] = [
  "off",
  "monitoring",
  "warning",
  "enforcing",
];

export const STATE_INFO: Record<
  PolicyState,
  { label: string; short: string; tone: Badge["tone"] }
> = {
  off: {
    label: "Off",
    short: "Not on devices. Nothing is recorded, shown or blocked.",
    tone: "neutral",
  },
  monitoring: {
    label: "Monitoring",
    short:
      "Records what it would do. Users see nothing and nothing is blocked.",
    tone: "info",
  },
  warning: {
    label: "Warning",
    short: "Warns the user what would happen and lets them carry on.",
    tone: "warning",
  },
  enforcing: {
    label: "Enforcing",
    short: "Applies the policy's own verdict.",
    tone: "good",
  },
};

export const GOAL_INFO: Record<PolicyGoal, { label: string; short: string }> = {
  log: { label: "Log", short: "Record the activity and let it through." },
  warn: { label: "Warn", short: "Tell the user, and let them carry on." },
  justify: {
    label: "Justify",
    short: "Ask the user for a reason before the activity goes ahead.",
  },
  block: { label: "Block", short: "Stop the activity." },
};

const STAGE_TO_STATE: Record<PolicyStage, PolicyState> = {
  simulate: "monitoring",
  notify: "warning",
  enforce: "enforcing",
};

const STATE_TO_STAGE: Partial<Record<PolicyState, PolicyStage>> = {
  monitoring: "simulate",
  warning: "notify",
  enforcing: "enforce",
};

/** A policy's State: Off when disabled, else its stage by its new name. */
export function stateOf(
  stage: PolicyStage | undefined,
  enabled = true,
): PolicyState {
  if (!enabled) return "off";
  return STAGE_TO_STATE[stage ?? "enforce"] ?? "enforcing";
}

/** The stage a State is stored as; undefined for Off (that is `enabled`). */
export function stageOfState(state: PolicyState): PolicyStage | undefined {
  return STATE_TO_STAGE[state];
}

/** The Goal a stored verdict reads as. Unknown verdicts read as Log. */
export function goalOf(verdict: string | undefined): PolicyGoal {
  switch ((verdict ?? "").toLowerCase()) {
    case "allow":
    case "log":
      return "log";
    case "warn":
      return "warn";
    case "justify":
    case "approve":
      return "justify";
    case "block":
    case "quarantine":
      return "block";
    default:
      return "log";
  }
}

/**
 * The State steps a Goal needs, in order. A Log goal never warns or blocks,
 * so it has no Warning or Enforcing step; a Warn goal has no separate
 * Enforcing step beyond Warning's own, but keeps both so a policy can be
 * moved on once its evidence reads well.
 */
export function statesFor(goal: PolicyGoal): PolicyState[] {
  // A Log goal never warns, but its policies are still stored (and mostly
  // sit) at the enforce stage, so the track ends at Enforcing.
  if (goal === "log") return ["off", "monitoring", "enforcing"];
  return [...STATES];
}

export function stateBadge(
  stage: PolicyStage | undefined,
  enabled = true,
): Badge {
  const s = STATE_INFO[stateOf(stage, enabled)];
  return { label: s.label, tone: s.tone, title: s.short };
}

/** The next State toward Enforcing a Goal allows, or undefined at the end. */
export function nextState(
  state: PolicyState,
  goal: PolicyGoal,
): PolicyState | undefined {
  const steps = statesFor(goal);
  const i = steps.indexOf(state);
  return i >= 0 && i < steps.length - 1 ? steps[i + 1] : undefined;
}
