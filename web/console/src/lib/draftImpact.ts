import type { SimulationResult } from "./api";
import type { Rung } from "./modeLadder";

/**
 * The editor's last-step line: "In the last 7 days this would have blocked
 * N / warned M", for the rule as drafted, saved or not.
 *
 * The numbers come from the server's replay (POST /api/v1/policies/simulate
 * with window_days 7): the stored events of the last week run through the
 * real evaluator with this draft alone. The draft carries its intended
 * verdict whatever rung it is on, so on Simulate the line is what enforcing
 * it would have done -- the question being decided there.
 */

/** The replay window the editor asks for, in days. */
export const IMPACT_WINDOW_DAYS = 7;

export interface WeekImpact {
  matched: number;
  blocked: number;
  warned: number;
  asked: number;
  recorded: number;
  /** Blocked here but let through when it happened. */
  newlyBlocked: number;
  /** The replay read a sample, not every event in the window. */
  sampled: boolean;
  evaluated: number;
  available: number;
}

export function weekImpact(r: SimulationResult): WeekImpact {
  const v = r.by_verdict ?? {};
  const n = (k: string) => v[k] ?? 0;
  return {
    matched: r.matched,
    blocked: n("block") + n("quarantine"),
    warned: n("warn"),
    asked: n("justify") + n("approve"),
    recorded: n("log") + n("allow"),
    newlyBlocked: r.newly_blocked,
    sampled: r.available > r.evaluated,
    evaluated: r.evaluated,
    available: r.available,
  };
}

const count = (n: number) => n.toLocaleString();

/** The sentence, worded for the rung the draft is on. */
export function impactSentence(i: WeekImpact, rung: Rung): string {
  const lead =
    rung === "simulate"
      ? `Once enforced: in the last ${IMPACT_WINDOW_DAYS} days this would have`
      : `In the last ${IMPACT_WINDOW_DAYS} days this would have`;
  let s = `${lead} blocked ${count(i.blocked)} / warned ${count(i.warned)}`;
  if (i.asked > 0) s += ` / asked for a reason ${count(i.asked)} times`;
  s += ".";
  if (i.matched === 0) {
    s += " Nothing in the week's events matches it.";
  } else if (i.blocked === 0 && i.warned === 0 && i.asked === 0) {
    s += ` It would have recorded ${count(i.matched)} ${i.matched === 1 ? "match" : "matches"}.`;
  } else if (i.newlyBlocked > 0) {
    s += ` ${count(i.newlyBlocked)} of the blocks went through when they happened.`;
  }
  if (i.sampled) {
    s += ` Counted over ${count(i.evaluated)} of ${count(i.available)} events, so treat it as indicative.`;
  }
  return s;
}
