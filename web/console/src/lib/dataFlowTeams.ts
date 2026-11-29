/**
 * The Data flow page's team view, minus the rendering: team (device group)
 * → channel → outcome, from GET /api/v1/analytics/data-flow?by=group. The
 * flow diagram reuses lib/dataFlow's layout by reading each team × channel ×
 * outcome count as an edge whose three keys are those three things.
 */
import type { DataFlowEdge } from "./api";
import type { DataFlowByGroup, DataFlowRange, GroupFlow } from "./api-p6";

export type Outcome = "allowed" | "warned" | "would_block" | "blocked";

export const OUTCOMES: readonly {
  key: Outcome;
  label: string;
  color: string;
  hint: string;
}[] = [
  {
    key: "allowed",
    label: "Allowed",
    color: "var(--tone-success-dot)",
    hint: "No policy asked to warn or block; the event was logged.",
  },
  {
    key: "warned",
    label: "Warned",
    color: "var(--tone-warning-dot)",
    hint: "The person saw a warning, or was asked for a reason or an approval, and chose whether to continue.",
  },
  {
    key: "would_block",
    label: "Would block",
    color: "var(--tone-danger-dot)",
    hint: "A block rule matched on a device in Monitor mode, so the event was logged, not stopped.",
  },
  {
    key: "blocked",
    label: "Blocked",
    color: "color-mix(in srgb, var(--tone-danger-dot) 70%, black)",
    hint: "A block rule matched on a device that enforces, and the transfer was stopped.",
  },
];

export function outcomeOf(key: string) {
  return OUTCOMES.find((o) => o.key === key);
}

/** The page's windows as the server's range values. */
export const RANGE_OF_HOURS: Record<number, DataFlowRange> = {
  [24 * 7]: "7d",
  [24 * 30]: "30d",
  [24 * 90]: "90d",
  0: "all",
};

export function rangeOfHours(hours: number): DataFlowRange {
  return RANGE_OF_HOURS[hours] ?? "7d";
}

export function hoursOfRange(range: string | null): number | undefined {
  const hit = Object.entries(RANGE_OF_HOURS).find(([, r]) => r === range);
  return hit ? Number(hit[0]) : undefined;
}

export function flowEvents(f: GroupFlow): number {
  return f.allowed + f.warned + f.would_block + f.blocked;
}

/** One edge per team × channel × outcome with any events, for flowLayout:
 *  label = team, channel = channel, destination_kind = outcome. */
export function teamEdges(flows: readonly GroupFlow[]): DataFlowEdge[] {
  const out: DataFlowEdge[] = [];
  for (const f of flows)
    for (const o of OUTCOMES) {
      const n = f[o.key];
      if (n > 0)
        out.push({
          label: f.group_name,
          channel: f.channel,
          destination_kind: o.key,
          events: n,
          blocked: o.key === "blocked" ? n : 0,
          max_risk: 0,
          last_seen: "",
        });
    }
  return out;
}

export interface TeamTotals {
  total: number;
  wouldBlock: number;
  warned: number;
  blocked: number;
  /** Whole percent of the total. */
  wouldBlockPct: number;
  /** The team × channel pair with the most would-block events. */
  topPath?: { team: string; channel: string; events: number };
}

export function teamTotals(d: DataFlowByGroup): TeamTotals {
  let top: GroupFlow | undefined;
  for (const f of d.flows)
    if (f.would_block > 0 && (!top || f.would_block > top.would_block)) top = f;
  return {
    total: d.total,
    wouldBlock: d.outcomes.would_block,
    warned: d.outcomes.warned,
    blocked: d.outcomes.blocked,
    wouldBlockPct:
      d.total > 0 ? Math.round((d.outcomes.would_block / d.total) * 100) : 0,
    topPath: top
      ? { team: top.group_name, channel: top.channel, events: top.would_block }
      : undefined,
  };
}

/** The busiest team × channel pairs, most events first. */
export function topPairs(flows: readonly GroupFlow[], n = 6): GroupFlow[] {
  return [...flows]
    .sort(
      (a, b) =>
        flowEvents(b) - flowEvents(a) ||
        a.group_name.localeCompare(b.group_name) ||
        a.channel.localeCompare(b.channel),
    )
    .slice(0, n);
}
