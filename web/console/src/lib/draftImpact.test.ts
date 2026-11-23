import { describe, expect, it } from "vitest";
import type { SimulationResult } from "./api";
import { impactSentence, weekImpact } from "./draftImpact";

function result(over: Partial<SimulationResult>): SimulationResult {
  return {
    evaluated: 100,
    available: 100,
    since: "2026-11-17T00:00:00Z",
    matched: 0,
    by_verdict: {},
    newly_blocked: 0,
    affected_users: 0,
    affected_devices: 0,
    samples: [],
    ...over,
  } as SimulationResult;
}

describe("the last-step line", () => {
  it("counts blocks, warnings and reasons asked from the replay", () => {
    const i = weekImpact(
      result({
        matched: 9,
        by_verdict: { block: 5, quarantine: 1, warn: 2, justify: 1 },
        newly_blocked: 4,
      }),
    );
    expect(i).toMatchObject({
      blocked: 6,
      warned: 2,
      asked: 1,
      newlyBlocked: 4,
    });
    expect(impactSentence(i, "block")).toBe(
      "In the last 7 days this would have blocked 6 / warned 2 / asked for a reason 1 times. 4 of the blocks went through when they happened.",
    );
  });

  it("says a trial's numbers are what enforcing it would do", () => {
    const i = weekImpact(result({ matched: 3, by_verdict: { block: 3 } }));
    expect(impactSentence(i, "simulate")).toMatch(
      /^Once enforced: in the last 7 days this would have blocked 3 \/ warned 0\./,
    );
  });

  it("says so when nothing matches, and when it only records", () => {
    expect(impactSentence(weekImpact(result({})), "warn")).toBe(
      "In the last 7 days this would have blocked 0 / warned 0. Nothing in the week's events matches it.",
    );
    expect(
      impactSentence(
        weekImpact(result({ matched: 1, by_verdict: { log: 1 } })),
        "log",
      ),
    ).toContain("It would have recorded 1 match.");
  });

  it("flags a sampled replay", () => {
    const i = weekImpact(
      result({
        matched: 2,
        evaluated: 20000,
        available: 31000,
        by_verdict: { warn: 2 },
      }),
    );
    expect(impactSentence(i, "warn")).toContain(
      "Counted over 20,000 of 31,000 events",
    );
  });
});
