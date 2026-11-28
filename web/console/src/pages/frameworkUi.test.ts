import { describe, expect, it } from "vitest";
import { ringPct } from "./frameworkUi";

describe("ringPct", () => {
  const fw = (satisfied: number, total: number) =>
    ({ summary: { satisfied, total, gaps: total - satisfied } }) as never;

  it("is the evidenced share of a framework's controls", () => {
    expect(ringPct(fw(3, 4))).toBe(75);
    expect(ringPct(fw(0, 5))).toBe(0);
  });

  it("is no percentage at all for a framework with no controls (N12)", () => {
    expect(ringPct(fw(0, 0))).toBeNull();
  });
});
