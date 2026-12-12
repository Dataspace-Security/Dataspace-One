import { describe, expect, it } from "vitest";
import { presetOf, presetRange, shiftRange } from "./activity";

describe("activity date ranges", () => {
  const today = "2026-12-12";
  it("makes the presets in UTC days ending today", () => {
    expect(presetRange("today", today)).toEqual({ from: today, to: today });
    expect(presetRange("yesterday", today)).toEqual({
      from: "2026-12-11",
      to: "2026-12-11",
    });
    expect(presetRange("7d", today)).toEqual({ from: "2026-12-06", to: today });
    expect(presetRange("30d", today)).toEqual({
      from: "2026-11-13",
      to: today,
    });
  });
  it("names a range that is a preset, and calls the rest custom", () => {
    expect(presetOf(presetRange("7d", today), today)).toBe("7d");
    expect(presetOf({ from: "2026-12-01", to: "2026-12-03" }, today)).toBe(
      "custom",
    );
  });
  it("shifts by its own length and never past today", () => {
    const week = presetRange("7d", today);
    expect(shiftRange(week, -1, today)).toEqual({
      from: "2026-11-29",
      to: "2026-12-05",
    });
    expect(
      shiftRange({ from: "2026-11-29", to: "2026-12-05" }, 1, today),
    ).toEqual(week);
    expect(shiftRange(week, 1, today)).toEqual(week);
  });
});
