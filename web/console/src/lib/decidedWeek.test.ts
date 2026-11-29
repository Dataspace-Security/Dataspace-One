import { describe, expect, it } from "vitest";
import { decidedThisWeek, startOfWeek } from "./decidedWeek";

describe("decided this week (Overview and Requests agree)", () => {
  // Wednesday 2 Dec 2026, 15:00 local; the week starts Monday 30 Nov.
  const now = new Date(2026, 11, 2, 15, 0);
  const at = (d: number, h = 10) => new Date(2026, 10, d, h).toISOString();
  const atDec = (d: number, h = 10) => new Date(2026, 11, d, h).toISOString();

  it("starts the week on Monday 00:00 local time", () => {
    expect(startOfWeek(now)).toBe(new Date(2026, 10, 30, 0, 0).getTime());
  });

  it("counts approved and denied since Monday, never withdrawn or expired", () => {
    const rows = [
      { status: "approved", decided_at: atDec(1) },
      { status: "denied", decided_at: atDec(2) },
      { status: "withdrawn", decided_at: atDec(2) },
      { status: "expired", decided_at: atDec(1) },
      // Inside a rolling 7 days but last week: not this week.
      { status: "approved", decided_at: at(28) },
    ];
    expect(decidedThisWeek(rows, now).map((r) => r.status)).toEqual([
      "approved",
      "denied",
    ]);
  });
});
