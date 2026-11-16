import { describe, expect, it } from "vitest";
import { capNote } from "./Compliance";

const windows = (event: number) => ({
  event_days: event,
  evidence_days: 20,
});

describe("capNote", () => {
  it("says nothing for a plan with no cap", () => {
    expect(
      capNote({ retention: windows(400), plan_cap_days: 0 }),
    ).toBeUndefined();
    expect(capNote({ retention: windows(400) })).toBeUndefined();
  });
  it("says nothing when every window fits inside the cap", () => {
    expect(
      capNote({ retention: windows(30), plan_cap_days: 30 }),
    ).toBeUndefined();
  });
  it("warns that a longer window takes no effect", () => {
    const note = capNote({ retention: windows(400), plan_cap_days: 30 });
    expect(note).toContain("at most 30 days");
    expect(note).toContain("Incident history");
    expect(note).toContain("take no effect");
  });
});
