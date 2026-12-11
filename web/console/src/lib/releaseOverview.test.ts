import { describe, expect, it } from "vitest";
import type { FleetRelease } from "./fleetReleases";
import { movingNow, pausedLede, pausedRows } from "./releaseOverview";

const rel = (o: Partial<FleetRelease>): FleetRelease => ({
  id: "1",
  type: "policy",
  title: "Policy bundle v14",
  scope: "All devices",
  status: "rolling",
  ring: 1,
  ring_name: "Canary",
  preset: "standard",
  started_at: "2026-12-01T00:00:00Z",
  ring_since: "",
  ...o,
});

describe("release overview", () => {
  const list = [
    rel({ id: "a" }),
    rel({
      id: "b",
      type: "patch",
      status: "paused",
      reason: "disk alerts",
      started_at: "2026-12-03T00:00:00Z",
    }),
    rel({ id: "c", status: "complete" }),
    rel({ id: "d", status: "held", started_at: "2026-12-02T00:00:00Z" }),
  ];
  it("lists what is moving, newest first, leaving finished ones out", () => {
    expect(movingNow(list).map((r) => r.id)).toEqual(["b", "d", "a"]);
  });
  it("adds a Release paused row that links to the right page", () => {
    const rows = pausedRows(list);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      key: "paused:patch:b",
      label: "Release paused",
      href: "/patches",
      sub: "disk alerts",
      action: "Resume",
    });
  });
  it("says how many are paused in the greeting, or nothing", () => {
    expect(pausedLede(list)).toBe("1 release is paused.");
    expect(
      pausedLede([
        rel({ status: "paused" }),
        rel({ status: "paused", id: "2" }),
      ]),
    ).toBe("2 releases are paused.");
    expect(pausedLede([rel({})])).toBe("");
  });
});
