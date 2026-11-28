import { describe, expect, it } from "vitest";
import {
  hoursOfRange,
  rangeOfHours,
  teamEdges,
  teamTotals,
  topPairs,
} from "./dataFlowTeams";

const flows = [
  {
    group_id: "g1",
    group_name: "Finance laptops",
    channel: "usb",
    allowed: 1,
    warned: 0,
    would_block: 10,
    blocked: 0,
  },
  {
    group_id: "g1",
    group_name: "Finance laptops",
    channel: "browser_upload",
    allowed: 30,
    warned: 4,
    would_block: 0,
    blocked: 0,
  },
  {
    group_id: "",
    group_name: "Other",
    channel: "email",
    allowed: 5,
    warned: 0,
    would_block: 2,
    blocked: 1,
  },
];
const data = {
  range: "7d" as const,
  since: "",
  total: 53,
  outcomes: { allowed: 36, warned: 4, would_block: 12, blocked: 1 },
  flows,
};

describe("data flow by team", () => {
  it("reads the totals and the top would-block path", () => {
    expect(teamTotals(data)).toEqual({
      total: 53,
      wouldBlock: 12,
      warned: 4,
      blocked: 1,
      wouldBlockPct: 23,
      topPath: { team: "Finance laptops", channel: "usb", events: 10 },
    });
  });

  it("turns each non-zero outcome into one edge", () => {
    const edges = teamEdges(flows);
    expect(edges).toHaveLength(7);
    expect(edges.reduce((s, e) => s + e.events, 0)).toBe(53);
    expect(edges[0]).toMatchObject({
      label: "Finance laptops",
      channel: "usb",
      destination_kind: "allowed",
      events: 1,
    });
  });

  it("orders pairs by events and maps windows to ranges", () => {
    expect(topPairs(flows, 2).map((f) => f.channel)).toEqual([
      "browser_upload",
      "usb",
    ]);
    expect(rangeOfHours(24 * 30)).toBe("30d");
    expect(rangeOfHours(0)).toBe("all");
    expect(hoursOfRange("90d")).toBe(24 * 90);
    expect(hoursOfRange("nope")).toBeUndefined();
  });
});
