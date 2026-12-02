import { describe, expect, it } from "vitest";
import type { DataFlowEdge } from "./api";
import {
  axisTicks,
  dataFlowTotals,
  edgeKey,
  flowLayout,
  niceAxisMax,
} from "./dataFlow";

const edge = (
  label: string,
  channel: string,
  destination_kind: string | undefined,
  events: number,
  blocked = 0,
  max_risk = 10,
): DataFlowEdge =>
  ({
    label,
    channel,
    destination_kind,
    events,
    blocked,
    max_risk,
    last_seen: "2026-11-25T10:00:00Z",
  }) as DataFlowEdge;

describe("dataFlowTotals", () => {
  it("sums events and blocked, counts paths and keeps the highest risk", () => {
    const t = dataFlowTotals([
      edge("PAN", "usb", "removable", 6, 2, 78),
      edge("PAN", "email", "personal", 4, 0, 51),
    ]);
    expect(t).toEqual({ events: 10, blocked: 2, paths: 2, highestRisk: 78 });
  });
});

describe("niceAxisMax", () => {
  it("rounds up to a clean ceiling", () => {
    expect(niceAxisMax(80)).toBe(80);
    expect(niceAxisMax(92)).toBe(200);
    expect(niceAxisMax(6)).toBe(8);
    expect(niceAxisMax(0)).toBe(4);
    expect(axisTicks(100)).toEqual([0, 25, 50, 75, 100]);
  });
});

describe("edgeKey", () => {
  it("treats a missing destination kind as empty", () => {
    expect(edgeKey(edge("PAN", "usb", undefined, 1))).toBe(
      edgeKey(edge("PAN", "usb", "", 1)),
    );
  });
});

describe("flowLayout", () => {
  const edges = [
    edge("PAN", "usb", "removable", 6),
    edge("PAN", "email", "personal", 4),
    edge("Aadhaar", "usb", "removable", 3),
    edge("Aadhaar", "clipboard", undefined, 1),
  ];

  it("draws only the three keys the server sends, one node per value", () => {
    const l = flowLayout(edges, 960);
    const of = (c: string) =>
      l.nodes.filter((n) => n.column === c).map((n) => [n.key, n.value]);
    expect(of("label")).toEqual([
      ["PAN", 10],
      ["Aadhaar", 4],
    ]);
    expect(of("channel")).toEqual([
      ["usb", 9],
      ["email", 4],
      ["clipboard", 1],
    ]);
    expect(of("destination")).toEqual([
      ["removable", 9],
      ["personal", 4],
      ["", 1],
    ]);
  });

  it("conserves every event across both sets of bands", () => {
    const l = flowLayout(edges, 960);
    const left = l.links.filter((k) => k.from.column === "label");
    const right = l.links.filter((k) => k.from.column === "channel");
    const sum = (ks: typeof left) => ks.reduce((s, k) => s + k.value, 0);
    expect(sum(left)).toBe(14);
    expect(sum(right)).toBe(14);
    // PAN → USB is one band of 6, not split by destination.
    expect(
      left.find((k) => k.from.key === "PAN" && k.to.key === "usb")?.value,
    ).toBe(6);
  });

  it("fits inside the width it is given", () => {
    const l = flowLayout(edges, 700);
    expect(l.width).toBe(700);
    for (const n of l.nodes) expect(n.x).toBeLessThan(700);
  });
});

describe("dataFlowCsv", () => {
  it("writes one line per path and neutralises a formula in a label", async () => {
    const { dataFlowCsv } = await import("./dataFlow");
    const text = dataFlowCsv([
      {
        label: '=HYPERLINK("x")',
        channel: "email",
        destination_kind: "",
        events: 3,
        blocked: 1,
        max_risk: 40,
        last_seen: "2026-11-25T10:00:00Z",
      },
    ]);
    const [head, row, end] = text.split("\n");
    expect(head).toBe(
      "label,channel,destination_kind,events,reached_destination,blocked,highest_risk,last_seen",
    );
    expect(row).toBe(
      `"'=HYPERLINK(""x"")",email,,3,2,1,40,2026-11-25T10:00:00Z`,
    );
    expect(end).toBe("");
  });
});
