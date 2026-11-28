import { describe, expect, it } from "vitest";
import type { Incident } from "./api";
import { heroLede, ledeSentence, newIncidents, openCount } from "./overview";

function inc(id: string, status: Incident["status"]): Incident {
  return {
    id,
    status,
    severity: "low",
    risk_score: 10,
    first_seen: "2026-11-27T00:00:00Z",
    last_seen: "2026-11-27T00:00:00Z",
    event_count: 1,
  } as Incident;
}

describe("newIncidents", () => {
  it("keeps only status new, in the server's order, at most 8", () => {
    const list = [
      inc("a", "investigating"),
      ...Array.from({ length: 10 }, (_, i) => inc(`n${i}`, "new")),
      inc("r", "resolved"),
    ];
    const top = newIncidents(list);
    expect(top).toHaveLength(8);
    expect(top.map((i) => i.id)).toEqual(
      Array.from({ length: 8 }, (_, i) => `n${i}`),
    );
  });

  it("is empty before the list loads", () => {
    expect(newIncidents(undefined)).toEqual([]);
  });
});

describe("openCount", () => {
  it("is new plus investigating-or-waiting, from the summary", () => {
    expect(openCount({ incidents_open: 9, incidents_investigating: 3 })).toBe(
      12,
    );
  });
});

describe("heroLede", () => {
  it("never calls monitor-mode devices reporting when none has reported", () => {
    const lede = heroLede({
      monitorOnly: true,
      monitoring: 14,
      reporting: 0,
      blocked: 0,
      range: "24h",
    });
    expect(lede).toEqual(["all 14 devices are set to Monitor mode; none has reported today"]);
    expect(ledeSentence(lede)).toBe(
      "All 14 devices are set to Monitor mode; none has reported today.",
    );
    expect(lede.join(" ")).not.toMatch(/reporting/);
  });

  it("says 'would have been stopped' while nothing enforces", () => {
    expect(
      heroLede({ monitorOnly: true, monitoring: 4, blocked: 3, range: "24h" }),
    ).toEqual([
      "all 4 devices are set to Monitor mode, so nothing is blocked yet",
      "3 events would have been stopped in the last 24 hours",
    ]);
  });

  it("says 'blocked' once a device enforces", () => {
    expect(
      heroLede({ monitorOnly: false, monitoring: 2, blocked: 1, range: "7d" }),
    ).toEqual(["1 event was blocked in the last 7 days"]);
  });

  it("names an active rollout and drops empty clauses", () => {
    expect(
      heroLede({
        monitorOnly: false,
        blocked: 0,
        range: "30d",
        activeRollout: { bundle_version: 12, ring_name: "Pilot" },
      }),
    ).toEqual(["bundle v12 is at the Pilot ring"]);
  });

  it("uses the singular for one monitoring device", () => {
    expect(
      heroLede({ monitorOnly: true, monitoring: 1, blocked: 0, range: "24h" }),
    ).toEqual([
      "the 1 device is set to Monitor mode, so nothing is blocked yet",
    ]);
  });
});
