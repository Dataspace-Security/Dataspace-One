import { describe, expect, it } from "vitest";
import type { WorkspaceRow } from "./api";
import {
  enforcementBadge,
  filterByQuery,
  filterByTab,
  hueOf,
  incidentBadge,
  initials,
  nearCap,
  needsAttention,
  seatLabel,
  seatPercent,
  switcherMeta,
  tabCounts,
  totals,
} from "./workspaces";

function ws(over: Partial<WorkspaceRow> = {}): WorkspaceRow {
  return {
    id: "t1",
    slug: "acme",
    name: "Acme India",
    region: "ap-south-1",
    plan: "team",
    role: "owner",
    seats: { used: 142, max: 150 },
    reporting: 131,
    open_incidents: 12,
    overdue_incidents: 2,
    enforcement: "monitor",
    current: true,
    ...over,
  };
}

describe("initials", () => {
  it("takes the first letter of up to two words", () => {
    expect(initials("Acme India")).toBe("AI");
    expect(initials("Nimbus Finserv")).toBe("NF");
    expect(initials("DLP Lab (sandbox)")).toBe("DL");
    expect(initials("Kaveri")).toBe("K");
    expect(initials("  ")).toBe("");
  });
});

describe("needsAttention", () => {
  const calm = ws({
    seats: { used: 61, max: 80 },
    reporting: 60,
    open_incidents: 3,
    overdue_incidents: 0,
  });

  it("is quiet when nothing is overdue, near cap or silent", () => {
    expect(needsAttention(calm)).toBe(false);
  });

  it("flags an overdue incident", () => {
    expect(needsAttention({ ...calm, overdue_incidents: 1 })).toBe(true);
  });

  it("flags a fleet within ten seats of its cap, or over it", () => {
    expect(needsAttention({ ...calm, seats: { used: 70, max: 80 } })).toBe(
      true,
    );
    expect(needsAttention({ ...calm, seats: { used: 69, max: 80 } })).toBe(
      false,
    );
    expect(needsAttention({ ...calm, seats: { used: 85, max: 80 } })).toBe(
      true,
    );
  });

  it("never treats an uncapped fleet as near its cap", () => {
    const uncapped = {
      ...calm,
      seats: { used: 5000, max: null },
      reporting: 5000,
    };
    expect(nearCap(uncapped)).toBe(false);
    expect(needsAttention(uncapped)).toBe(false);
  });

  it("flags more than ten devices gone quiet", () => {
    expect(needsAttention({ ...calm, reporting: 50 })).toBe(true);
    expect(needsAttention({ ...calm, reporting: 51 })).toBe(false);
  });
});

describe("tabs", () => {
  const rows = [
    ws({ slug: "acme", role: "owner" }), // overdue: attention
    ws({
      slug: "acme-eu",
      name: "Acme Europe",
      role: "admin",
      seats: { used: 61, max: 80 },
      reporting: 60,
      overdue_incidents: 0,
    }),
    ws({
      slug: "lab",
      name: "DLP Lab (sandbox)",
      role: "owner",
      seats: { used: 4, max: 25 },
      reporting: 4,
      open_incidents: 0,
      overdue_incidents: 0,
    }),
  ];

  it("counts and filters per tab", () => {
    expect(tabCounts(rows)).toEqual({ all: 3, owner: 2, attention: 1 });
    expect(filterByTab(rows, "owner").map((w) => w.slug)).toEqual([
      "acme",
      "lab",
    ]);
    expect(filterByTab(rows, "attention").map((w) => w.slug)).toEqual(["acme"]);
    expect(filterByTab(rows, "all")).toHaveLength(3);
  });

  it("searches name and slug without caring about case", () => {
    expect(filterByQuery(rows, "ACME").map((w) => w.slug)).toEqual([
      "acme",
      "acme-eu",
    ]);
    expect(filterByQuery(rows, "-eu").map((w) => w.slug)).toEqual(["acme-eu"]);
    expect(filterByQuery(rows, "  ")).toHaveLength(3);
  });
});

describe("totals", () => {
  it("adds the tiles up across every workspace", () => {
    const t = totals([
      ws(),
      ws({
        slug: "lab",
        role: "analyst",
        seats: { used: 4, max: 25 },
        reporting: 4,
        open_incidents: 0,
        overdue_incidents: 0,
      }),
    ]);
    expect(t).toEqual({
      workspaces: 2,
      owned: 1,
      openIncidents: 12,
      overdueIncidents: 2,
      devices: 146,
      notReporting: 11,
      nearCap: 1,
    });
  });
});

describe("badges and bars", () => {
  it("describes incidents by what is wrong with them", () => {
    expect(
      incidentBadge(ws({ open_incidents: 0, overdue_incidents: 0 })),
    ).toEqual({ tone: "neutral", label: "None" });
    expect(
      incidentBadge(ws({ open_incidents: 3, overdue_incidents: 0 })),
    ).toEqual({ tone: "info", label: "3" });
    expect(incidentBadge(ws())).toEqual({
      tone: "critical",
      label: "12 · 2 overdue",
    });
  });

  it("names the enforcement mode", () => {
    expect(enforcementBadge(ws({ enforcement: "enforce" })).label).toBe(
      "Enforcing",
    );
    expect(enforcementBadge(ws({ enforcement: "monitor" }))).toMatchObject({
      tone: "warning",
      label: "Monitoring",
    });
    // "Off" read as "enforcement switched off"; it means no device reported.
    expect(enforcementBadge(ws({ enforcement: "off" }))).toEqual({
      tone: "neutral",
      label: "No devices reporting",
    });
    // The emergency stop outranks whatever devices are set to.
    expect(
      enforcementBadge(ws({ enforcement: "enforce", emergency_stop: true })),
    ).toMatchObject({ tone: "critical", label: "Emergency stop" });
  });

  it("fills the seat bar towards the cap and not beyond it", () => {
    expect(seatPercent(ws())).toBe(95);
    expect(seatPercent(ws({ seats: { used: 200, max: 150 } }))).toBe(100);
    expect(seatPercent(ws({ seats: { used: 9, max: null } }))).toBeNull();
    expect(seatLabel(ws())).toBe("142/150");
    expect(seatLabel(ws({ seats: { used: 9, max: null } }))).toBe("9");
  });

  it("writes the switcher's small print", () => {
    expect(switcherMeta(ws())).toBe("Team · ap-south-1 · you are owner");
  });

  it("gives a slug a stable hue in 1..4", () => {
    for (const slug of ["acme", "acme-eu", "nimbus", "kaveri", "lab", ""]) {
      const h = hueOf(slug);
      expect(h).toBe(hueOf(slug));
      expect(h).toBeGreaterThanOrEqual(1);
      expect(h).toBeLessThanOrEqual(4);
    }
  });
});
