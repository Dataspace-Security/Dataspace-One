import { describe, expect, it } from "vitest";
import type { Incident } from "./api";
import {
  ageWord,
  firstName,
  greeting,
  openIncidentStats,
  protectionPhrase,
} from "./overview";

const NOW = new Date(2026, 10, 27, 12, 0, 0);
const NOW_MS = NOW.getTime();

function incident(over: Partial<Incident>): Incident {
  return {
    id: "01HZX0000000000000000001",
    status: "new",
    severity: "high",
    risk_score: 70,
    first_seen: NOW.toISOString(),
    last_seen: NOW.toISOString(),
    event_count: 1,
    ...over,
  };
}

describe("openIncidentStats", () => {
  it("counts severities, overdue, unassigned, mine and the oldest", () => {
    const rows = openIncidentStats(
      [
        incident({ id: "a", severity: "high", first_seen: new Date(NOW_MS - 40 * 3_600_000).toISOString(), sla_due_at: new Date(NOW_MS - 4 * 3_600_000).toISOString() }),
        incident({ id: "b", severity: "medium", assigned_to: "u-me", first_seen: new Date(NOW_MS - 30 * 3_600_000).toISOString() }),
        incident({ id: "c", severity: "low", first_seen: new Date(NOW_MS - 5 * 3_600_000).toISOString() }),
        incident({ id: "d", status: "resolved", severity: "critical" }),
      ],
      "u-me",
      NOW_MS,
    );
    expect(rows.open).toBe(3);
    expect(rows.overdue).toBe(1);
    expect(rows.severity).toEqual({ critical: 0, high: 1, medium: 1, low: 1 });
    expect(rows.unassigned).toBe(2);
    expect(rows.assignedToYou).toBe(1);
    expect(rows.oldest).toBe("40 h");
    // Newest-first: a is 40 h old, c is 5 h, b is 30 h.
    expect(rows.newest.map((i) => i.id)).toEqual(["c", "b", "a"]);
  });

  it("falls back to the score's band for an unknown severity word", () => {
    const rows = openIncidentStats(
      [incident({ id: "x", severity: "unknown-sev", risk_score: 95 })],
      "u",
      NOW_MS,
    );
    expect(rows.severity.critical).toBe(1);
    expect(rows.open).toBe(1);
  });

  it("is all-zero with a null oldest when nothing is open", () => {
    const rows = openIncidentStats([], "u", NOW_MS);
    expect(rows).toMatchObject({
      open: 0,
      overdue: 0,
      unassigned: 0,
      assignedToYou: 0,
      oldest: null,
      newest: [],
    });
  });
});

describe("protectionPhrase", () => {
  it("tracks the share, never inventing a score", () => {
    expect(protectionPhrase(14, 14)).toBe("fully protected");
    expect(protectionPhrase(11, 14)).toBe("mostly protected");
    expect(protectionPhrase(8, 14)).toBe("largely protected");
    expect(protectionPhrase(4, 14)).toBe("partly protected");
    expect(protectionPhrase(1, 14)).toBe("only partly protected");
    expect(protectionPhrase(0, 14)).toBe("not protected yet");
    expect(protectionPhrase(0, 0)).toBe("waiting for your first device");
  });
});

describe("greeting and firstName", () => {
  it("greetes by the hour bands", () => {
    expect(greeting(9)).toBe("Good morning");
    expect(greeting(11)).toBe("Good morning");
    expect(greeting(12)).toBe("Good afternoon");
    expect(greeting(16)).toBe("Good afternoon");
    expect(greeting(17)).toBe("Good evening");
  });

  it("names from the display name, else the email local part", () => {
    expect(firstName("Samiran Patel", "samiran@acme.in")).toBe("Samiran");
    expect(firstName(undefined, "samiran@acme.in")).toBe("Samiran");
    expect(firstName("", "ravi.k@acme.in")).toBe("Ravi.k");
  });
});

describe("ageWord", () => {
  it("hours under 48, days above", () => {
    expect(ageWord(40 * 3_600_000)).toBe("40 h");
    expect(ageWord(72 * 3_600_000)).toBe("3 d");
    expect(ageWord(0)).toBe("1 h");
  });
});
