import { describe, expect, it } from "vitest";
import { groupRepeats, groupSpan } from "./eventGroups";
import type { EventRow } from "./api";

const ev = (id: string, at: string, over: Partial<EventRow> = {}): EventRow =>
  ({
    id,
    event_id: id,
    device_id: "d1",
    occurred_at: at,
    received_at: at,
    channel: "usb",
    operation: "file_copy",
    object_path: "C:\\kyc.xlsx",
    destination_kind: "removable",
    matches: {},
    verdict: "block",
    enforced: false,
    risk_score: 73,
    ...over,
  }) as EventRow;

describe("groupRepeats", () => {
  it("keeps a burst that crosses a clock hour as one group (RA1)", () => {
    const rows = ["11:02", "11:00", "10:58", "10:56", "10:54", "10:52"].map((t, i) =>
      ev(`e${i}`, `2026-11-24T${t}:00Z`),
    );
    const g = groupRepeats(rows, { splitOutcome: true });
    expect(g).toHaveLength(1);
    expect(g[0]!.events).toHaveLength(6);
    expect(groupSpan(g[0]!)).toMatch(/^6 occurrences between/);
  });

  it("starts a new group after a gap of more than an hour, or a different outcome", () => {
    const rows = [
      ev("a", "2026-11-24T14:00:00Z"),
      ev("b", "2026-11-24T12:30:00Z"),
      ev("c", "2026-11-24T12:20:00Z", { verdict: "warn" }),
    ];
    const g = groupRepeats(rows, { splitOutcome: true });
    expect(g.map((x) => x.events.map((e) => e.id))).toEqual([["a"], ["b"], ["c"]]);
  });
});
