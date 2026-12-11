import { describe, expect, it } from "vitest";
import type { EventRow, Incident } from "./api";
import {
  allVisibleSelected,
  bulkSummary,
  detectorsIn,
  filterQueue,
  isOverdue,
  likelyDetector,
  normaliseTag,
  policyEditorLink,
  pruneSelection,
  rankRates,
  rankSuggestions,
  statusCounts,
  suggestionTitle,
  tagCounts,
  tagsInSelection,
  toggleAllVisible,
  toggleSelected,
  trustableHost,
  trustedScope,
  type TuningSuggestion,
} from "./inbox";
import { subjectLabel, subjectTitle } from "./userDisplay";

function incident(over: Partial<Incident> = {}): Incident {
  return {
    id: over.id ?? Math.random().toString(36).slice(2),
    status: "new",
    severity: "high",
    risk_score: 50,
    first_seen: "2026-11-24T08:00:00Z",
    last_seen: "2026-11-24T09:00:00Z",
    event_count: 1,
    ...over,
  };
}

function suggestion(over: Partial<TuningSuggestion> = {}): TuningSuggestion {
  return {
    kind: "raise_min_count",
    policy_id: "p1",
    policy_name: "PAN",
    detector: "pan",
    current: "1",
    proposed: "3",
    avoided: 2,
    kept_true: 1,
    false_positives: 2,
    resolved: 4,
    rate: 0.5,
    reason: "",
    score: 0,
    ...over,
  };
}

describe("statusCounts", () => {
  const rows = [
    incident({ status: "new" }),
    incident({ status: "new" }),
    incident({ status: "waiting" }),
    incident({ status: "resolved" }),
  ];

  it("counts the loaded incidents when the server sends no counts", () => {
    expect(statusCounts(rows)).toEqual({
      new: 2,
      triaged: 0,
      investigating: 0,
      waiting: 1,
      escalated: 0,
      resolved: 1,
      closed: 0,
      all: 4,
    });
  });

  it("prefers the server's whole-tenant counts over the page", () => {
    const c = statusCounts(rows, {
      new: 140,
      investigating: 3,
      waiting: 7,
      resolved: 900,
    });
    expect(c.new).toBe(140);
    expect(c.waiting).toBe(7);
    expect(c.all).toBe(1050);
  });

  it("falls back per status when the server omits one", () => {
    expect(statusCounts(rows, { new: 10 }).waiting).toBe(1);
  });
});

describe("filterQueue", () => {
  const now = Date.parse("2026-11-24T12:00:00Z");
  const rows = [
    incident({ id: "a", status: "new", risk_score: 80, tags: ["vip"] }),
    incident({
      id: "b",
      status: "waiting",
      risk_score: 30,
      sla_due_at: "2026-11-24T10:00:00Z",
    }),
    incident({
      id: "c",
      status: "resolved",
      risk_score: 90,
      sla_due_at: "2026-11-24T10:00:00Z",
    }),
  ];
  const ids = (f: Parameters<typeof filterQueue>[1]) =>
    filterQueue(rows, f, now).map((r) => r.id);
  const base = {
    tab: "all" as const,
    highOnly: false,
    overdueOnly: false,
    tag: "",
  };

  it("filters by tab, risk, overdue and tag together", () => {
    expect(ids({ ...base, tab: "waiting" })).toEqual(["b"]);
    expect(ids({ ...base, highOnly: true })).toEqual(["a", "c"]);
    expect(ids({ ...base, overdueOnly: true })).toEqual(["b"]);
    expect(ids({ ...base, tag: "vip" })).toEqual(["a"]);
    expect(ids({ ...base, tab: "new", tag: "nope" })).toEqual([]);
  });

  it("never calls a resolved incident overdue", () => {
    expect(isOverdue(rows[2]!, now)).toBe(false);
    expect(isOverdue(rows[1]!, now)).toBe(true);
  });
});

describe("tags", () => {
  it("normalises the way the server does", () => {
    expect(normaliseTag("  Payroll   Run ")).toBe("payroll run");
    expect(normaliseTag("q4:audit/2026")).toBe("q4:audit/2026");
    expect(normaliseTag("<b>")).toBe("");
    expect(normaliseTag("")).toBe("");
    expect(normaliseTag("x".repeat(41))).toBe("");
  });

  it("counts tags in use, most used first", () => {
    expect(
      tagCounts([
        incident({ tags: ["vip", "payroll"] }),
        incident({ tags: ["vip"] }),
        incident(),
      ]),
    ).toEqual([
      { tag: "vip", count: 2 },
      { tag: "payroll", count: 1 },
    ]);
  });
});

describe("bulk selection", () => {
  it("toggles one row", () => {
    const s = toggleSelected(new Set(["a"]), "b");
    expect([...s].sort()).toEqual(["a", "b"]);
    expect([...toggleSelected(s, "a")]).toEqual(["b"]);
  });

  it("select-all selects the visible rows, then clears them", () => {
    const visible = ["a", "b"];
    const once = toggleAllVisible(new Set(["a"]), visible);
    expect(allVisibleSelected(once, visible)).toBe(true);
    const twice = toggleAllVisible(once, visible);
    expect(twice.size).toBe(0);
    expect(allVisibleSelected(new Set(), [])).toBe(false);
  });

  it("drops rows that left the view, so a click never acts unseen", () => {
    expect([...pruneSelection(new Set(["a", "gone"]), ["a", "b"])]).toEqual([
      "a",
    ]);
  });

  it("offers to remove only tags the selection carries", () => {
    const rows = [
      incident({ id: "a", tags: ["vip", "payroll"] }),
      incident({ id: "b", tags: ["other"] }),
    ];
    expect(tagsInSelection(rows, new Set(["a"]))).toEqual(["payroll", "vip"]);
  });

  it("says what a bulk action skipped", () => {
    expect(
      bulkSummary(
        { action: "resolve", changed: ["a"], skipped: 0 },
        "Resolved",
      ),
    ).toBe("Resolved 1 incident.");
    expect(
      bulkSummary(
        { action: "resolve", changed: ["a", "b"], skipped: 3 },
        "Resolved",
      ),
    ).toMatch(/^Resolved 2 incidents\. 3 skipped/);
  });
});

describe("false positives", () => {
  const events: Pick<EventRow, "matches">[] = [
    {
      matches: {
        pan: { count: 1, confidence: 0.9 },
        aadhaar: { count: 4, confidence: 0.6 },
      },
    },
    { matches: { pan: { count: 2, confidence: 0.9 } } },
  ];

  it("defaults the blamed detector to the one with the most matches", () => {
    expect(likelyDetector(events)).toBe("aadhaar");
    expect(likelyDetector([])).toBe("");
    // A tie goes to the alphabetically first, so the default is stable.
    expect(
      likelyDetector([
        {
          matches: {
            pan: { count: 1, confidence: 1 },
            gst: { count: 1, confidence: 1 },
          },
        },
      ]),
    ).toBe("gst");
  });

  it("lists every detector the events reported", () => {
    expect(detectorsIn(events)).toEqual(["aadhaar", "pan"]);
  });
});

describe("tuning", () => {
  it("ranks by misfires avoided, weighted by the rate", () => {
    const ranked = rankSuggestions([
      suggestion({ policy_name: "Small", avoided: 2, rate: 0.5 }),
      suggestion({ policy_name: "Big", avoided: 9, rate: 0.4 }),
      suggestion({ policy_name: "Worse", avoided: 2, rate: 0.9 }),
    ]);
    expect(ranked.map((s) => s.policy_name)).toEqual(["Big", "Worse", "Small"]);
  });

  it("puts the narrower fix before sending a policy back to Simulate", () => {
    const ranked = rankSuggestions([
      suggestion({ kind: "move_to_simulate", avoided: 4, rate: 0.8 }),
      suggestion({ kind: "trust_destination", avoided: 4, rate: 0.8 }),
      suggestion({ kind: "raise_min_count", avoided: 4, rate: 0.8 }),
    ]);
    expect(ranked.map((s) => s.kind)).toEqual([
      "raise_min_count",
      "trust_destination",
      "move_to_simulate",
    ]);
  });

  it("shows only rates with enough verdicts, worst first", () => {
    const rows = [
      { name: "few", resolved: 2, false_positives: 2, rate: 1 },
      { name: "clean", resolved: 10, false_positives: 0, rate: 0 },
      { name: "bad", resolved: 10, false_positives: 8, rate: 0.8 },
      { name: "meh", resolved: 10, false_positives: 3, rate: 0.3 },
    ];
    expect(rankRates(rows).map((r) => r.name)).toEqual(["bad", "meh"]);
  });

  it("titles each change in the editor's words and links to it", () => {
    expect(suggestionTitle(suggestion())).toBe(
      "Raise pan min_count from 1 to 3",
    );
    expect(
      suggestionTitle(
        suggestion({
          kind: "raise_confidence",
          current: "0.50",
          proposed: "0.76",
        }),
      ),
    ).toBe("Raise pan confidence from 0.50 to 0.76");
    expect(
      suggestionTitle(
        suggestion({
          kind: "trust_destination",
          destination: "files.partner.example",
        }),
      ),
    ).toBe("Add files.partner.example to trusted activity");
    expect(
      suggestionTitle(
        suggestion({ kind: "move_to_simulate", current: "enforce" }),
      ),
    ).toBe("Move back to Simulate (now enforce)");
    // v2 (on by default): /policies/<id> is the policy's page, the editor
    // is /policies/<id>/edit; with v2 off it is /policies/<id> as before.
    expect(policyEditorLink("a b")).toBe("/policies/a%20b/edit");
  });
});

describe("trusted activity", () => {
  it("describes an entry's scope", () => {
    const base = { id: "t", events_kept: 0, created_at: "" };
    expect(trustedScope({ ...base, destination: "*.partner.example" })).toBe(
      "*.partner.example, for every policy",
    );
    expect(
      trustedScope({
        ...base,
        destination_group: "sanctioned",
        policy_id: "p",
        policy_name: "Uploads",
      }),
    ).toBe('destination group "sanctioned", for "Uploads"');
    expect(
      trustedScope({ ...base, destination: "a.example", policy_id: "p" }),
    ).toBe("a.example, for a deleted policy");
  });

  it("only offers hosts, never a USB serial or a path", () => {
    expect(
      trustableHost({
        destination_kind: "external",
        destination_detail: "Files.Example",
      }),
    ).toBe("files.example");
    expect(
      trustableHost({
        destination_kind: "removable",
        destination_detail: "4C530001",
      }),
    ).toBe("");
    expect(
      trustableHost({
        destination_kind: "share",
        destination_detail: "\\\\srv\\x",
      }),
    ).toBe("");
  });
});

describe("subject display", () => {
  it("is one function for every surface", () => {
    expect(subjectLabel(undefined)).toBe("unknown user");
    expect(subjectLabel("  priya@corp.example ")).toBe("priya@corp.example");
    expect(subjectTitle("CORP\\priya", "case")).toBe("CORP\\priya");
  });
});

describe("filterQueue by person (the Overview's people rows)", () => {
  it("keeps only the incidents whose user reads exactly as given", () => {
    const rows = [
      { id: "a", status: "new", risk_score: 10, user_ref: "User 3F2A1C" },
      { id: "b", status: "new", risk_score: 10, user_ref: "ravi@acme.in" },
    ] as never[];
    const ids = filterQueue(rows, {
      tab: "all",
      highOnly: false,
      overdueOnly: false,
      tag: "",
      user: "User 3F2A1C",
    }).map((r: { id: string }) => r.id);
    expect(ids).toEqual(["a"]);
  });
});
