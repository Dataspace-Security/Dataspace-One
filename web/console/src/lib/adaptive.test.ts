import { describe, expect, it } from "vitest";
import {
  DAY_CHOICES,
  MAX_THRESHOLD,
  MAX_WATCH_DAYS,
  chosenRules,
  draftProblem,
  emptyDraft,
  escalationState,
  refreshNote,
  rulesLine,
  sortEscalations,
  sortWatches,
  strictRepeatSummary,
  thresholdProblem,
  timeLeft,
  watchRequest,
  watchState,
  type Escalation,
  type Watch,
  type WatchDraft,
} from "./adaptive";

const NOW = new Date("2026-11-24T10:00:00Z");

function watch(over: Partial<Watch> = {}): Watch {
  return {
    id: "w-1",
    device_group_id: "g-1",
    group_name: "Notice period",
    label: "Notice period",
    rules: [{ policy_id: "p-1", verdict: "block" }],
    until: "2026-12-24T10:00:00Z",
    created_at: "2026-11-24T09:00:00Z",
    ...over,
  };
}

function escalation(over: Partial<Escalation> = {}): Escalation {
  return {
    id: "e-1",
    policy_id: "p-1",
    policy_name: "Customer data to USB",
    actor_user: "samiran@bank.example",
    trigger_count: 3,
    created_at: "2026-11-24T08:00:00Z",
    expires_at: "2026-11-25T08:00:00Z",
    ...over,
  };
}

function draft(over: Partial<WatchDraft> = {}): WatchDraft {
  return {
    ...emptyDraft(),
    device_group_id: "g-1",
    rules: { "p-1": "block" },
    ...over,
  };
}

describe("draftProblem", () => {
  it("accepts a complete draft", () => {
    expect(draftProblem(draft())).toBeUndefined();
  });

  it("refuses what the server refuses", () => {
    expect(draftProblem(draft({ device_group_id: "" }))).toMatch(/group/);
    expect(draftProblem(draft({ days: 0 }))).toMatch(/between 1 and 180/);
    expect(draftProblem(draft({ days: MAX_WATCH_DAYS + 1 }))).toBeDefined();
    expect(draftProblem(draft({ days: 2.5 }))).toBeDefined();
    expect(draftProblem(draft({ rules: {} }))).toMatch(/at least one policy/);
    expect(draftProblem(draft({ rules: { "p-1": undefined } }))).toMatch(
      /at least one policy/,
    );
    expect(draftProblem(draft({ label: "x".repeat(121) }))).toMatch(/120/);
  });

  it("offers only windows the server accepts", () => {
    for (const c of DAY_CHOICES) {
      expect(draftProblem(draft({ days: c.days }))).toBeUndefined();
    }
  });
});

describe("watchRequest", () => {
  it("sends only chosen rules, trimmed label, in a stable order", () => {
    const body = watchRequest(
      draft({
        label: "  Notice period  ",
        rules: { "p-2": "justify", "p-1": "block", "p-3": undefined },
      }),
    );
    expect(body).toEqual({
      device_group_id: "g-1",
      label: "Notice period",
      days: 30,
      rules: [
        { policy_id: "p-1", verdict: "block" },
        { policy_id: "p-2", verdict: "justify" },
      ],
    });
  });

  it("can never carry a loosening verdict", () => {
    // The form's only verdicts are the two the server allows a watch to
    // tighten to; nothing weaker can be sent.
    const rules = chosenRules(draft({ rules: { a: "justify", b: "block" } }));
    for (const r of rules) expect(["justify", "block"]).toContain(r.verdict);
  });
});

describe("thresholdProblem", () => {
  it("bounds the threshold like the server", () => {
    expect(thresholdProblem(3)).toBeUndefined();
    expect(thresholdProblem(1)).toBeUndefined();
    expect(thresholdProblem(MAX_THRESHOLD)).toBeUndefined();
    expect(thresholdProblem(0)).toBeDefined();
    expect(thresholdProblem(MAX_THRESHOLD + 1)).toBeDefined();
    expect(thresholdProblem(2.5)).toBeDefined();
  });
});

describe("watchState and escalationState", () => {
  it("reads live, revoked and ended", () => {
    expect(watchState(watch(), NOW)).toBe("live");
    expect(watchState(watch({ until: "2026-11-24T09:59:59Z" }), NOW)).toBe(
      "ended",
    );
    expect(watchState(watch({ revoked_at: "2026-11-24T09:30:00Z" }), NOW)).toBe(
      "revoked",
    );
  });

  it("reads blocking, lifted and ended; expiry is exclusive", () => {
    expect(escalationState(escalation(), NOW)).toBe("blocking");
    expect(
      escalationState(escalation({ expires_at: NOW.toISOString() }), NOW),
    ).toBe("ended");
    expect(
      escalationState(
        escalation({
          expires_at: "2026-11-24T09:00:00Z",
          lifted_at: "2026-11-24T09:00:00Z",
        }),
        NOW,
      ),
    ).toBe("lifted");
  });
});

describe("sorting", () => {
  it("puts what is in force first", () => {
    const ended = watch({ id: "old", until: "2026-11-20T00:00:00Z" });
    const live = watch({ id: "live", created_at: "2026-11-01T00:00:00Z" });
    expect(sortWatches([ended, live], NOW).map((w) => w.id)).toEqual([
      "live",
      "old",
    ]);
    const lifted = escalation({
      id: "lifted",
      created_at: "2026-11-24T09:00:00Z",
      expires_at: "2026-11-24T09:30:00Z",
      lifted_at: "2026-11-24T09:30:00Z",
    });
    const blocking = escalation({ id: "blocking" });
    expect(sortEscalations([lifted, blocking], NOW).map((e) => e.id)).toEqual([
      "blocking",
      "lifted",
    ]);
  });
});

describe("wording", () => {
  it("says how long is left", () => {
    expect(timeLeft("2026-11-24T10:30:00Z", NOW)).toBe("under an hour left");
    expect(timeLeft("2026-11-24T15:00:00Z", NOW)).toBe("5 hours left");
    expect(timeLeft("2026-11-27T10:00:00Z", NOW)).toBe("3 days left");
    expect(timeLeft("2026-11-24T09:00:00Z", NOW)).toBe("");
  });

  it("names each rule with its stricter verdict", () => {
    const names: Record<string, string> = { a: "USB", b: "Source code" };
    expect(
      rulesLine(
        [
          { policy_id: "a", verdict: "block" },
          { policy_id: "b", verdict: "justify" },
        ],
        (id) => names[id] ?? id,
      ),
    ).toBe("Block: USB; Ask for a reason: Source code");
  });

  it("explains stricter-on-repeat with the owner's threshold", () => {
    expect(strictRepeatSummary(3)).toMatch(/3 justified overrides/);
    expect(strictRepeatSummary(1)).toMatch(/one justified override /);
    expect(strictRepeatSummary(3)).toMatch(/24 hours/);
  });

  it("says when a change did not reach devices yet", () => {
    expect(refreshNote({ ok: true, versions: [4] })).toBeUndefined();
    expect(refreshNote({ ok: false })).toMatch(/next publish/);
    expect(refreshNote({ ok: true, versions: [], held: 1 })).toMatch(/halted/);
    expect(refreshNote(undefined)).toBeUndefined();
  });
});
