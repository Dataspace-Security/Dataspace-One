import { describe, expect, it } from "vitest";
import type { PolicyEvidence, RollingRollout } from "./api";
import {
  evidenceLine,
  impactComparison,
  nextStage,
  perDeviceDay,
  ringStage,
  cannotSelfPromote,
  rolloutState,
  speedSentence,
  stageBadge,
  daysLabel,
  hhmm,
  parseHHMM,
  windowSummary,
} from "./stages";

const now = Date.parse("2026-11-23T12:00:00Z");
const ev = (over: Partial<PolicyEvidence>): PolicyEvidence => ({
  policy_id: "p1",
  stage: "simulate",
  changed_at: "2026-11-20T09:00:00Z",
  live_since: "2026-11-20T10:00:00Z",
  matched: 0,
  devices: 0,
  users: 0,
  overrides: 0,
  declined: 0,
  incidents: 0,
  ...over,
});

describe("policy stages", () => {
  it("moves simulate → notify → enforce and stops there", () => {
    expect(nextStage("simulate")).toBe("notify");
    expect(nextStage("notify")).toBe("enforce");
    expect(nextStage("enforce")).toBeUndefined();
  });

  it("reads an unknown stage as enforcing", () => {
    expect(stageBadge(undefined).label).toBe("Enforce");
  });

  it("says nothing for a policy that has always enforced", () => {
    expect(
      evidenceLine(ev({ stage: "enforce", changed_at: undefined }), now),
    ).toBeUndefined();
  });

  it("asks for a publish before there can be evidence", () => {
    expect(evidenceLine(ev({ live_since: undefined }), now)).toBe(
      "Not on devices yet: publish to start.",
    );
  });

  it("counts what a trial policy matched, and for how long", () => {
    expect(evidenceLine(ev({}), now)).toBe(
      "Simulating for 3 days: no matches yet.",
    );
    expect(
      evidenceLine(
        ev({
          stage: "notify",
          matched: 214,
          devices: 31,
          users: 12,
          overrides: 4,
          declined: 9,
        }),
        now,
      ),
    ).toBe(
      "Notifying for 3 days: matched 214 times on 31 devices by 12 users · 4 overrides · 9 turned back.",
    );
  });
});

describe("publish speeds", () => {
  it("says an emergency publish goes to a second person", () => {
    expect(speedSentence("emergency")).toMatch(/second person/);
    expect(speedSentence("cautious")).toMatch(/waits/);
  });
});

describe("rollout state", () => {
  const row = (assessment: RollingRollout["assessment"]): RollingRollout => ({
    id: "r1",
    bundle_id: "b1",
    bundle_version: 7,
    ring: 0,
    ring_name: "pilot",
    status: "rolling",
    started_at: "2026-11-23T10:00:00Z",
    ring_entered_at: "2026-11-23T10:00:00Z",
    auto_promote: true,
    assessment,
  });
  const health = {
    ring: 0,
    devices: 4,
    reporting: 4,
    on_version: 4,
    total_crashes: 0,
    crashed_devices: 0,
    verdict_timeouts: 0,
    max_rss_bytes: 0,
    avg_cpu_percent: 0,
  };

  it("explains a hold and what to do about it", () => {
    const s = rolloutState(
      row({
        ring: 0,
        health,
        promote: false,
        soaked: true,
        hold: true,
        reason:
          "held for review: blocks at 9.0× the rate on earlier versions (25 in this ring)",
      }),
    );
    expect(s.tone).toBe("warning");
    expect(s.text).toBe(
      "Held for review. Blocks at 9.0× the rate on earlier versions (25 in this ring). Promote it anyway if this is what the change was meant to do, or halt or roll it back.",
    );
  });

  it("says a ring short of reporting devices waits for a manual promote", () => {
    const s = rolloutState(
      row({
        ring: 0,
        health: {
          ...health,
          devices: 1,
          reporting: 1,
          on_version: 1,
          reporting_on_version: 1,
        },
        promote: false,
        soaked: true,
        awaiting_devices: true,
        reason:
          "1 device(s) in the pilot ring have reported on this bundle; it needs 2 or more to advance on its own, or a manual promote",
      }),
    );
    expect(s.tone).toBe("warning");
    expect(s.text).toBe(
      "Waiting at pilot: needs 2+ reporting devices to advance, or promote it manually.",
    );
  });

  it("says a cautious rollout waits for a person", () => {
    const s = rolloutState(
      row({
        ring: 0,
        health,
        promote: true,
        soaked: true,
        awaiting_approval: true,
        reason:
          "4 device(s) healthy on this bundle — waiting for someone to widen it",
      }),
    );
    expect(s.text).toBe(
      "Ready for the next ring: 4 device(s) healthy on this bundle. This is a cautious rollout, so it waits for you.",
    );
  });

  it("says a paused rollout does not widen, how much soak is left, and where Resume continues", () => {
    const s = rolloutState({
      ...row({
        ring: 0,
        health,
        promote: false,
        soaked: false,
        paused: true,
        soak_remaining_seconds: 1260,
        reason: "paused at the pilot ring",
      }),
      status: "paused",
      pause_reason: "finance laptops slow",
    });
    expect(s.tone).toBe("warning");
    expect(s.text).toBe(
      "Paused at the pilot ring (finance laptops slow). It does not widen, and its soak clock is stopped with 21 min left; the rings it reached keep being served it. Resume continues from the pilot ring.",
    );
    // Nothing promotes it, so the gate card offers no promote by hand.
    expect(
      cannotSelfPromote({
        ...row({
          ring: 0,
          health: { ...health, devices: 0 },
          promote: false,
          soaked: true,
          reporting_needed: 2,
          reason: "",
        }),
        status: "paused",
      }),
    ).toBe(false);
  });
});

describe("impact numbers", () => {
  const m = (count: number, rate: number, baseline_rate: number) => ({
    name: "blocks",
    count,
    baseline_count: 0,
    rate,
    baseline_rate,
    floor: 10,
    tripped: false,
  });
  it("compares with earlier versions", () => {
    expect(impactComparison(m(0, 0, 0.1))).toBe("none");
    expect(impactComparison(m(5, 0.5, 0))).toBe("none before this version");
    expect(impactComparison(m(5, 0.1, 0.1))).toBe("no higher than before");
    expect(impactComparison(m(30, 0.9, 0.1))).toBe("9.0× earlier versions");
    expect(impactComparison(m(30, 12, 0.004))).toBe(
      "over 100× earlier versions",
    );
  });
  it("shows rates per device per day", () => {
    expect(perDeviceDay(0)).toBe("0");
    expect(perDeviceDay(0.001)).toBe("<0.1");
    expect(perDeviceDay(0.5)).toBe("12");
  });
});

describe("promotion windows", () => {
  it("reads day masks the way people write them", () => {
    expect(daysLabel(0b0011111)).toBe("Mon–Fri");
    expect(daysLabel(0b1111111)).toBe("every day");
    expect(daysLabel(0b0000101)).toBe("Mon, Wed");
  });
  it("round-trips times", () => {
    expect(hhmm(600)).toBe("10:00");
    expect(hhmm(1440)).toBe("24:00");
    expect(parseHHMM("09:30")).toBe(570);
    expect(parseHHMM("25:00")).toBeUndefined();
  });
  it("summarises a window", () => {
    expect(
      windowSummary({
        enabled: true,
        start_minute: 600,
        end_minute: 960,
        days: 31,
        timezone: "Asia/Kolkata",
      }),
    ).toBe(
      "Rollouts widen on their own only Mon–Fri, 10:00–16:00 (Asia/Kolkata).",
    );
  });
});

describe("ring stage (the rollout page's words, shared by the Policies strip)", () => {
  const row = (ring: number, status: "rolling" | "paused" | "complete") => ({
    id: "r",
    bundle_id: "b",
    bundle_version: 3,
    ring,
    ring_name: "x",
    status,
    started_at: "2026-11-27T00:00:00Z",
    ring_entered_at: "2026-11-27T00:00:00Z",
    auto_promote: true,
  });

  it("checks the ring a rollout is in, even an empty one, and waits after it", () => {
    const st = { active: row(0, "rolling"), recent: [] };
    expect(ringStage(st, 0)).toBe("checking");
    expect(ringStage(st, 1)).toBe("waiting");
    expect(ringStage({ active: row(2, "rolling"), recent: [] }, 1)).toBe(
      "delivered",
    );
  });

  it("calls the ring a paused rollout stands in paused, not checking", () => {
    const st = { active: row(1, "paused"), recent: [] };
    expect(ringStage(st, 1)).toBe("paused");
    expect(ringStage(st, 0)).toBe("delivered");
    expect(ringStage(st, 2)).toBe("waiting");
  });

  it("has every ring delivered once the last rollout completed, and none before any", () => {
    expect(ringStage({ recent: [row(4, "complete")] }, 0)).toBe("delivered");
    expect(ringStage({ recent: [row(4, "complete")] }, 4)).toBe("delivered");
    expect(ringStage({ recent: [] }, 0)).toBe("waiting");
    expect(ringStage({ recent: null }, 3)).toBe("waiting");
  });
});
