import { describe, expect, it } from "vitest";
import { effectiveGate, onFor } from "./rolloutGaps";
import type { RolloutRow } from "../lib/api";
import type { RingGate } from "../lib/api-p5";

const row = (over: Partial<RolloutRow> = {}) =>
  ({ speed: "standard", auto_promote: true, ...over }) as RolloutRow;
const gate = (over: Partial<RingGate> = {}): RingGate => ({
  ring: 0,
  name: "pilot",
  next_name: "canary",
  mode: "auto",
  set: true,
  ...over,
});

describe("a ring's gate as it will behave (gaps-p5 GA29)", () => {
  it("is the rollout's own when no gate is set", () => {
    expect(effectiveGate(row(), undefined, 1800)).toEqual({
      automatic: true,
      soak: 1800,
      fromGate: false,
    });
  });

  it("only ever adds care: by hand, and a longer soak", () => {
    expect(effectiveGate(row(), gate({ mode: "manual" }), 1800).automatic).toBe(
      false,
    );
    expect(effectiveGate(row(), gate({ soak_seconds: 86400 }), 1800).soak).toBe(
      86400,
    );
    // A shorter soak never shortens the rollout's own.
    expect(effectiveGate(row(), gate({ soak_seconds: 60 }), 1800).soak).toBe(
      1800,
    );
    // "Automatic" never makes a Cautious rollout move on its own.
    expect(
      effectiveGate(
        row({ speed: "cautious", auto_promote: false }),
        gate(),
        1800,
      ).automatic,
    ).toBe(false);
  });

  it("does not slow an Emergency publish", () => {
    const e = effectiveGate(
      row({ speed: "emergency", soak_seconds: 0 }),
      gate({ mode: "manual", soak_seconds: 86400 }),
      1800,
    );
    expect(e).toEqual({ automatic: true, soak: 0, fromGate: false });
  });
});

describe("time on a bundle (GA27)", () => {
  const now = Date.parse("2026-11-28T12:00:00Z");
  it("reads minutes, hours or days, and nothing when unknown", () => {
    expect(onFor("2026-11-28T11:40:00Z", now)).toBe("20 min");
    expect(onFor("2026-11-27T18:00:00Z", now)).toBe("18 h");
    expect(onFor("2026-11-24T12:00:00Z", now)).toBe("4 d");
    expect(onFor(undefined, now)).toBeUndefined();
  });
});
