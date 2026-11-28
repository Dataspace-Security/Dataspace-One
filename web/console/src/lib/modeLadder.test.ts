import { describe, expect, it } from "vitest";
import {
  LADDER,
  RUNG_INFO,
  acts,
  modeChange,
  modeChangeSentence,
  modeFor,
  notifyNote,
  rungIndex,
  rungOf,
} from "./modeLadder";

/**
 * The mode ladder maps one control onto the two facts the server keeps, a
 * verdict and a stage. Every rung is a pair the server already accepts.
 */

describe("rungOf", () => {
  it("reads a trial as Simulate when its verdict acts, Log when it does not", () => {
    expect(rungOf("block", "simulate")).toBe("simulate");
    expect(rungOf("quarantine", "simulate")).toBe("simulate");
    expect(rungOf("justify", "simulate")).toBe("simulate");
    expect(rungOf("warn", "simulate")).toBe("simulate");
    expect(rungOf("log", "simulate")).toBe("log");
    expect(rungOf("allow", "simulate")).toBe("log");
  });

  it("reads Notify as the Warn it compiles to", () => {
    expect(rungOf("block", "notify")).toBe("warn");
    expect(rungOf("warn", "notify")).toBe("warn");
    expect(rungOf("log", "notify")).toBe("log");
  });

  it("reads an enforcing policy by its verdict", () => {
    expect(rungOf("allow", "enforce")).toBe("log");
    expect(rungOf("log", "enforce")).toBe("log");
    expect(rungOf("warn", "enforce")).toBe("warn");
    expect(rungOf("justify", "enforce")).toBe("justify");
    expect(rungOf("approve", "enforce")).toBe("justify");
    expect(rungOf("block", "enforce")).toBe("block");
    expect(rungOf("quarantine", "enforce")).toBe("block");
  });

  it("has five rungs in order, each with a line for the employee", () => {
    expect(LADDER).toEqual(["log", "simulate", "warn", "justify", "block"]);
    LADDER.forEach((r, i) => {
      expect(rungIndex(r)).toBe(i);
      expect(RUNG_INFO[r].employee).toMatch(/employee/);
    });
  });
});

describe("modeFor", () => {
  const at = (verdict: string, stage: "simulate" | "notify" | "enforce") => ({
    verdict,
    stage,
  });

  it("maps each rung onto a verdict and a stage", () => {
    const from = at("block", "simulate");
    expect(modeFor("log", from)).toEqual(at("log", "enforce"));
    expect(modeFor("simulate", from)).toEqual(at("block", "simulate"));
    expect(modeFor("warn", from)).toEqual(at("warn", "enforce"));
    expect(modeFor("justify", from)).toEqual(at("justify", "enforce"));
    expect(modeFor("block", from)).toEqual(at("block", "enforce"));
  });

  it("keeps the intended verdict on Simulate, and tries a quiet rule as a Block", () => {
    expect(modeFor("simulate", at("justify", "enforce"))).toEqual(
      at("justify", "simulate"),
    );
    expect(modeFor("simulate", at("warn", "enforce"))).toEqual(
      at("warn", "simulate"),
    );
    expect(modeFor("simulate", at("log", "enforce"))).toEqual(
      at("block", "simulate"),
    );
  });

  it("keeps the variant a rung leaves open", () => {
    expect(modeFor("block", at("quarantine", "simulate"))).toEqual(
      at("quarantine", "enforce"),
    );
    expect(modeFor("justify", at("approve", "simulate"))).toEqual(
      at("approve", "enforce"),
    );
    expect(modeFor("log", at("allow", "enforce"))).toEqual(
      at("allow", "enforce"),
    );
  });

  it("round-trips: the rung a mode lands on is the rung asked for", () => {
    for (const from of [
      at("log", "enforce"),
      at("block", "simulate"),
      at("warn", "notify"),
      at("quarantine", "enforce"),
    ]) {
      for (const rung of LADDER) {
        const m = modeFor(rung, from);
        expect(rungOf(m.verdict, m.stage)).toBe(rung);
      }
    }
  });
});

describe("modeChange", () => {
  it("moves Simulate to Block with the stage API alone", () => {
    const c = modeChange(
      { verdict: "block", stage: "simulate" },
      { verdict: "block", stage: "enforce" },
    );
    expect(c).toMatchObject({
      stageOnly: true,
      verdictChanged: false,
      turnsOn: true,
    });
  });

  it("needs a new version when the verdict changes", () => {
    const c = modeChange(
      { verdict: "warn", stage: "enforce" },
      { verdict: "justify", stage: "enforce" },
    );
    expect(c).toMatchObject({
      stageOnly: false,
      verdictChanged: true,
      stageChanged: false,
      turnsOn: false,
      turnsOff: false,
    });
  });

  it("says when enforcement turns off", () => {
    const c = modeChange(
      { verdict: "block", stage: "enforce" },
      { verdict: "block", stage: "simulate" },
    );
    expect(c.turnsOff).toBe(true);
    expect(c.stageOnly).toBe(true);
  });

  it("puts it in one sentence", () => {
    expect(
      modeChangeSentence(
        { verdict: "block", stage: "simulate" },
        { verdict: "block", stage: "enforce" },
        true,
      ),
    ).toBe(
      "Simulate → Block. Enforcement turns on with the next publish: from then the rule does what it says. Saved as a stage change; the rule itself is not rewritten.",
    );
    expect(
      modeChangeSentence(
        { verdict: "block", stage: "simulate" },
        { verdict: "block", stage: "simulate" },
        true,
      ),
    ).toBeUndefined();
    expect(
      modeChangeSentence(
        { verdict: "warn", stage: "enforce" },
        { verdict: "log", stage: "enforce" },
        false,
      ),
    ).toContain("stops acting");
  });
});

describe("notifyNote and acts", () => {
  it("explains a Notify-stage policy whose verdict is stronger than a warn", () => {
    expect(notifyNote({ verdict: "block", stage: "notify" })).toContain(
      "(block)",
    );
    expect(notifyNote({ verdict: "warn", stage: "notify" })).toBeUndefined();
    expect(notifyNote({ verdict: "block", stage: "enforce" })).toBeUndefined();
  });

  it("knows which verdicts act", () => {
    expect(
      ["warn", "justify", "approve", "block", "quarantine"].every(acts),
    ).toBe(true);
    expect(["log", "allow", "encrypt"].some(acts)).toBe(false);
  });
});
