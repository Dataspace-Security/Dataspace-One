import { describe, expect, it } from "vitest";
import {
  goalOf,
  nextState,
  stageOfState,
  stateBadge,
  stateOf,
  statesFor,
} from "./policyState";

describe("policy State", () => {
  it("names each stage as a State, and a disabled policy Off", () => {
    expect(stateOf("simulate")).toBe("monitoring");
    expect(stateOf("notify")).toBe("warning");
    expect(stateOf("enforce")).toBe("enforcing");
    expect(stateOf(undefined)).toBe("enforcing");
    expect(stateOf("enforce", false)).toBe("off");
  });

  it("maps a State back to the stage it is stored as", () => {
    expect(stageOfState("monitoring")).toBe("simulate");
    expect(stageOfState("warning")).toBe("notify");
    expect(stageOfState("enforcing")).toBe("enforce");
    expect(stageOfState("off")).toBeUndefined();
  });

  it("reads every stored verdict as a Goal", () => {
    expect(goalOf("log")).toBe("log");
    expect(goalOf("allow")).toBe("log");
    expect(goalOf(undefined)).toBe("log");
    expect(goalOf("warn")).toBe("warn");
    expect(goalOf("approve")).toBe("justify");
    expect(goalOf("justify")).toBe("justify");
    expect(goalOf("quarantine")).toBe("block");
    expect(goalOf("block")).toBe("block");
  });

  it("hides the States a Goal does not need", () => {
    expect(statesFor("log")).toEqual(["off", "monitoring", "enforcing"]);
    expect(statesFor("block")).toEqual([
      "off",
      "monitoring",
      "warning",
      "enforcing",
    ]);
  });

  it("moves toward Enforcing and stops at the end of a Goal's steps", () => {
    expect(nextState("monitoring", "block")).toBe("warning");
    expect(nextState("warning", "block")).toBe("enforcing");
    expect(nextState("enforcing", "block")).toBeUndefined();
    expect(nextState("monitoring", "log")).toBe("enforcing");
    expect(nextState("enforcing", "log")).toBeUndefined();
  });

  it("badges a State by its new name", () => {
    expect(stateBadge("simulate").label).toBe("Monitoring");
    expect(stateBadge("enforce", false).label).toBe("Off");
  });
});
