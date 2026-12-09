import { describe, expect, it } from "vitest";
import {
  actionProblem,
  actionRisk,
  blankAction,
  conditionText,
  conditionValue,
  gateLabel,
  riskRule,
  riskTone,
  runTone,
  type ActionSpec,
} from "./workflows";

const isolate: ActionSpec = {
  type: "isolate_device",
  label: "Isolate a device",
  risk: "R4",
  risk_note: "",
  target: "device",
  default_max_targets: 1,
  params: [
    {
      name: "device_source",
      type: "enum",
      label: "Which devices",
      required: true,
      enum: ["trigger", "list"],
    },
    { name: "duration_hours", type: "int", label: "Hours", required: true },
  ],
};

const script: ActionSpec = {
  ...isolate,
  type: "run_script",
  risk: undefined,
  params: [],
};

describe("workflow risk levels", () => {
  it("get louder as the level rises", () => {
    expect(riskTone("R0")).toBe("neutral");
    expect(riskTone("R2")).toBe("info");
    expect(riskTone("R3")).toBe("warning");
    expect(riskTone("R4")).toBe("danger");
  });

  it("say what the engine requires", () => {
    expect(riskRule("R2")).toMatch(/without approval/);
    expect(riskRule("R3")).toMatch(/pre-authorisation/);
    expect(riskRule("R4")).toMatch(/recovery plan/);
    expect(riskRule(undefined)).toMatch(/script's tier/);
  });

  it("come from the catalogue, or from the server once a script action is saved", () => {
    expect(actionRisk({ type: "isolate_device", params: {} }, isolate)).toBe(
      "R4",
    );
    expect(
      actionRisk({ type: "run_script", params: {} }, script),
    ).toBeUndefined();
    expect(
      actionRisk({ type: "run_script", params: {}, risk: "R3" }, script),
    ).toBe("R3");
  });
});

describe("an action before it is saved", () => {
  it("starts with its required choices at their first value", () => {
    expect(blankAction(isolate).params).toEqual({ device_source: "trigger" });
  });

  it("needs its required params and, at R4, a recovery plan", () => {
    const a = blankAction(isolate);
    expect(actionProblem(a, isolate)).toMatch(/Hours is required/);
    a.params.duration_hours = 4;
    expect(actionProblem(a, isolate)).toMatch(/recovery plan/);
    a.recovery_plan = "Release it from Devices.";
    expect(actionProblem(a, isolate)).toBe("");
    expect(actionProblem({ type: "wipe", params: {} }, undefined)).toMatch(
      /catalogue/,
    );
  });
});

describe("condition values", () => {
  it("are typed as the field is", () => {
    expect(conditionValue("number", "gte", "80")).toBe(80);
    expect(conditionValue("string", "in", "high, critical")).toEqual([
      "high",
      "critical",
    ]);
    expect(conditionValue("number", "in", "1,2")).toEqual([1, 2]);
    expect(conditionValue("bool", "eq", "true")).toBe(true);
    expect(conditionValue("string", "exists", "x")).toBeUndefined();
    expect(conditionText(["a", "b"])).toBe("a, b");
  });
});

describe("runs and gates", () => {
  it("read plainly", () => {
    expect(gateLabel("ask_approval")).toBe("Would ask for approval");
    expect(gateLabel("refuse")).toBe("Would be refused");
    expect(runTone("refused")).toBe("danger");
    expect(runTone("waiting_approval")).toBe("warning");
  });
});
