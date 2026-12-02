import { describe, expect, it } from "vitest";
import {
  blankStep,
  cleanupResolution,
  describeConditions,
  describeStep,
  stepProblem,
  tokenFromHash,
  type CleanupTask,
} from "./integrations";

describe("playbook descriptions", () => {
  it("names each step's target, or says it is gone", () => {
    expect(
      describeStep(
        { type: "notify", route_id: "r1" },
        { routes: { r1: "Slack" } },
      ),
    ).toBe("Notify Slack");
    expect(describeStep({ type: "notify", route_id: "gone" })).toBe(
      "Notify a channel that no longer exists",
    );
    expect(describeStep({ type: "ticket", destination: "snow" })).toBe(
      "Open a ticket in snow",
    );
    expect(describeStep({ type: "tag", tag: "usb" })).toBe('Tag "usb"');
  });

  it("reads the conditions as one sentence", () => {
    expect(
      describeConditions({
        triggers: ["opened", "escalated"],
        min_severity: "high",
        min_risk: 70,
        channels: ["usb", "email"],
        policy_ids: ["a"],
      }),
    ).toBe(
      "When an incident opens or escalates, severity high or above, risk 70 or above, on usb, email, from 1 policy",
    );
    expect(describeConditions({ triggers: ["opened"] })).toBe(
      "When an incident opens",
    );
  });

  it("flags an incomplete step before the server does", () => {
    expect(stepProblem(blankStep("notify"))).toMatch(/channel/);
    expect(stepProblem({ type: "tag", tag: "Has Caps" })).toMatch(/lowercase/);
    expect(stepProblem({ type: "tag", tag: "auto:usb" })).toBeUndefined();
    expect(stepProblem({ type: "assign", user_id: "u1" })).toBeUndefined();
  });
});

describe("clean-up tasks", () => {
  const base: CleanupTask = {
    id: "t",
    device_id: "d",
    hostname: "h",
    path: "p",
    data_types: [],
    label: "RESTRICTED",
    action: "delete",
    status: "open",
    created_at: "2026-11-24T00:00:00Z",
    file_present: true,
  };

  it("says how a task closed", () => {
    expect(cleanupResolution(base)).toBe("Open");
    expect(cleanupResolution({ ...base, file_present: false })).toBe(
      "Open (file gone)",
    );
    expect(
      cleanupResolution({ ...base, status: "done", resolved_via: "owner" }),
    ).toBe("Done, confirmed by the owner");
    expect(
      cleanupResolution({ ...base, status: "done", resolved_via: "rescan" }),
    ).toBe("Done, the file is gone from the latest scan");
    expect(
      cleanupResolution({
        ...base,
        status: "dismissed",
        resolved_via: "console",
        resolved_by: "a@b.example",
      }),
    ).toBe("Dismissed, by a@b.example");
  });

  it("reads the owner's token from the fragment only when it is one", () => {
    expect(tokenFromHash("#v1.AAAA.bbbb_-")).toBe("v1.AAAA.bbbb_-");
    expect(tokenFromHash("")).toBe("");
    expect(tokenFromHash("#v1.<script>.x")).toBe("");
    expect(tokenFromHash("#something-else")).toBe("");
  });
});

describe("describeConditionParts", () => {
  it("marks the deciding values and joins to the same sentence", async () => {
    const { describeConditionParts, describeConditions } =
      await import("./integrations");
    const p = {
      triggers: ["opened" as const],
      min_severity: "high",
      min_risk: 70,
      channels: ["usb"],
    };
    const parts = describeConditionParts(p);
    expect(parts.filter((x) => x.key).map((x) => x.text)).toEqual([
      "opens",
      "high",
      "70",
      "usb",
    ]);
    expect(parts.map((x) => x.text).join("")).toBe(describeConditions(p));
    expect(describeConditions(p)).toBe(
      "When an incident opens, severity high or above, risk 70 or above, on usb",
    );
  });
});
