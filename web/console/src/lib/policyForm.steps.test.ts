import { describe, expect, it } from "vitest";
import type { PolicyDocument } from "./api";
import {
  SUGGESTED_REASONS,
  buildDocument,
  canonical,
  emptyDetectorRow,
  emptyEditorState,
  firstStepWithProblems,
  problemsOnStep,
  reasonProblems,
  stateFromDetail,
  stepProblems,
  type EditorState,
} from "./policyForm";

/**
 * The editor's three steps (What, Where & who, What happens): every problem
 * belongs to the step whose controls fix it, so the step header can say
 * where to look and Save can take the author there.
 */

function usbRule(over: Partial<EditorState> = {}): EditorState {
  return {
    ...emptyEditorState(),
    name: "Aadhaar to USB",
    channels: ["usb"],
    detectors: [{ detector: "aadhaar", minCount: 1, minConfidence: 0 }],
    verdict: "block",
    ...over,
  };
}

describe("step validation", () => {
  it("passes a complete rule on every step", () => {
    expect(stepProblems(usbRule())).toEqual([]);
    expect(firstStepWithProblems(usbRule())).toBeUndefined();
  });

  it("puts an unfinished detector row on What", () => {
    const s = usbRule({ detectors: [emptyDetectorRow()] });
    expect(problemsOnStep(s, "what")).toHaveLength(1);
    expect(firstStepWithProblems(s)).toBe("what");
  });

  it("puts detector thresholds, including the server's ceilings, on What", () => {
    const s = usbRule({
      detectors: [{ detector: "pan", minCount: 1, minConfidence: 0.9 }],
    });
    expect(problemsOnStep(s, "what", { pan: 0.7 })[0]).toMatch(
      /can score at most 0.70/,
    );
    expect(problemsOnStep(usbRule({ minSimilarity: 2 }), "what")).toHaveLength(
      1,
    );
  });

  it("puts an empty rule on Where & who", () => {
    const s = { ...emptyEditorState(), name: "Nothing" };
    expect(problemsOnStep(s, "where")[0]).toMatch(/at least one condition/);
    expect(problemsOnStep(s, "what")).toEqual([]);
    expect(firstStepWithProblems(s)).toBe("where");
  });

  it("puts verdict and modifier problems on What happens", () => {
    const s = usbRule({ verdict: "approve", redactContent: true });
    const then = problemsOnStep(s, "then");
    expect(then.some((p) => p.startsWith("Approve only"))).toBe(true);
    expect(then.some((p) => p.startsWith("Redact content only"))).toBe(true);
    expect(firstStepWithProblems(s)).toBe("then");
  });

  it("reports the first step with a problem, in step order", () => {
    const s = usbRule({
      detectors: [emptyDetectorRow()],
      verdict: "approve",
    });
    expect(firstStepWithProblems(s)).toBe("what");
  });
});

describe("justification reasons", () => {
  it("accepts the suggested four", () => {
    expect(reasonProblems([...SUGGESTED_REASONS])).toEqual([]);
  });

  it("mirrors the server's refusals", () => {
    expect(reasonProblems(["  "])).toEqual(["A reason is blank."]);
    expect(reasonProblems([" padded"])[0]).toMatch(/spaces/);
    expect(reasonProblems(["x".repeat(121)])[0]).toMatch(/longer than 120/);
    expect(reasonProblems(["two\nlines"])[0]).toMatch(/line break/);
    expect(reasonProblems(["Same", "same"])[0]).toMatch(/twice/);
    expect(
      reasonProblems(["1", "2", "3", "4", "5", "6", "7", "8", "9"])[0],
    ).toMatch(/at most 8/);
  });

  it("checks reasons only on a justify rule, on What happens", () => {
    const bad = ["Same", "same"];
    const onThen = problemsOnStep(
      usbRule({ verdict: "justify", reasons: bad }),
      "then",
    );
    // The reasons, and (on USB) that Justify cannot be asked there at all.
    expect(onThen).toHaveLength(2);
    expect(onThen.some((m) => /only on the Browser upload/.test(m))).toBe(true);
    expect(stepProblems(usbRule({ verdict: "block", reasons: bad }))).toEqual(
      [],
    );
  });

  it("writes reasons onto a justify action only", () => {
    const reasons = ["False positive"];
    expect(
      buildDocument(usbRule({ verdict: "justify", reasons })).action,
    ).toMatchObject({ verdict: "justify", reasons });
    expect(
      "reasons" in buildDocument(usbRule({ verdict: "block", reasons })).action,
    ).toBe(false);
    expect(
      "reasons" in
        buildDocument(usbRule({ verdict: "justify", reasons: [] })).action,
    ).toBe(false);
  });

  it("round-trips a stored justify rule with reasons", () => {
    const document = {
      match: { channel: ["browser_upload"] },
      action: {
        verdict: "justify",
        notify_user: true,
        message: "",
        create_incident: false,
        capture_evidence: "",
        redact_content: false,
        sanitize_attachment: false,
        reasons: ["Business need, approved by manager", "Other (explain)"],
      },
    } as unknown as PolicyDocument;
    const state = stateFromDetail({
      Name: "Justify uploads",
      Severity: "medium",
      EvalOrder: 10,
      Enabled: true,
      document,
    });
    expect(state.reasons).toEqual(document.action.reasons);
    expect(state.passthrough.kept).toEqual([]);
    expect(canonical(buildDocument(state))).toBe(canonical(document));
  });

  it("keeps a malformed reasons value as stored rather than dropping it", () => {
    const document = {
      match: { channel: ["browser_upload"] },
      action: { verdict: "justify", reasons: "not a list" },
    } as unknown as PolicyDocument;
    const state = stateFromDetail({
      Name: "Odd",
      Severity: "low",
      EvalOrder: 1,
      Enabled: false,
      document,
    });
    expect(state.passthrough.kept).toContain("action.reasons");
    expect(
      (buildDocument(state).action as unknown as Record<string, unknown>)
        .reasons,
    ).toBe("not a list");
  });
});

describe("instead and the approved AI tool", () => {
  it("accept one line and an https tool on an AI prompt rule", () => {
    expect(
      stepProblems(
        usbRule({
          channels: ["ai_prompt"],
          instead: "Use the company assistant",
          approvedAITool: "https://ai.example.com",
        }),
      ),
    ).toEqual([]);
  });

  it("refuse a tool that is not https or a rule that never reaches AI prompts", () => {
    const msgs = stepProblems(
      usbRule({ approvedAITool: "http://ai.example.com" }),
    ).map((p) => p.message);
    expect(msgs.some((m) => /https/.test(m))).toBe(true);
    expect(msgs.some((m) => /AI prompt channel/.test(m))).toBe(true);
  });

  it("refuse a multi-line instead", () => {
    expect(
      stepProblems(usbRule({ instead: "one\ntwo" })).map((p) => p.step),
    ).toContain("then");
  });
});
