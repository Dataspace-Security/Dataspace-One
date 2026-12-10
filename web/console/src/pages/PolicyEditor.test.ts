import { describe, expect, it } from "vitest";
import {
  buildDocument,
  editorCanRepresent,
  emptyEditorState,
  stateFromDetail,
  type PolicyDetail,
} from "./PolicyEditor";
import type { PolicyDocument } from "../lib/api";

/**
 * Whether this form can hold the whole of a rule.
 *
 * The defect this file was first written after: `stateFromDetail` read four
 * things out of a policy document — channel, and the detector, count and
 * label parts of a data condition — and `buildDocument` rebuilt the rule from
 * the form and nothing else. A `Condition` in the Go model has ten fields. So
 * a policy carrying a destination, subject, device or application clause, an
 * `any`/`not`, or an exact-match dataset was published as **a different
 * rule** the moment anyone opened it here and pressed save, with no message
 * anywhere — and usually a broader one, because the clauses sit under an
 * `all` and dropping one removes a restriction. The editor's own placeholder
 * policy name is "Block Aadhaar to removable media", which was a policy it
 * could not represent.
 *
 * The first fix refused to open such a policy. This one opens it: every
 * selector the evaluator acts on is now a control, and whatever remains is
 * carried through unchanged and named (lib/policyForm.ts, with the detailed
 * tests in policyForm.test.ts). So the documents this file used to assert
 * were *refused* are now asserted to *round-trip*; the invariant is the
 * same one, held the useful way round.
 */

function detail(document: PolicyDocument, over: Partial<PolicyDetail> = {}) {
  return {
    Name: "Aadhaar to removable media",
    Severity: "high",
    EvalOrder: 10,
    Enabled: true,
    document,
    ...over,
  } as PolicyDetail;
}

/** What the form itself produces, which must always round-trip. */
const formAuthored: PolicyDocument = {
  match: {
    all: [
      { channel: ["usb"] },
      { data: { detector: "aadhaar", min_count: 1, min_confidence: 0.8 } },
    ],
  },
  action: {
    verdict: "block",
    notify_user: true,
    message: "Customer data cannot go to removable media.",
    create_incident: true,
    capture_evidence: "",
    redact_content: false,
    sanitize_attachment: false,
  },
} as PolicyDocument;

describe("editorCanRepresent", () => {
  it("accepts what the form itself wrote", () => {
    expect(editorCanRepresent(detail(formAuthored))).toBe(true);
  });

  it("accepts a single unwrapped condition", () => {
    expect(
      editorCanRepresent(
        detail({
          match: { channel: ["usb"] },
          action: {
            verdict: "log",
            notify_user: false,
            message: "",
            create_incident: false,
            capture_evidence: "",
            redact_content: false,
            sanitize_attachment: false,
          },
        } as PolicyDocument),
      ),
    ).toBe(true);
  });

  // internal/policy/model.go's Action struct has no `omitempty` on any field
  // but Exceptions, so a real server always echoes every one of them, zero
  // values included -- capture_evidence: "" and redact_content: false show up
  // on every policy, not just ones that set them. A save-then-reopen round
  // trip against a live server hit this: buildDocument left both keys out
  // entirely, so canonical() never matched what the server had just handed
  // back, and the guided form refused to edit a policy moments after
  // creating it. This is that exact wire shape.
  it("accepts the full action shape a real server round trip returns", () => {
    expect(
      editorCanRepresent(
        detail({
          match: { operation: ["read"] },
          action: {
            verdict: "warn",
            notify_user: true,
            message: "",
            create_incident: true,
            capture_evidence: "",
            redact_content: false,
            sanitize_attachment: false,
          },
        } as PolicyDocument),
      ),
    ).toBe(true);
  });

  // These used to be refused because the form had no control for them. It
  // has one for each now, so a stored setting must come back as it went.
  it("round-trips a stored redact_content, sanitize_attachment or capture_evidence setting", () => {
    for (const override of [
      { redact_content: true },
      { sanitize_attachment: true },
      { capture_evidence: "redacted" },
    ]) {
      const document = {
        match: { channel: ["browser_upload"] },
        action: {
          verdict: "log",
          notify_user: false,
          message: "",
          create_incident: false,
          capture_evidence: "",
          redact_content: false,
          sanitize_attachment: false,
          ...override,
        },
      } as PolicyDocument;
      expect(editorCanRepresent(detail(document))).toBe(true);
      expect(buildDocument(stateFromDetail(detail(document)))).toEqual(
        document,
      );
    }
  });

  // The clause the product's own example policy needs, and the one whose
  // loss turned "block Aadhaar going to a USB stick" into "block Aadhaar".
  it("round-trips a destination clause", () => {
    const withDestination = {
      match: {
        all: [
          { channel: ["usb"] },
          { data: { detector: "aadhaar", min_count: 1, min_confidence: 0.8 } },
          { destination: { kinds: ["removable"] } },
        ],
      },
      action: formAuthored.action,
    } as unknown as PolicyDocument;

    expect(editorCanRepresent(detail(withDestination))).toBe(true);
    const state = stateFromDetail(detail(withDestination));
    expect(state.destinationKinds).toEqual(["removable"]);
    expect(state.destinationMode).toBe("deny");
    expect(buildDocument(state)).toEqual(withDestination);
  });

  it.each([
    ["users", { subject: { users: ["priya.n@acme.in"] } }],
    ["a device", { device: { ids: ["dev-1"], os: ["windows"] } }],
    ["an application", { application: { processes: ["winword.exe"] } }],
    ["an exact-match dataset", { data: { dataset: "customers" } }],
    ["a fingerprint", { data: { fingerprint: "memo", min_similarity: 0.6 } }],
    [
      "a destination allowlist",
      { not: { destination: { domains: ["*.acme.in"] } } },
    ],
  ])("round-trips %s as a control, keeping nothing aside", (_name, clause) => {
    const document = {
      match: { all: [{ channel: ["usb"] }, clause] },
      action: formAuthored.action,
    } as unknown as PolicyDocument;
    const state = stateFromDetail(detail(document));
    expect(state.passthrough.kept).toEqual([]);
    expect(buildDocument(state)).toEqual(document);
  });

  // Selectors the server has since stopped accepting, or shapes the form has
  // no control for, are carried through rather than dropped or refused.
  it.each([
    ["subject departments", { subject: { departments: ["Finance"] } }],
    ["device tags", { device: { tags: ["kiosk"] } }],
    ["a signed-application selector", { application: { signed: false } }],
    [
      "an any of mixed conditions",
      { any: [{ channel: ["usb"] }, { channel: ["print"] }] },
    ],
    ["a not around a channel", { not: { channel: ["usb"] } }],
  ])("carries %s through unchanged and names it", (_name, clause) => {
    const document = {
      match: { all: [{ channel: ["usb"] }, clause] },
      action: formAuthored.action,
    } as unknown as PolicyDocument;
    const state = stateFromDetail(detail(document));
    expect(state.passthrough.kept).toHaveLength(1);
    expect(editorCanRepresent(detail(document))).toBe(true);
    expect(buildDocument(state)).toEqual(document);
  });

  // The action is part of the rule. A hand-written policy that blocks without
  // notifying the user is not the same policy as one that blocks and
  // notifies; the form used to derive both flags from the verdict and so
  // refused this. Both are controls now.
  it("round-trips an action whose flags disagree with the verdict's defaults", () => {
    const document = {
      match: { channel: ["usb"] },
      action: {
        verdict: "block",
        notify_user: false,
        message: "",
        create_incident: true,
        capture_evidence: "",
        redact_content: false,
        sanitize_attachment: false,
      },
    } as PolicyDocument;
    expect(editorCanRepresent(detail(document))).toBe(true);
    expect(stateFromDetail(detail(document)).notifyUser).toBe(false);
  });

  // Key order is not a difference. Without this the check would refuse almost
  // every document that did not come from JSON.stringify in the same order.
  it("is not confused by key order", () => {
    const reordered = {
      action: formAuthored.action,
      match: {
        all: [
          { channel: ["usb"] },
          { data: { min_confidence: 0.8, detector: "aadhaar", min_count: 1 } },
        ],
      },
    } as PolicyDocument;
    expect(editorCanRepresent(detail(reordered))).toBe(true);
  });

  // Clause *order* used to be treated as a difference and refused. The form
  // now remembers the stored order and writes it back, so a version history
  // is not littered with reorderings.
  it("writes clauses back in the order they were stored", () => {
    const swapped = {
      match: {
        all: [
          { data: { detector: "aadhaar", min_count: 1, min_confidence: 0.8 } },
          { channel: ["usb"] },
        ],
      },
      action: formAuthored.action,
    } as PolicyDocument;
    expect(editorCanRepresent(detail(swapped))).toBe(true);
    expect(buildDocument(stateFromDetail(detail(swapped)))).toEqual(swapped);
  });
});

// The "Applies to" control docs/features/02-data-channels.md's own "Granular
// device-control modes" gap names: a policy scoped by operation as well as,
// or instead of, channel must round-trip exactly like any other clause the
// form writes.
describe("operation selector", () => {
  const readOnly: PolicyDocument = {
    match: {
      all: [{ channel: ["usb"] }, { operation: ["read"] }],
    },
    action: {
      verdict: "log",
      notify_user: false,
      message: "",
      create_incident: false,
      capture_evidence: "",
      redact_content: false,
      sanitize_attachment: false,
    },
  } as PolicyDocument;

  it("builds an operation clause from the form", () => {
    expect(editorCanRepresent(detail(readOnly))).toBe(true);
  });

  it("fills operations from a stored policy", () => {
    const state = stateFromDetail(detail(readOnly));
    expect(state.channels).toEqual(["usb"]);
    expect(state.operations).toEqual(["read"]);
  });

  it("round-trips back to the same document", () => {
    expect(buildDocument(stateFromDetail(detail(readOnly)))).toEqual(readOnly);
  });

  it("accepts an operation-only condition, unwrapped, with no channel", () => {
    const operationOnly = {
      match: { operation: ["read"] },
      action: {
        verdict: "log",
        notify_user: false,
        message: "",
        create_incident: false,
        capture_evidence: "",
        redact_content: false,
        sanitize_attachment: false,
      },
    } as PolicyDocument;
    expect(editorCanRepresent(detail(operationOnly))).toBe(true);
    expect(buildDocument(stateFromDetail(detail(operationOnly)))).toEqual(
      operationOnly,
    );
  });

  it("still round-trips a full write-block/read-allow pair's own clause, channel and operation together", () => {
    const writeBlock = {
      match: {
        all: [{ channel: ["usb"] }, { operation: ["create", "file_copy"] }],
      },
      action: formAuthored.action,
    } as PolicyDocument;
    expect(editorCanRepresent(detail(writeBlock))).toBe(true);
  });
});

describe("stateFromDetail", () => {
  it("fills the form from a stored policy", () => {
    const state = stateFromDetail(detail(formAuthored));
    expect(state.name).toBe("Aadhaar to removable media");
    expect(state.severity).toBe("high");
    expect(state.evalOrder).toBe(10);
    expect(state.enabled).toBe(true);
    expect(state.channels).toEqual(["usb"]);
    expect(state.detectors).toEqual([
      { detector: "aadhaar", minCount: 1, minConfidence: 0.8 },
    ]);
    expect(state.verdict).toBe("block");
  });

  it("round-trips back to the same document", () => {
    expect(buildDocument(stateFromDetail(detail(formAuthored)))).toEqual(
      formAuthored,
    );
  });

  it("starts a new policy at Log, which the server accepts on every channel", () => {
    const state = emptyEditorState();
    expect(state.verdict).toBe("log");
    expect(state.notifyUser).toBe(true);
    expect(state.createIncident).toBe(false);
    expect(state.detectors).toEqual([]);
    expect(state.passthrough.kept).toEqual([]);
  });
});
