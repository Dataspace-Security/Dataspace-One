import { describe, expect, it } from "vitest";
import {
  canonical,
  buildDocument,
} from "./policyForm";
import type { PolicyDetail } from "./policyForm";
import {
  nextEvalOrder,
  templateDocument,
  templateEditorState,
  verdictBadge,
} from "./templates";

/**
 * The gallery's contract: a card's document, run through the editor's own
 * reader, lands where the form has a control for every clause -- the
 * pass-through notice is empty, and the document the form would write back
 * is the document it was given, byte for byte. A template that breaks the
 * shape is the card showing "these settings are kept as stored" on a page
 * that promised one click.
 */

/** The shape a catalogue card carries, the DPDP pack's customer master. */
const dpdpMaster = {
  id: "dpdp_record_master",
  pack: "dpdp",
  title: "Record customer-master files",
  sentence: "a mobile number beside an Aadhaar",
  country: "india",
  severity: "medium",
  verdict: "log",
  name: "Record customer-master files",
  document: {
    match: {
      all: [
        { data: { detector: "in_mobile", min_count: 1 } },
        { data: { detector: "aadhaar", min_count: 1 } },
      ],
    },
    action: {
      verdict: "log",
      notify_user: false,
      message: "",
      create_incident: true,
      capture_evidence: "redacted",
      redact_content: false,
      sanitize_attachment: false,
    },
  },
};

describe("templateEditorState", () => {
  it("leaves the policy switched off: a pre-fill is a draft, not a switch-on", () => {
    const state = templateEditorState(dpdpMaster, 100);
    expect(state.enabled).toBe(false);
    expect(state.name).toBe("Record customer-master files");
    expect(state.severity).toBe("medium");
  });

  it("carries nothing the form cannot show", () => {
    const state = templateEditorState(dpdpMaster, 100);
    expect(state.passthrough.kept).toEqual([]);
  });

  it("writes back the document it was given", () => {
    const state = templateEditorState(dpdpMaster, 100);
    expect(canonical(buildDocument(state))).toBe(
      canonical(dpdpMaster.document),
    );
  });
});

// The shapes the catalogue builds, each through the form's own reader:
// the any group, a channel and a detector, a label, a destination, an
// application, an operation. The actions carry the full key set, the way
// the server's Action does (no omitempty on its keys, and the editor's
// buildDocument writes every one back): a round-trip that drops a key is
// the byte difference this test is out to catch.
const fullAction = (verdict: string, over: Record<string, unknown> = {}) => ({
  verdict,
  notify_user: false,
  message: "",
  create_incident: false,
  capture_evidence: "",
  redact_content: false,
  sanitize_attachment: false,
  ...over,
});

// The match clauses are the full evaluator schema, wider than the console's
// own Condition type (which names the common selectors): cast, the way
// policyForm's buildDocument returns the document it builds.
const shapes: readonly {
  name: string;
  document: PolicyDetail["document"];
}[] = [
  {
    name: "an any group of detectors",
    document: {
      match: {
        any: [
          { data: { detector: "pan", min_count: 1 } },
          { data: { detector: "gstin", min_count: 1 } },
        ],
      },
      action: fullAction("block", {
        notify_user: true,
        create_incident: true,
        capture_evidence: "redacted",
      }),
    },
  },
  {
    name: "a channel with a detector row",
    document: {
      match: {
        all: [
          { channel: ["usb"] },
          { data: { detector: "aadhaar", min_count: 1 } },
        ],
      },
      action: fullAction("warn", {
        notify_user: true,
        create_incident: true,
        capture_evidence: "redacted",
      }),
    },
  },
  {
    name: "a channel and a label",
    document: {
      match: {
        all: [
          { channel: ["print"] },
          { data: { label: "RESTRICTED" } },
        ],
      },
      action: fullAction("warn", {
        notify_user: true,
        create_incident: true,
        capture_evidence: "redacted",
      }),
    },
  },
  {
    name: "a destination kind",
    document: {
      match: {
        all: [
          { channel: ["cloud_sync"] },
          { destination: { kinds: ["personal"] } },
        ],
      },
      action: fullAction("block", {
        notify_user: true,
        create_incident: true,
        capture_evidence: "redacted",
      }),
    },
  },
  {
    name: "an application and an operation",
    document: {
      match: {
        all: [
          { application: { processes: ["teams.exe", "slack.exe"] } },
          { operation: ["paste_out"] },
        ],
      },
      action: fullAction("log", {
        create_incident: true,
        capture_evidence: "redacted",
      }),
    },
  },
];

describe("the editor absorbs every catalogue shape", () => {
  for (const shape of shapes) {
    it(shape.name, () => {
      const state = templateEditorState(
        {
          Name: "probe",
          Severity: "medium",
          EvalOrder: 10,
          Enabled: false,
          document: shape.document,
        } as never,
        10,
      );
      expect(state.passthrough.kept, "the form would keep a clause").toEqual(
        [],
      );
      expect(canonical(buildDocument(state))).toBe(
        canonical(shape.document),
      );
    });
  }
});

describe("nextEvalOrder", () => {
  it("starts a new workspace at the form's own default", () => {
    expect(nextEvalOrder([])).toBe(100);
  });
  it("sits behind the tenant's policies", () => {
    expect(nextEvalOrder([{ EvalOrder: 20 }, { EvalOrder: 30 }])).toBe(40);
  });
});

describe("verdictBadge", () => {
  it("is the gallery's three words", () => {
    expect(verdictBadge("log")).toBe("Record");
    expect(verdictBadge("warn")).toBe("Warn");
    expect(verdictBadge("block")).toBe("Block");
  });
});

describe("the template's employee message", () => {
  // The catalogue sends the message at the top level and leaves the
  // document's action.message empty.
  const withMessage = {
    ...dpdpMaster,
    message: "Customer master files stay on company storage.",
  };

  it("prefills the editor from the top-level message", () => {
    const state = templateEditorState(withMessage, 100);
    expect(state.message).toBe(
      "Customer master files stay on company storage.",
    );
  });

  it("puts it in the document a simulation sends", () => {
    expect(templateDocument(withMessage).action.message).toBe(
      "Customer master files stay on company storage.",
    );
    // The catalogue entry itself is not changed.
    expect(withMessage.document.action.message).toBe("");
  });

  it("keeps the document's own message when it has one", () => {
    const own = {
      ...withMessage,
      document: {
        ...withMessage.document,
        action: { ...withMessage.document.action, message: "Own words." },
      },
    };
    expect(templateDocument(own).action.message).toBe("Own words.");
    expect(templateEditorState(own, 100).message).toBe("Own words.");
  });

  it("leaves a template without a message alone", () => {
    expect(templateDocument(dpdpMaster)).toBe(dpdpMaster.document);
  });
});
