import { describe, expect, it } from "vitest";
import type { PolicyDocument } from "./api";
import {
  APPROVE_SAFE_CHANNELS,
  DETECTORS,
  POLICY_CHANNELS,
  POLICY_VERDICTS,
  REDACT_SAFE_CHANNELS,
  SANITIZE_SAFE_CHANNELS,
  buildDocument,
  buildMatch,
  canonical,
  conditionCanReachChannel,
  conditionIsChannelSafe,
  detectorLabel,
  documentProblems,
  editorCanRepresent,
  emptyDetectorRow,
  emptyEditorState,
  incidentByDefault,
  modifierAllowed,
  parseList,
  policyLabelOptions,
  stateFromDetail,
  toInput,
  toggle,
  withVerdict,
  type EditorState,
  type PolicyDetail,
} from "./policyForm";

/**
 * The contract under test: saving a policy through the form never changes a
 * part of it the form did not show. Every clause the evaluator acts on is
 * rendered and round-trips exactly; everything else is carried through
 * unchanged and named. See the module's own header comment for why.
 */

/** The action shape a real server echoes: every field, zero values included. */
const action = {
  verdict: "block",
  notify_user: true,
  message: "Customer data cannot go to removable media.",
  create_incident: true,
  capture_evidence: "",
  redact_content: false,
  sanitize_attachment: false,
};

function detail(document: unknown, over: Partial<PolicyDetail> = {}) {
  return {
    Name: "Aadhaar to removable media",
    Severity: "high",
    EvalOrder: 10,
    Enabled: true,
    document: document as PolicyDocument,
    ...over,
  } as PolicyDetail;
}

function doc(match: unknown, over: Record<string, unknown> = {}) {
  return { match, action, ...over };
}

/** Asserts the document survives load-then-build byte for byte. */
function roundTrips(document: unknown) {
  const d = detail(document);
  expect(canonical(buildDocument(stateFromDetail(d)))).toBe(
    canonical(document),
  );
  expect(editorCanRepresent(d)).toBe(true);
  // And nothing was passed through: the form showed all of it.
  expect(stateFromDetail(d).passthrough.kept).toEqual([]);
}

describe("every selector the evaluator acts on round-trips through the form", () => {
  it.each([
    ["a channel", { channel: ["usb"] }],
    ["an operation", { operation: ["read"] }],
    [
      "a detector with its thresholds",
      { data: { detector: "aadhaar", min_count: 3, min_confidence: 0.8 } },
    ],
    ["a detector with no thresholds", { data: { detector: "pan" } }],
    ["a label", { data: { label: "RESTRICTED" } }],
    [
      "an exact-match dataset",
      { data: { dataset: "customers", min_records: 2, min_fields: 3 } },
    ],
    ["a dataset with defaults", { data: { dataset: "customers" } }],
    [
      "a document fingerprint",
      { data: { fingerprint: "board-minutes", min_similarity: 0.7 } },
    ],
    [
      "a destination with every field the schema has",
      {
        destination: {
          kinds: ["removable", "printer"],
          domains: ["*.dropbox.com", "drive.google.com"],
          usb_vids: ["0781"],
          usb_pids: ["5583"],
          serials: ["4C530001230512114352"],
        },
      },
    ],
    [
      "a destination allowlist, written as not",
      { not: { destination: { domains: ["*.acme.in"] } } },
    ],
    ["users", { subject: { users: ["priya.n@acme.in"] } }],
    ["device ids and os", { device: { ids: ["dev-1"], os: ["windows"] } }],
    ["device os alone", { device: { os: ["darwin"] } }],
    ["applications", { application: { processes: ["winword.exe"] } }],
  ])("%s, unwrapped", (_name, clause) => {
    roundTrips(doc(clause));
  });

  it("a single clause stored under all stays wrapped", () => {
    roundTrips(doc({ all: [{ channel: ["usb"] }] }));
  });

  it("several detectors that must all hit, as separate clauses", () => {
    roundTrips(
      doc({
        all: [
          { channel: ["browser_upload"] },
          { data: { detector: "aadhaar", min_count: 1, min_confidence: 0.8 } },
          { data: { detector: "pan", min_count: 2 } },
        ],
      }),
    );
  });

  it("several detectors any of which may hit, as an any group", () => {
    const d = detail(
      doc({
        all: [
          { channel: ["email"] },
          {
            any: [
              { data: { detector: "aadhaar", min_count: 5 } },
              { data: { detector: "payment_card", min_count: 1 } },
            ],
          },
        ],
      }),
    );
    roundTrips(d.document);
    const state = stateFromDetail(d);
    expect(state.detectorMode).toBe("any");
    expect(state.detectors).toEqual([
      { detector: "aadhaar", minCount: 5, minConfidence: 0 },
      { detector: "payment_card", minCount: 1, minConfidence: 0 },
    ]);
  });

  // The product's own example policy, which the previous editor could not
  // represent and therefore refused to open.
  it("block Aadhaar to removable media", () => {
    roundTrips(
      doc({
        all: [
          { channel: ["usb"] },
          { data: { detector: "aadhaar", min_count: 1, min_confidence: 0.8 } },
          { destination: { kinds: ["removable"] } },
        ],
      }),
    );
  });

  it("every action field, including the modifiers", () => {
    roundTrips({
      match: { channel: ["ai_prompt"] },
      action: {
        verdict: "warn",
        notify_user: false,
        message: "",
        create_incident: false,
        capture_evidence: "redacted",
        redact_content: true,
        sanitize_attachment: false,
      },
    });
  });

  it("keeps the stored clause order rather than its own", () => {
    // The form's default order is channel, operation, detectors, label...;
    // this document has them the other way round and must come back so.
    const swapped = doc({
      all: [
        { data: { label: "CONFIDENTIAL" } },
        { data: { detector: "aadhaar", min_count: 1, min_confidence: 0.8 } },
        { destination: { kinds: ["removable"] } },
        { channel: ["usb"] },
      ],
    });
    roundTrips(swapped);
  });

  it("puts a clause added in the form after the stored ones", () => {
    const state = stateFromDetail(
      detail(
        doc({ all: [{ data: { label: "RESTRICTED" } }, { channel: ["usb"] }] }),
      ),
    );
    state.operations = ["read"];
    expect(buildMatch(state)).toEqual({
      all: [
        { data: { label: "RESTRICTED" } },
        { channel: ["usb"] },
        { operation: ["read"] },
      ],
    });
  });

  it("does not invent thresholds a stored detector did not have", () => {
    // Writing min_confidence: 0.8 into a rule that had none would tighten
    // it silently; 0 in the form means "no threshold" and is omitted.
    const state = stateFromDetail(detail(doc({ data: { detector: "pan" } })));
    expect(state.detectors).toEqual([
      { detector: "pan", minCount: 0, minConfidence: 0 },
    ]);
    expect(buildMatch(state)).toEqual({ data: { detector: "pan" } });
  });
});

describe("pass-through of what the form cannot show", () => {
  it.each([
    [
      "a not around something other than a destination",
      { not: { channel: ["usb"] } },
      "match: a `not` condition",
    ],
    ["device tags", { device: { tags: ["kiosk"] } }, "match: device.tags"],
    [
      "subject departments",
      { subject: { departments: ["Finance"] } },
      "match: subject.departments",
    ],
    [
      "a signed-application selector",
      { application: { signed: false } },
      "match: application.signed",
    ],
    [
      "a data clause combining selectors",
      { data: { detector: "aadhaar", label: "RESTRICTED" } },
      "match: data.detector+label",
    ],
    [
      "an any group of mixed conditions",
      { any: [{ channel: ["usb"] }, { channel: ["print"] }] },
      "match: an `any` group of 2 conditions",
    ],
    [
      "a nested all",
      { all: [{ channel: ["usb"] }, { operation: ["read"] }] },
      "match: an `all` group of 2 conditions",
    ],
    [
      "a clause setting two fields at once",
      { channel: ["usb"], operation: ["read"] },
      "match: a condition combining channel + operation",
    ],
  ])("keeps %s unchanged and names it", (_name, clause, described) => {
    const document = doc({ all: [{ channel: ["email"] }, clause] });
    const d = detail(document);
    const state = stateFromDetail(d);
    expect(state.passthrough.kept).toEqual([described]);
    expect(state.passthrough.clauses).toEqual([clause]);
    expect(canonical(buildDocument(state))).toBe(canonical(document));
    expect(editorCanRepresent(d)).toBe(true);
    // And this is what the previous editor would have published instead.
    expect(JSON.stringify(buildDocument(state))).toContain(
      JSON.stringify(clause),
    );
  });

  it("keeps a second clause of a kind the form holds once", () => {
    const document = doc({
      all: [
        { channel: ["usb"] },
        { operation: ["read"] },
        { channel: ["print"] },
      ],
    });
    const state = stateFromDetail(detail(document));
    expect(state.channels).toEqual(["usb"]);
    expect(state.passthrough.kept).toEqual(["match: channel"]);
    expect(canonical(buildDocument(state))).toBe(canonical(document));
  });

  it("keeps a detector row that cannot share a mode with an any group", () => {
    const document = doc({
      all: [
        {
          any: [
            { data: { detector: "aadhaar" } },
            { data: { detector: "pan" } },
          ],
        },
        { data: { detector: "jwt" } },
      ],
    });
    const state = stateFromDetail(detail(document));
    expect(state.detectorMode).toBe("any");
    expect(state.detectors.map((r) => r.detector)).toEqual(["aadhaar", "pan"]);
    expect(state.passthrough.kept).toEqual(["match: data.detector"]);
    expect(canonical(buildDocument(state))).toBe(canonical(document));
  });

  it("keeps a top-level clause it cannot show, unwrapped", () => {
    const document = doc({ not: { data: { label: "PUBLIC" } } });
    const state = stateFromDetail(detail(document));
    expect(state.passthrough.kept).toEqual(["match: a `not` condition"]);
    expect(canonical(buildDocument(state))).toBe(canonical(document));
  });

  it("keeps action keys it has no control for", () => {
    const document = {
      match: { channel: ["usb"] },
      action: { ...action, escalate_to: ["ciso@acme.in"] },
    };
    const state = stateFromDetail(detail(document));
    expect(state.passthrough.kept).toEqual(["action.escalate_to"]);
    state.message = "changed";
    const built = buildDocument(state) as unknown as Record<string, unknown>;
    expect((built.action as Record<string, unknown>).escalate_to).toEqual([
      "ciso@acme.in",
    ]);
    expect((built.action as Record<string, unknown>).message).toBe("changed");
  });

  it("keeps exceptions and anything else on the document", () => {
    const exceptions = [
      {
        subject: { users: ["cfo@acme.in"] },
        expires: "2026-12-31T00:00:00Z",
        ticket: "CHG-1200",
        reason: "year-end audit",
      },
      { subject: { users: ["auditor@kpmg.in"] } },
    ];
    const document = doc({ channel: ["usb"] }, { exceptions });
    const state = stateFromDetail(detail(document));
    expect(state.passthrough.kept).toEqual(["exceptions (2 entries)"]);
    state.channels = ["usb", "print"];
    const built = buildDocument(state) as unknown as Record<string, unknown>;
    expect(built.exceptions).toEqual(exceptions);
    expect(built.match).toEqual({ channel: ["usb", "print"] });
  });

  it("lists several kept things in document order", () => {
    const document = {
      match: { all: [{ channel: ["usb"] }, { device: { tags: ["kiosk"] } }] },
      action: { ...action, severity_override: "critical" },
      exceptions: [{ subject: { users: ["x"] } }],
    };
    expect(stateFromDetail(detail(document)).passthrough.kept).toEqual([
      "match: device.tags",
      "action.severity_override",
      "exceptions (1 entry)",
    ]);
  });

  it("keeps nothing for a document the form shows in full", () => {
    const state = stateFromDetail(
      detail(
        doc({
          all: [
            { channel: ["usb"] },
            { destination: { kinds: ["removable"] } },
          ],
        }),
      ),
    );
    expect(state.passthrough.kept).toEqual([]);
    expect(state.passthrough.clauses).toEqual([]);
  });
});

describe("stateFromDetail", () => {
  it("fills the form from a stored policy", () => {
    const state = stateFromDetail(
      detail(
        doc({
          all: [
            { channel: ["usb"] },
            {
              data: { detector: "aadhaar", min_count: 1, min_confidence: 0.8 },
            },
            {
              not: {
                destination: { domains: ["*.acme.in"], kinds: ["internal"] },
              },
            },
            { subject: { users: ["a@acme.in", "b@acme.in"] } },
          ],
        }),
      ),
    );
    expect(state.name).toBe("Aadhaar to removable media");
    expect(state.severity).toBe("high");
    expect(state.evalOrder).toBe(10);
    expect(state.enabled).toBe(true);
    expect(state.channels).toEqual(["usb"]);
    expect(state.detectors).toEqual([
      { detector: "aadhaar", minCount: 1, minConfidence: 0.8 },
    ]);
    expect(state.destinationMode).toBe("allow");
    expect(state.destinationDomains).toEqual(["*.acme.in"]);
    expect(state.destinationKinds).toEqual(["internal"]);
    expect(state.users).toEqual(["a@acme.in", "b@acme.in"]);
    expect(state.verdict).toBe("block");
    expect(state.notifyUser).toBe(true);
    expect(state.createIncident).toBe(true);
    expect(state.message).toBe("Customer data cannot go to removable media.");
  });

  it("reads the action flags as stored rather than deriving them", () => {
    // A hand-written policy that blocks without notifying is a different
    // policy from one that blocks and notifies; the form must show, and
    // write back, what is there.
    const state = stateFromDetail(
      detail({
        match: { channel: ["usb"] },
        action: { ...action, notify_user: false, create_incident: false },
      }),
    );
    expect(state.notifyUser).toBe(false);
    expect(state.createIncident).toBe(false);
  });

  it("defaults sensibly when the document is sparse", () => {
    const state = stateFromDetail(
      detail({ match: {}, action: { verdict: "log" } }, { Severity: "" }),
    );
    expect(state.severity).toBe("medium");
    expect(state.verdict).toBe("log");
    expect(state.message).toBe("");
    expect(state.captureEvidence).toBe("");
    expect(state.passthrough.kept).toEqual([]);
  });
});

describe("buildDocument", () => {
  it("writes a new policy the way a hand-written one reads", () => {
    const state = emptyEditorState();
    state.name = "PII exfil via web upload";
    state.channels = ["browser_upload", "clipboard"];
    state.operations = ["upload", "paste_out"];
    state.detectors = [
      { detector: "aadhaar", minCount: 3, minConfidence: 0.8 },
    ];
    Object.assign(state, withVerdict(state, "block"));
    state.message = "This file contains Aadhaar numbers.";
    expect(buildDocument(state)).toEqual({
      match: {
        all: [
          { channel: ["browser_upload", "clipboard"] },
          { operation: ["upload", "paste_out"] },
          { data: { detector: "aadhaar", min_count: 3, min_confidence: 0.8 } },
        ],
      },
      action: {
        verdict: "block",
        notify_user: true,
        message: "This file contains Aadhaar numbers.",
        create_incident: true,
        capture_evidence: "",
        redact_content: false,
        sanitize_attachment: false,
      },
    });
  });

  it("unwraps a single clause for a new policy", () => {
    const state = emptyEditorState();
    state.channels = ["usb"];
    expect(buildMatch(state)).toEqual({ channel: ["usb"] });
  });

  it("writes an any group only when two or more detectors may each hit", () => {
    const state = emptyEditorState();
    state.detectorMode = "any";
    state.detectors = [{ detector: "aadhaar", minCount: 1, minConfidence: 0 }];
    expect(buildMatch(state)).toEqual({
      data: { detector: "aadhaar", min_count: 1 },
    });
    state.detectors.push({ detector: "pan", minCount: 0, minConfidence: 0 });
    expect(buildMatch(state)).toEqual({
      any: [
        { data: { detector: "aadhaar", min_count: 1 } },
        { data: { detector: "pan" } },
      ],
    });
  });

  it("skips a detector row with no detector chosen yet", () => {
    const state = emptyEditorState();
    state.channels = ["usb"];
    state.detectors = [{ detector: "", minCount: 1, minConfidence: 0.8 }];
    expect(buildMatch(state)).toEqual({ channel: ["usb"] });
  });

  it("writes an allowlist as a not around the destination", () => {
    const state = emptyEditorState();
    state.channels = ["browser_upload"];
    state.destinationMode = "allow";
    state.destinationDomains = ["*.acme.in"];
    state.destinationKinds = ["internal"];
    expect(buildMatch(state)).toEqual({
      all: [
        { channel: ["browser_upload"] },
        {
          not: { destination: { kinds: ["internal"], domains: ["*.acme.in"] } },
        },
      ],
    });
  });

  it("round-trips account, file origin, instead and the approved AI tool", () => {
    roundTrips(
      doc(
        {
          all: [
            { channel: ["browser_upload", "ai_prompt"] },
            { data: { source_domains: ["crm.example.com"] } },
            {
              destination: {
                domains: ["drive.google.com"],
                account: "personal",
              },
            },
          ],
        },
        {
          action: {
            ...action,
            instead: "Use the approved file share",
            approved_ai_tool: "https://ai.example.com",
          },
        },
      ),
    );
  });

  it("writes named destination lists and reads them back", () => {
    const state = emptyEditorState();
    state.channels = ["ai_prompt"];
    state.destinationGroups = ["genai-services"];
    expect(buildMatch(state)).toEqual({
      all: [
        { channel: ["ai_prompt"] },
        { destination: { groups: ["genai-services"] } },
      ],
    });
  });

  it("writes who-and-where selectors only when they have entries", () => {
    const state = emptyEditorState();
    state.deviceOS = ["windows"];
    state.processes = ["chrome.exe"];
    expect(buildMatch(state)).toEqual({
      all: [
        { device: { os: ["windows"] } },
        { application: { processes: ["chrome.exe"] } },
      ],
    });
  });

  it("toInput carries the row fields beside the document", () => {
    const state = emptyEditorState();
    state.name = "x";
    state.severity = "low";
    state.evalOrder = 5;
    state.enabled = true;
    state.channels = ["print"];
    expect(toInput(state)).toEqual({
      name: "x",
      severity: "low",
      eval_order: 5,
      enabled: true,
      document: buildDocument(state),
      description: "",
    });
  });

  it("carries the description and the source template (gaps-p5)", () => {
    const state = emptyEditorState();
    state.name = "x";
    state.channels = ["print"];
    state.description = "  Prints of Aadhaar numbers.  ";
    state.templateId = "print_block_pii";
    const input = toInput(state);
    expect(input.description).toBe("Prints of Aadhaar numbers.");
    expect(input.template_id).toBe("print_block_pii");
  });
});

describe("directory groups, device groups, exclusions and translations (gaps-p5)", () => {
  const detail = (
    match: unknown,
    action: Record<string, unknown> = { verdict: "warn" },
  ) =>
    ({
      Name: "p",
      Severity: "high",
      EvalOrder: 10,
      Enabled: true,
      document: { match, action },
    }) as unknown as Parameters<typeof stateFromDetail>[0];

  it("reads and writes them back unchanged, with nothing passed through", () => {
    const match = {
      all: [
        { channel: ["browser_upload"] },
        { subject: { users: ["a@x.in"], groups: ["g-fin"] } },
        { not: { subject: { users: ["audit@x.in"], groups: ["g-audit"] } } },
        { device: { os: ["windows"], groups: ["dg-1"] } },
      ],
    };
    const action = {
      verdict: "warn",
      translations: { hi: "यह अपलोड रुका।" },
      policy_link: "https://acme.example/dh",
    };
    const state = stateFromDetail(detail(match, action));
    expect(state.passthrough.kept).toEqual([]);
    expect(state.directoryGroups).toEqual(["g-fin"]);
    expect(state.excludedUsers).toEqual(["audit@x.in"]);
    expect(state.excludedGroups).toEqual(["g-audit"]);
    expect(state.deviceGroups).toEqual(["dg-1"]);
    expect(state.translations).toEqual({ hi: "यह अपलोड रुका।" });
    expect(state.policyLink).toBe("https://acme.example/dh");
    const doc = buildDocument(state) as unknown as Record<string, unknown>;
    expect(doc.match).toEqual(match);
    const out = doc.action as Record<string, unknown>;
    expect(out.translations).toEqual(action.translations);
    expect(out.policy_link).toBe(action.policy_link);
  });

  it("writes no translations or link when there are none", () => {
    const state = stateFromDetail(detail({ channel: ["usb"] }));
    const out = (
      buildDocument(state) as unknown as { action: Record<string, unknown> }
    ).action;
    expect(out.translations).toBeUndefined();
    expect(out.policy_link).toBeUndefined();
  });
});

// Ports of the server's tree-walks (internal/server/api/policies.go). The
// cases mirror policy_redact_channel_test.go's so the form refuses exactly
// what the server would.
describe("channel reasoning", () => {
  const safe = new Set(REDACT_SAFE_CHANNELS);

  it.each([
    ["a safe leaf", { channel: ["ai_prompt"] }, true],
    ["both safe channels", { channel: ["ai_prompt", "browser_upload"] }, true],
    ["an unsafe leaf", { channel: ["usb"] }, false],
    [
      "a safe and an unsafe channel in one leaf",
      { channel: ["ai_prompt", "usb"] },
      false,
    ],
    ["no channel at all", { data: { detector: "aadhaar" } }, false],
    ["an empty condition", {}, false],
    [
      "all with one safe branch",
      { all: [{ data: { detector: "aadhaar" } }, { channel: ["ai_prompt"] }] },
      true,
    ],
    [
      "all with no safe branch",
      { all: [{ data: { detector: "aadhaar" } }, { operation: ["upload"] }] },
      false,
    ],
    [
      "any with every branch safe",
      { any: [{ channel: ["ai_prompt"] }, { channel: ["browser_upload"] }] },
      true,
    ],
    [
      "any with one unsafe branch",
      { any: [{ channel: ["ai_prompt"] }, { channel: ["usb"] }] },
      false,
    ],
    ["a negated safe channel", { not: { channel: ["ai_prompt"] } }, false],
  ])("conditionIsChannelSafe: %s", (_name, c, want) => {
    expect(conditionIsChannelSafe(c as Record<string, unknown>, safe)).toBe(
      want,
    );
  });

  it.each([
    ["names it", { channel: ["ai_response"] }, true],
    ["does not name it", { channel: ["usb"] }, false],
    ["no channel", { data: { detector: "aadhaar" } }, true],
    ["empty", {}, true],
    [
      "all with a branch excluding it",
      { all: [{ channel: ["usb"] }, { data: { detector: "aadhaar" } }] },
      false,
    ],
    [
      "all with no branch excluding it",
      { all: [{ operation: ["response"] }, { data: { detector: "aadhaar" } }] },
      true,
    ],
    [
      "any with a branch reaching it",
      { any: [{ channel: ["usb"] }, { channel: ["ai_response"] }] },
      true,
    ],
    [
      "any with no branch reaching it",
      { any: [{ channel: ["usb"] }, { channel: ["print"] }] },
      false,
    ],
    ["not, conservatively", { not: { channel: ["ai_response"] } }, true],
  ])("conditionCanReachChannel(ai_response): %s", (_name, c, want) => {
    expect(
      conditionCanReachChannel(c as Record<string, unknown>, "ai_response"),
    ).toBe(want);
  });

  it("modifierAllowed reads the rule as built, pass-through included", () => {
    const state = emptyEditorState();
    expect(modifierAllowed(state, REDACT_SAFE_CHANNELS)).toBe(false);
    state.channels = ["ai_prompt"];
    expect(modifierAllowed(state, REDACT_SAFE_CHANNELS)).toBe(true);
    expect(modifierAllowed(state, SANITIZE_SAFE_CHANNELS)).toBe(false);
    state.channels = ["browser_upload"];
    expect(modifierAllowed(state, SANITIZE_SAFE_CHANNELS)).toBe(true);
    expect(modifierAllowed(state, APPROVE_SAFE_CHANNELS)).toBe(true);
    // A pass-through `not` beside the channel leaf does not undo the leaf:
    // an all is safe if any branch is.
    state.passthrough.clauses = [{ not: { operation: ["read"] } }];
    expect(modifierAllowed(state, REDACT_SAFE_CHANNELS)).toBe(true);
  });
});

describe("documentProblems mirrors the server's validate()", () => {
  function withChannels(channels: string[], patch: Partial<EditorState> = {}) {
    return { ...emptyEditorState(), channels, ...patch };
  }

  it("accepts a well-formed rule", () => {
    expect(documentProblems(withChannels(["usb"]))).toEqual([]);
    expect(
      documentProblems(
        withChannels(["ai_prompt"], {
          redactContent: true,
          captureEvidence: "redacted",
        }),
      ),
    ).toEqual([]);
  });

  it("refuses an empty condition, pass-through counting as a condition", () => {
    expect(documentProblems(emptyEditorState())[0]).toMatch(/never fire/);
    const state = emptyEditorState();
    state.passthrough.clauses = [{ not: { channel: ["usb"] } }];
    state.passthrough.order = ["extra:0"];
    expect(documentProblems(state)).toEqual([]);
  });

  it("refuses redact_content outside ai_prompt and browser_upload", () => {
    for (const channels of [["usb"], ["email"], ["ai_prompt", "usb"], []]) {
      const problems = documentProblems(
        withChannels(channels, { redactContent: true }),
      );
      expect(problems.some((p) => /Redact content only works/.test(p))).toBe(
        true,
      );
    }
    expect(
      documentProblems(
        withChannels(["ai_prompt", "browser_upload"], { redactContent: true }),
      ),
    ).toEqual([]);
  });

  it("refuses sanitize_attachment outside browser_upload", () => {
    expect(
      documentProblems(
        withChannels(["ai_prompt"], { sanitizeAttachment: true }),
      ).some((p) => /Sanitise attachment only works/.test(p)),
    ).toBe(true);
    expect(
      documentProblems(
        withChannels(["browser_upload"], { sanitizeAttachment: true }),
      ),
    ).toEqual([]);
  });

  it("refuses redaction and sanitising on one rule", () => {
    const problems = documentProblems(
      withChannels(["browser_upload"], {
        redactContent: true,
        sanitizeAttachment: true,
      }),
    );
    expect(problems).toHaveLength(1);
    expect(problems[0]).toMatch(/cannot both be set/);
  });

  it("refuses approve outside its channels and justify on ai_response", () => {
    expect(
      documentProblems(withChannels(["usb"], { verdict: "approve" })).some(
        (p) => /Approve only/.test(p),
      ),
    ).toBe(true);
    expect(
      documentProblems(
        withChannels(["browser_upload"], { verdict: "approve" }),
      ),
    ).toEqual([]);
    expect(
      documentProblems(
        withChannels([], { verdict: "justify", operations: ["response"] }),
      ).some((p) => /Justify cannot hold/.test(p)),
    ).toBe(true);
    // Like the server, Warn and Justify only where a prompt can be shown.
    expect(
      documentProblems(withChannels(["usb"], { verdict: "justify" })).some(
        (p) => /Justify asks the employee why only on/.test(p),
      ),
    ).toBe(true);
    expect(
      documentProblems(withChannels([], { verdict: "warn" })).some((p) =>
        /Warn shows the employee a notice only on/.test(p),
      ),
    ).toBe(true);
    expect(
      documentProblems(withChannels(["email"], { verdict: "warn" })),
    ).toEqual([]);
  });

  it("refuses full evidence capture and an unknown mode", () => {
    expect(
      documentProblems(withChannels(["usb"], { captureEvidence: "full" }))[0],
    ).toMatch(/not available yet/);
    expect(
      documentProblems(withChannels(["usb"], { captureEvidence: "all" }))[0],
    ).toMatch(/none, hash or redacted/);
    expect(
      documentProblems(withChannels(["usb"], { captureEvidence: "none" })),
    ).toEqual([]);
  });

  it("refuses a detector row with nothing chosen, and thresholds above 1", () => {
    expect(
      documentProblems(
        withChannels(["usb"], {
          detectors: [{ detector: "", minCount: 1, minConfidence: 0.8 }],
        }),
      )[0],
    ).toMatch(/Pick a detector/);
    expect(
      documentProblems(
        withChannels(["usb"], {
          detectors: [{ detector: "pan", minCount: 1, minConfidence: 1.5 }],
        }),
      )[0],
    ).toMatch(/Minimum confidence/);
    expect(
      documentProblems(
        withChannels(["usb"], { fingerprint: "memo", minSimilarity: 2 }),
      )[0],
    ).toMatch(/Minimum similarity/);
  });

  it("refuses a destination kind outside the vocabulary and an unknown verdict", () => {
    expect(
      documentProblems(
        withChannels(["usb"], { destinationKinds: ["domain"] }),
      )[0],
    ).toMatch(/destination kind/);
    expect(
      documentProblems(withChannels(["usb"], { verdict: "nuke" }))[0],
    ).toMatch(/not a verdict/);
  });
});

describe("small helpers", () => {
  it("parseList splits on commas, semicolons and newlines and drops repeats", () => {
    expect(
      parseList(" drive.google.com, *.dropbox.com;\n0781 ,, drive.google.com "),
    ).toEqual(["drive.google.com", "*.dropbox.com", "0781"]);
    expect(parseList("Microsoft Word.exe")).toEqual(["Microsoft Word.exe"]);
    expect(parseList("")).toEqual([]);
  });

  it("toggle adds at the end and removes in place", () => {
    expect(toggle(["usb"], "print")).toEqual(["usb", "print"]);
    expect(toggle(["usb", "print"], "usb")).toEqual(["print"]);
  });

  it("lists every policy channel once", () => {
    expect(new Set(POLICY_CHANNELS).size).toBe(POLICY_CHANNELS.length);
    expect(POLICY_CHANNELS).toContain("ai_prompt");
    expect(POLICY_CHANNELS).toContain("fim");
  });
});

// The editor listed "in_bank_account" and "upi_vpa"; an administrator
// writing a rule reads names, not identifiers.
describe("detectorLabel", () => {
  it("names every detector the editor offers", () => {
    for (const d of DETECTORS) {
      expect(detectorLabel(d), d).not.toBe(d);
    }
    expect(detectorLabel("in_bank_account")).toBe("Indian bank account number");
    expect(detectorLabel("upi_vpa")).toBe("UPI ID");
  });

  it("falls back to the id for one it does not know", () => {
    expect(detectorLabel("vendor_pack_detector")).toBe("vendor_pack_detector");
  });
});

// Found end to end: a "Block patient health IDs" rule written in the editor
// never fired. New detector rows defaulted to a minimum confidence of 0.8,
// and an ABHA match -- like PAN, IFSC, a passport or any detector without a
// checksum -- scores about 0.7 with its label beside it.
describe("minimum confidence", () => {
  it("defaults to the detector's own threshold, which writes nothing", () => {
    expect(emptyDetectorRow().minConfidence).toBe(0);
    const state = {
      ...emptyEditorState(),
      detectors: [{ ...emptyDetectorRow(), detector: "abha_number" }],
    };
    expect(JSON.stringify(buildMatch(state))).not.toMatch(/min_confidence/);
  });

  it("refuses a minimum the detector can never reach", () => {
    const rule = (detector: string, minConfidence: number) => ({
      ...emptyEditorState(),
      channels: ["browser_upload"],
      detectors: [{ detector, minCount: 1, minConfidence }],
    });
    // As GET /api/v1/content reports them.
    const ceilings = { pan: 0.7, icd10_code: 0.5, aadhaar: 1 };
    expect(documentProblems(rule("pan", 0.8), ceilings).join(" ")).toMatch(
      /PAN can score at most 0\.70/,
    );
    expect(
      documentProblems(rule("icd10_code", 0.6), ceilings).join(" "),
    ).toMatch(/at most 0\.50/);
    expect(documentProblems(rule("pan", 0.7), ceilings)).toEqual([]);
    expect(documentProblems(rule("aadhaar", 0.95), ceilings)).toEqual([]);
    // Before the server has answered there is nothing to check against.
    expect(documentProblems(rule("pan", 0.8))).toEqual([]);
  });
});

describe("the stored policy's own envelope is not reported as unsupported", () => {
  it("lists nothing for id, name, order, enabled, version and severity, and still keeps them", () => {
    const envelope = {
      id: "p-1",
      name: "Block USB",
      order: 10,
      enabled: true,
      version: 3,
      severity: "high",
    };
    const document = doc({ channel: ["usb"] }, envelope);
    const state = stateFromDetail(detail(document));
    // The form has a control for each of these, so it must not claim it has none.
    expect(state.passthrough.kept).toEqual([]);
    // ...and what it does not edit is still carried through unchanged.
    expect(state.passthrough.document).toMatchObject(envelope);
  });

  it("still reports a setting the form really has no control for", () => {
    const state = stateFromDetail(
      detail(doc({ channel: ["usb"] }, { id: "p-1", notes: "keep me" })),
    );
    expect(state.passthrough.kept).toEqual(["notes"]);
  });
});

// Quarantine is a plain block on the endpoint: it denies the operation and
// records it, and keeps no copy of the file. The editor label must keep saying
// that. This is what stops the copy drifting back to "quarantined to a vault"
// the way docs/AGENT_PROTOCOL.md and a stale code comment once promised.
describe("the quarantine and encrypt labels stay honest", () => {
  const quarantine = POLICY_VERDICTS.find((v) => v.value === "quarantine");
  const encrypt = POLICY_VERDICTS.find((v) => v.value === "encrypt");

  it("say they block, and that the file is acted on only on Linux", () => {
    for (const v of [quarantine, encrypt]) {
      expect(v, "both verdicts must be offered").toBeDefined();
      const label = v!.label.toLowerCase();
      expect(label).toContain("block");
      expect(label).toContain("on linux");
    }
    expect(quarantine!.label.toLowerCase()).toContain("vault");
    expect(encrypt!.label.toLowerCase()).toContain("encrypts");
  });
});

// "Open an incident" is the policy's own choice and decides on the server.
// Its default follows the verdict -- warn and stronger -- until the author
// touches the box, and a value they chose survives a verdict change.
describe("Open an incident follows the verdict until chosen", () => {
  it("defaults by verdict, the same rule as the server", () => {
    for (const v of [
      "warn",
      "justify",
      "approve",
      "block",
      "quarantine",
      "encrypt",
    ]) {
      expect(incidentByDefault(v), v).toBe(true);
    }
    for (const v of ["allow", "log", ""]) {
      expect(incidentByDefault(v), v).toBe(false);
    }
  });

  it("starts at the new policy's verdict default, not chosen", () => {
    // Log, which every channel accepts: a blank policy covers them all.
    const s = emptyEditorState();
    expect(s.verdict).toBe("log");
    expect(s.createIncident).toBe(false);
    expect(s.createIncidentChosen).toBe(false);
  });

  it("follows the verdict while the box is untouched", () => {
    let s = emptyEditorState();
    s = withVerdict(s, "log");
    expect(s.createIncident).toBe(false);
    s = withVerdict(s, "block");
    expect(s.createIncident).toBe(true);
    expect(buildDocument(withVerdict(s, "log")).action.create_incident).toBe(
      false,
    );
  });

  it("keeps a value the author chose across a verdict change", () => {
    let s: EditorState = withVerdict(emptyEditorState(), "log");
    s = { ...s, createIncident: true, createIncidentChosen: true };
    s = withVerdict(s, "warn");
    s = withVerdict(s, "allow");
    expect(s.createIncident).toBe(true);

    let quiet: EditorState = {
      ...emptyEditorState(),
      createIncident: false,
      createIncidentChosen: true,
    };
    quiet = withVerdict(quiet, "block");
    expect(quiet.createIncident).toBe(false);
  });

  it("treats a stored value other than the verdict's default as chosen", () => {
    const loudLog = stateFromDetail(
      detail(
        doc(
          { channel: ["usb"] },
          { action: { ...action, verdict: "log", create_incident: true } },
        ),
      ),
    );
    expect(loudLog.createIncident).toBe(true);
    expect(loudLog.createIncidentChosen).toBe(true);
    expect(withVerdict(loudLog, "allow").createIncident).toBe(true);

    const plainBlock = stateFromDetail(detail(doc({ channel: ["usb"] })));
    expect(plainBlock.createIncident).toBe(true);
    expect(plainBlock.createIncidentChosen).toBe(false);
    expect(withVerdict(plainBlock, "log").createIncident).toBe(false);
  });

  it("gives a stored document without the field its verdict's default", () => {
    const rest: Record<string, unknown> = { ...action, verdict: "log" };
    delete rest.create_incident;
    const s = stateFromDetail(
      detail(doc({ channel: ["usb"] }, { action: rest })),
    );
    expect(s.createIncident).toBe(false);
    expect(s.createIncidentChosen).toBe(false);
  });
});

describe("policy label options", () => {
  it("offers a workspace label and keeps a saved name", () => {
    expect(policyLabelOptions(["BOARD", "restricted"], "OLD")).toEqual([
      "",
      "HIGHLY_RESTRICTED",
      "RESTRICTED",
      "CONFIDENTIAL",
      "INTERNAL",
      "PUBLIC",
      "BOARD",
      "OLD",
    ]);
  });
});
