import { describe, expect, it } from "vitest";
import {
  buildDocument,
  editorCanRepresent,
  stateFromDetail,
  type PolicyDetail,
} from "./PolicyEditor";
import type { PolicyDocument } from "../lib/api";

/**
 * Whether this form can hold the whole of a rule before it offers to edit it.
 *
 * The defect: `stateFromDetail` reads four things out of a policy document —
 * channel, and the detector, count and label parts of a data condition — and
 * `buildDocument` rebuilds the rule from the form and nothing else. A
 * `Condition` in the Go model has nine fields. So a policy carrying a
 * destination, subject, device or application clause, an `any`/`not`, or an
 * exact-match dataset was published as **a different rule** the moment anyone
 * opened it here and pressed save, with no message anywhere — and usually a
 * broader one, because the clauses sit under an `all` and dropping one removes
 * a restriction.
 *
 * The editor's own placeholder policy name is "Block Aadhaar to removable
 * media", which is a policy it cannot represent.
 *
 * And until the enable/disable endpoint existed, switching a policy off went
 * through this form — so an administrator whose entire intent was "stop this
 * firing" could quietly rewrite what it matched.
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
            create_incident: false,
          },
        } as PolicyDocument),
      ),
    ).toBe(true);
  });

  // The clause the product's own example policy needs, and the one whose loss
  // turns "block Aadhaar going to a USB stick" into "block Aadhaar".
  it("refuses a destination clause", () => {
    const withDestination = {
      match: {
        all: [
          { channel: ["usb"] },
          { data: { detector: "aadhaar", min_count: 1, min_confidence: 0.8 } },
          { destination: { kind: ["removable"] } },
        ],
      },
      action: formAuthored.action,
    } as unknown as PolicyDocument;

    expect(editorCanRepresent(detail(withDestination))).toBe(false);

    // And this is what would have been published in its place.
    const rebuilt = buildDocument(stateFromDetail(detail(withDestination)));
    expect(JSON.stringify(rebuilt)).not.toContain("destination");
  });

  it.each([
    ["subject", { subject: { groups: ["contractors"] } }],
    ["device", { device: { tags: ["kiosk"] } }],
    ["application", { application: { signed: false } }],
    ["an exact-match dataset", { data: { dataset: "customers" } }],
  ])("refuses %s", (_name, clause) => {
    expect(
      editorCanRepresent(
        detail({
          match: { all: [{ channel: ["usb"] }, clause] },
          action: formAuthored.action,
        } as unknown as PolicyDocument),
      ),
    ).toBe(false);
  });

  it("refuses any and not, which the form has no way to express", () => {
    for (const match of [
      { any: [{ channel: ["usb"] }, { channel: ["print"] }] },
      { not: { channel: ["usb"] } },
    ]) {
      expect(
        editorCanRepresent(
          detail({
            match,
            action: formAuthored.action,
          } as unknown as PolicyDocument),
        ),
      ).toBe(false);
    }
  });

  // The action is part of the rule. A hand-written policy that blocks without
  // notifying the user is not the same policy as one that blocks and notifies,
  // and the form derives both flags from the verdict.
  it("refuses an action the form would rewrite", () => {
    expect(
      editorCanRepresent(
        detail({
          match: { channel: ["usb"] },
          action: {
            verdict: "block",
            notify_user: false,
            create_incident: true,
          },
        } as PolicyDocument),
      ),
    ).toBe(false);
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

  // Clause *order* is treated as a difference, and that is the deliberate
  // choice rather than an oversight: `all` is order-insensitive to the
  // evaluator, but the form emits clauses in a fixed order, so it would rewrite
  // this document. Refusing to edit a rule it would reorder is the safe
  // direction to be wrong in.
  it("refuses a document whose clauses it would reorder", () => {
    const swapped = {
      match: {
        all: [
          { data: { detector: "aadhaar", min_count: 1, min_confidence: 0.8 } },
          { channel: ["usb"] },
        ],
      },
      action: formAuthored.action,
    } as PolicyDocument;
    expect(editorCanRepresent(detail(swapped))).toBe(false);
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
    expect(state.detector).toBe("aadhaar");
    expect(state.verdict).toBe("block");
  });

  it("round-trips back to the same document", () => {
    expect(buildDocument(stateFromDetail(detail(formAuthored)))).toEqual(
      formAuthored,
    );
  });
});
