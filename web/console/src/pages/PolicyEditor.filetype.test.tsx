// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import type { PolicyDocument } from "../lib/api";
import {
  TRUE_TYPES,
  buildDocument,
  canonical,
  documentProblems,
  emptyEditorState,
  stateFromDetail,
  trueTypeSentence,
  type EditorState,
  type PolicyDetail,
} from "../lib/policyForm";
import { FileTypeControl } from "./PolicyEditor";

/*
 * PRD 37 in the editor: a rule on what a file really is, and on a name that
 * hides it. The control writes file.true_type and file.disguised, and a
 * stored rule with either opens in the form and saves back unchanged.
 */

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const action = {
  verdict: "block",
  notify_user: true,
  message: "",
  create_incident: true,
  capture_evidence: "",
  redact_content: false,
  sanitize_attachment: false,
};

function detail(match: unknown): PolicyDetail {
  return {
    Name: "No disguised spreadsheets to USB",
    Severity: "high",
    EvalOrder: 10,
    Enabled: true,
    document: { match, action } as unknown as PolicyDocument,
  } as PolicyDetail;
}

describe("the real file type control", () => {
  it("offers every type the agent names and writes the ones picked", () => {
    const set = vi.fn();
    render(<FileTypeControl state={emptyEditorState()} set={set} />);

    const group = screen.getByRole("group", {
      name: "Real file type (optional)",
    });
    expect(group.querySelectorAll("button")).toHaveLength(TRUE_TYPES.length);

    fireEvent.click(screen.getByRole("button", { name: "Excel (.xlsx)" }));
    expect(set).toHaveBeenCalledWith("trueTypes", ["xlsx"]);

    fireEvent.click(
      screen.getByRole("checkbox", { name: /Only disguised files/ }),
    );
    expect(set).toHaveBeenCalledWith("disguisedOnly", true);
  });

  it("shows what is picked as pressed", () => {
    const state: EditorState = {
      ...emptyEditorState(),
      trueTypes: ["exe"],
      disguisedOnly: true,
    };
    render(<FileTypeControl state={state} set={vi.fn()} />);
    expect(
      screen
        .getByRole("button", { name: "Windows program" })
        .getAttribute("aria-pressed"),
    ).toBe("true");
    expect(
      screen.getByRole("button", { name: "PDF" }).getAttribute("aria-pressed"),
    ).toBe("false");
    expect(
      (
        screen.getByRole("checkbox", {
          name: /Only disguised files/,
        }) as HTMLInputElement
      ).checked,
    ).toBe(true);
  });
});

describe("a file-type rule round-trips through the form", () => {
  it("builds both clauses under the all", () => {
    const state: EditorState = {
      ...emptyEditorState(),
      channels: ["usb"],
      trueTypes: ["xlsx", "docx"],
      disguisedOnly: true,
    };
    expect(buildDocument(state).match).toEqual({
      all: [
        { channel: ["usb"] },
        { file: { true_type: ["xlsx", "docx"] } },
        { file: { disguised: true } },
      ],
    });
  });

  it("opens a stored rule in the form and saves it back unchanged", () => {
    const match = {
      all: [
        { file: { disguised: true } },
        { channel: ["email"] },
        { file: { true_type: ["pdf"] } },
      ],
    };
    const state = stateFromDetail(detail(match));
    expect(state.trueTypes).toEqual(["pdf"]);
    expect(state.disguisedOnly).toBe(true);
    expect(state.passthrough.kept).toEqual([]);
    expect(canonical(buildDocument(state).match)).toBe(canonical(match));
  });

  it("carries a selector it has no control for through untouched", () => {
    // "Honest names only" has no checkbox; it must not be dropped on save.
    const match = {
      all: [{ channel: ["usb"] }, { file: { disguised: false } }],
    };
    const state = stateFromDetail(detail(match));
    expect(state.disguisedOnly).toBe(false);
    expect(state.passthrough.kept.length).toBe(1);
    expect(canonical(buildDocument(state).match)).toBe(canonical(match));
  });
});

describe("hash-only evidence", () => {
  it("is an evidence level the form accepts", () => {
    const state: EditorState = {
      ...emptyEditorState(),
      channels: ["usb"],
      captureEvidence: "hash",
    };
    expect(
      documentProblems(state).filter((p) => p.includes("Evidence")),
    ).toEqual([]);
    expect(buildDocument(state).action.capture_evidence).toBe("hash");
    expect(
      documentProblems({ ...state, captureEvidence: "everything" }).some((p) =>
        p.includes("none, hash or redacted"),
      ),
    ).toBe(true);
  });
});

describe("the sentence an incident shows", () => {
  it("names the type and says when the name hid it", () => {
    expect(trueTypeSentence("xlsx")).toBe("Excel (.xlsx)");
    expect(trueTypeSentence("xlsx", true)).toMatch(/disguised/);
  });
});
