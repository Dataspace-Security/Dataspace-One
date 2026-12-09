import { describe, expect, it } from "vitest";
import {
  DEVICE_CONTROL_CHANNELS,
  ENFORCEMENT,
  OSES,
  deviceControlRows,
  deviceLevel,
  enforcementFor,
  enforcementNotes,
  printJobChip,
  printMark,
  printPageNote,
  printStampChip,
  enforcementSummary,
  outcome,
  outcomeLabel,
  supportLine,
  verdictFamily,
} from "./enforcement";
import { POLICY_CHANNELS } from "./policyForm";

/**
 * The one table of what the endpoint can do, per channel and system, that
 * the editor's notes, the Channels view and Device control all read.
 */

describe("the enforcement table", () => {
  it("has a row for every channel a policy can name, and nothing else", () => {
    const listed = ENFORCEMENT.map((e) => e.channel).sort();
    // fim and file are channels too; ai_response is its own row.
    expect(listed).toEqual([...POLICY_CHANNELS].sort());
  });

  it("says the browser extension carries every verdict on every system", () => {
    for (const ch of ["browser_upload", "ai_prompt"]) {
      const e = enforcementFor(ch)!;
      for (const os of OSES) {
        for (const v of ["log", "warn", "justify", "block"]) {
          expect(outcome(e[os], v)).toBe("enforced");
        }
      }
    }
  });

  it("is honest about USB: Linux blocks, Windows records, macOS has nothing", () => {
    const usb = enforcementFor("usb")!;
    expect(outcome(usb.linux, "block")).toBe("enforced");
    expect(outcome(usb.windows, "block")).toBe("recorded");
    expect(outcome(usb.macos, "block")).toBe("none");
    // Nothing on a desktop shows a warning or a reason prompt off the browser.
    expect(outcome(usb.linux, "warn")).toBe("recorded");
    expect(outcome(usb.linux, "justify")).toBe("recorded");
    // A recording verdict is fulfilled wherever the channel is seen.
    expect(outcome(usb.windows, "log")).toBe("enforced");
  });

  it("never claims an AI reply can be stopped", () => {
    const r = enforcementFor("ai_response")!;
    for (const os of OSES) {
      expect(outcome(r[os], "block")).toBe("recorded");
      expect(outcome(r[os], "warn")).toBe("enforced");
    }
  });

  it("says email is enforced, cloud sync recorded, and git push stopped", () => {
    for (const os of OSES) {
      expect(outcome(enforcementFor("email")![os], "justify")).toBe("enforced");
      expect(outcome(enforcementFor("cloud_sync")![os], "block")).toBe(
        "recorded",
      );
      expect(outcome(enforcementFor("code_push")![os], "block")).toBe(
        "enforced",
      );
    }
  });

  it("holds and blocks print jobs everywhere and does not claim the page was stamped without an ACK", () => {
    const print = enforcementFor("print")!;
    for (const os of OSES) expect(outcome(print[os], "block")).toBe("enforced");
    // Approve holds the job until an approver answers; warn has no surface.
    expect(outcome(print.windows, "approve")).toBe("enforced");
    expect(outcome(print.windows, "warn")).toBe("recorded");
    expect(print.note).toMatch(/not stamped/i);
    expect(print.note).toMatch(/print-path plugin/i);
    // Must not claim unconditional stamping; "stamped only when" is fine.
    expect(print.note).not.toMatch(/The page was stamped\./i);
    const mark = printMark("ada@acme", "RESTRICTED");
    expect(mark.stamped).toBe(false);
    expect(mark.line).toBe("ada@acme · RESTRICTED");
    expect(printMark("ada@acme", "RESTRICTED", true).stamped).toBe(true);
    expect(printMark("", "").line).toBe("unidentified");
    expect(printPageNote(false)).toBe("The page was not stamped.");
    expect(printPageNote(true)).toBe("The page was stamped.");
    expect(printStampChip(false)).toBe("page not stamped");
    expect(printStampChip(true)).toBe("page stamped");
  });

  it("says nothing reports archives yet, and records screenshots everywhere without preventing them", () => {
    const archive = enforcementFor("archive")!;
    for (const os of OSES) expect(outcome(archive[os], "log")).toBe("none");
    const shot = enforcementFor("screenshot")!;
    for (const os of OSES) {
      expect(outcome(shot[os], "log")).toBe("enforced");
      expect(outcome(shot[os], "block")).toBe("recorded");
    }
  });

  it("clears a blocked clipboard copy on every system", () => {
    const e = enforcementFor("clipboard")!;
    for (const os of OSES) expect(outcome(e[os], "block")).toBe("enforced");
  });

  it("stops app-channel sends on Linux and only records them on Windows and macOS", () => {
    for (const ch of ["bluetooth", "messaging", "rdp", "file_transfer"]) {
      const e = enforcementFor(ch)!;
      expect(outcome(e.linux, "block")).toBe("enforced");
      expect(outcome(e.windows, "block")).toBe("recorded");
      expect(outcome(e.macos, "block")).toBe("recorded");
    }
  });

  it("says what the print gate knew about a job", () => {
    expect(printJobChip({})).toBe("page not stamped");
    expect(printJobChip({ print_pages: 12, print_stamped: true })).toBe(
      "12 pages · page stamped",
    );
    expect(printJobChip({ print_pages: 1, print_virtual: true })).toBe(
      "printed to a file · 1 page · page not stamped",
    );
  });

  it("groups verdicts the way the endpoint treats them", () => {
    expect(verdictFamily("allow")).toBe("record");
    expect(verdictFamily("log")).toBe("record");
    expect(verdictFamily("warn")).toBe("warn");
    expect(verdictFamily("approve")).toBe("ask");
    expect(verdictFamily("quarantine")).toBe("stop");
  });

  it("words each outcome for its verdict", () => {
    expect(outcomeLabel("enforced", "block")).toBe("Blocks");
    expect(outcomeLabel("enforced", "justify")).toBe("Asks");
    expect(outcomeLabel("enforced", "warn")).toBe("Warns");
    expect(outcomeLabel("enforced", "log")).toBe("Recorded");
    expect(outcomeLabel("recorded", "block")).toBe("Recorded only");
    expect(outcomeLabel("none", "block")).toBe("Not available");
  });
});

describe("enforcementNotes", () => {
  it("lists the chosen channels in the table's order", () => {
    const notes = enforcementNotes(["usb", "browser_upload"], "block");
    expect(notes.map((n) => n.channel)).toEqual(["browser_upload", "usb"]);
    expect(notes[1]!.outcomes).toEqual({
      windows: "recorded",
      macos: "none",
      linux: "enforced",
    });
  });

  it("lists every channel for a rule that names none", () => {
    expect(enforcementNotes([], "warn")).toHaveLength(ENFORCEMENT.length);
  });

  it("keeps a channel it does not know, as unknown", () => {
    const notes = enforcementNotes(["teleport"], "block");
    expect(notes).toHaveLength(1);
    expect(notes[0]!.outcomes.linux).toBe("none");
  });

  it("uses the editor's channel names when given them", () => {
    expect(enforcementNotes(["usb"], "block", { usb: "USB" })[0]!.label).toBe(
      "USB",
    );
  });

  it("sums it up in one sentence", () => {
    expect(
      enforcementSummary(enforcementNotes(["browser_upload"], "block")),
    ).toBe("Carried out on every system, on every channel chosen.");
    expect(enforcementSummary(enforcementNotes(["archive"], "block"))).toMatch(
      /^Not available on any system yet/,
    );
    expect(enforcementSummary(enforcementNotes(["file"], "block"))).toBe(
      "Recorded only in 2, not available in 1.",
    );
    expect(enforcementSummary(enforcementNotes(["usb"], "block"))).toBe(
      "Carried out in 1 of 3 channel-system pairs, recorded only in 1, not available in 1.",
    );
    expect(enforcementSummary([])).toBe("");
  });
});

describe("support words", () => {
  it("names block, warn, justify, redact or record-only per system", () => {
    const usb = enforcementFor("usb")!;
    expect(supportLine("usb", usb.linux)).toBe(
      "block; warn and justify are record-only",
    );
    expect(supportLine("usb", usb.windows)).toBe("record-only");
    expect(supportLine("usb", usb.macos)).toBe("not available");
    const browser = enforcementFor("browser_upload")!;
    expect(supportLine("browser_upload", browser.windows)).toBe(
      "block, warn, justify, redact",
    );
    expect(
      supportLine("ai_response", enforcementFor("ai_response")!.windows),
    ).toBe("warn and justify; a block is record-only");
    expect(supportLine("print", enforcementFor("print")!.windows)).toBe(
      "block; warn and justify are record-only",
    );
    expect(supportLine("fim", enforcementFor("fim")!.linux)).toBe(
      "record-only",
    );
    expect(supportLine("code_push", enforcementFor("code_push")!.linux)).toBe(
      "block, warn, justify",
    );
  });
});

describe("Device control's rows", () => {
  it("come from the same table, in the page's order", () => {
    expect(deviceControlRows().map((r) => r.channel)).toEqual([
      ...DEVICE_CONTROL_CHANNELS,
    ]);
    const usb = deviceControlRows()[0]!;
    expect(deviceLevel(usb.windows)).toBe("record");
    expect(deviceLevel(usb.macos)).toBe("none");
    expect(deviceLevel(usb.linux)).toBe("block");
  });
});
