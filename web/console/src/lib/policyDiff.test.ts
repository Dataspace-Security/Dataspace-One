import { describe, expect, it } from "vitest";
import { diffPolicyDocuments } from "./policyDiff";

describe("diffPolicyDocuments (E-2)", () => {
  it("sorts each change into Mode, Conditions, Scope and Actions", () => {
    const rows = diffPolicyDocuments(
      {
        match: {
          all: [{ channel: ["usb"] }, { data: { detector: "aadhaar" } }],
          not: { subject: { users: ["ceo"] } },
        },
        action: { verdict: "warn", create_incident: true },
      },
      {
        match: {
          all: [{ channel: ["usb", "print"] }, { data: { detector: "pan" } }],
          not: { subject: { users: ["ceo", "cfo"] } },
        },
        action: { verdict: "block", create_incident: false, message: "No." },
      },
    );
    expect(rows.map((r) => [r.section, r.field])).toEqual([
      ["Mode", "Verdict"],
      ["Conditions", "All of #1 › Channels"],
      ["Conditions", "All of #2 › Data › Data type"],
      ["Scope", "Except › People › Users"],
      ["Actions", "Message"],
      ["Actions", "Open an incident"],
    ]);
    const verdict = rows[0]!;
    expect([verdict.before, verdict.after]).toEqual(["Warn", "Block"]);
    expect(rows[1]!.added).toEqual(["print"]);
    expect(rows[3]!.added).toEqual(["cfo"]);
    expect(rows.find((r) => r.field === "Message")).toMatchObject({
      before: undefined,
      after: "No.",
    });
    expect(rows.find((r) => r.field === "Open an incident")).toMatchObject({
      before: "On",
      after: "Off",
    });
  });

  it("finds nothing between identical rules", () => {
    const doc = { match: { channel: ["usb"] }, action: { verdict: "block" } };
    expect(diffPolicyDocuments(doc, structuredClone(doc))).toEqual([]);
  });

  it("files a device rule's fields by what they mean", () => {
    const rows = diffPolicyDocuments(
      {
        match: {},
        action: { verdict: "block" },
        device_control: { match: { kind: "any_removable" }, action: "block" },
      },
      {
        match: {},
        action: { verdict: "block" },
        device_control: {
          match: { kind: "any_removable" },
          action: "read_only",
          device_group: "g1",
        },
      },
    );
    expect(rows.map((r) => [r.section, r.field, r.after])).toEqual([
      ["Mode", "Device rule › Action", "Read-only"],
      ["Scope", "Device rule › Device group", "g1"],
    ]);
  });
});
