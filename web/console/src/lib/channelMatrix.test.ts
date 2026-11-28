import { describe, expect, it } from "vitest";
import type { PolicyDocument } from "./api";
import {
  channelMatrix,
  hasTrustedDestinations,
  matrixPolicies,
  settingOf,
  type MatrixPolicy,
} from "./channelMatrix";

const doc = (match: unknown, verdict: string): PolicyDocument =>
  ({ match, action: { verdict } }) as unknown as PolicyDocument;

const usbAadhaar = (verdict: string) =>
  doc(
    { all: [{ channel: ["usb"] }, { data: { detector: "aadhaar" } }] },
    verdict,
  );

function policy(over: Partial<MatrixPolicy>): MatrixPolicy {
  return {
    id: "p1",
    name: "P",
    enabled: true,
    stage: "enforce",
    document: usbAadhaar("block"),
    ...over,
  };
}

const row = (rows: ReturnType<typeof channelMatrix>, channel: string) =>
  rows.find((r) => r.channel === channel)!;

describe("settingOf", () => {
  it("puts an enforcing policy in its verdict's column", () => {
    expect(settingOf(usbAadhaar("block"), "enforce")).toBe("block");
    expect(settingOf(usbAadhaar("quarantine"), "enforce")).toBe("block");
    expect(settingOf(usbAadhaar("justify"), "enforce")).toBe("justify");
    expect(settingOf(usbAadhaar("approve"), "enforce")).toBe("justify");
    expect(settingOf(usbAadhaar("warn"), "enforce")).toBe("warn");
    expect(settingOf(usbAadhaar("log"), "enforce")).toBe("record");
    expect(settingOf(usbAadhaar("allow"), "enforce")).toBe("record");
  });

  it("reads a policy at its stage: a trial records, Notify warns", () => {
    expect(settingOf(usbAadhaar("block"), "simulate")).toBe("record");
    expect(settingOf(usbAadhaar("block"), "notify")).toBe("warn");
  });

  it("puts a rule that leaves trusted destinations alone under Allow trusted", () => {
    const d = doc(
      {
        all: [
          { channel: ["browser_upload"] },
          { not: { destination: { domains: ["*.acme.in"] } } },
        ],
      },
      "block",
    );
    expect(hasTrustedDestinations(d.match)).toBe(true);
    expect(settingOf(d, "enforce")).toBe("trusted");
    // A denylist is not a trusted list.
    expect(
      hasTrustedDestinations({ destination: { domains: ["dropbox.com"] } }),
    ).toBe(false);
  });
});

describe("channelMatrix", () => {
  it("counts enabled policies on the channels they name", () => {
    const rows = channelMatrix([
      policy({ id: "a", name: "A" }),
      policy({ id: "b", name: "B", document: usbAadhaar("warn") }),
      policy({ id: "c", name: "C", enabled: false }),
    ]);
    const usb = row(rows, "usb");
    expect(usb.cells.block.map((e) => e.name)).toEqual(["A"]);
    expect(usb.cells.warn.map((e) => e.name)).toEqual(["B"]);
    expect(usb.strongest).toBe("block");
    expect(row(rows, "print").strongest).toBeUndefined();
  });

  it("puts a rule that names no channel in every row, marked", () => {
    const rows = channelMatrix([
      policy({ document: doc({ data: { detector: "pan" } }, "justify") }),
    ]);
    for (const r of rows) {
      expect(r.cells.justify).toHaveLength(1);
      expect(r.cells.justify[0]!.anyChannel).toBe(true);
    }
  });

  it("keeps a trial's intended verdict for the drill-down", () => {
    const rows = channelMatrix([policy({ stage: "simulate" })]);
    const entry = row(rows, "usb").cells.record[0]!;
    expect(entry).toMatchObject({ stage: "simulate", verdict: "block" });
  });

  it("follows any-groups and leaves out channels a rule cannot reach", () => {
    const rows = channelMatrix([
      policy({
        document: doc(
          { any: [{ channel: ["print"] }, { channel: ["clipboard"] }] },
          "block",
        ),
      }),
    ]);
    expect(row(rows, "print").cells.block).toHaveLength(1);
    expect(row(rows, "clipboard").cells.block).toHaveLength(1);
    expect(row(rows, "usb").cells.block).toHaveLength(0);
  });
});

describe("matrixPolicies", () => {
  it("joins the export to the list by name and reads the stage", () => {
    const out = matrixPolicies(
      [
        {
          name: "A",
          enabled: true,
          stage: "simulate",
          document: usbAadhaar("block"),
        },
        { name: "B", enabled: false, document: usbAadhaar("warn") },
        { name: "broken" },
      ],
      [{ ID: "id-a", Name: "A" }],
    );
    expect(out).toHaveLength(2);
    expect(out[0]).toMatchObject({
      id: "id-a",
      stage: "simulate",
      enabled: true,
    });
    expect(out[1]).toMatchObject({
      id: undefined,
      stage: "enforce",
      enabled: false,
    });
  });
});
