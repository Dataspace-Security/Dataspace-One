import { describe, expect, it } from "vitest";
import type { EventRow } from "./api";
import {
  allowSerialHref,
  allowableSerial,
  describeMatch,
  emptyForm,
  enforcedOn,
  formFromQuery,
  formFromRule,
  insertionIndex,
  moveRule,
  normaliseUSBID,
  shadowedBy,
  toPolicyInput,
  toRule,
  validateForm,
  type DeviceControlRule,
  type DeviceRule,
  type DeviceRuleForm,
} from "./deviceControl";

const form = (patch: Partial<DeviceRuleForm>): DeviceRuleForm => ({
  ...emptyForm(),
  name: "Rule",
  ...patch,
});

const listed = (
  id: string,
  rule: DeviceRule,
  patch: Partial<DeviceControlRule> = {},
): DeviceControlRule => ({
  policy_id: id,
  name: id,
  enabled: true,
  stage: "enforce",
  eval_order: 0,
  version: 1,
  rule,
  updated_at: "",
  ...patch,
});

const event = (patch: Partial<EventRow>): EventRow =>
  ({
    id: "e1",
    event_id: "e1",
    device_id: "d1",
    occurred_at: "",
    received_at: "",
    channel: "usb",
    operation: "file_copy",
    matches: {},
    verdict: "log",
    enforced: false,
    risk_score: 0,
    destination_kind: "removable",
    destination_detail: "4C530001120207115172",
    destination_vid: "0781",
    destination_pid: "5583",
    ...patch,
  }) as EventRow;

describe("validateForm", () => {
  it("accepts the default read-only rule on any removable storage", () => {
    expect(validateForm(form({}))).toEqual({});
  });

  it("needs a name", () => {
    expect(validateForm(form({ name: "  " })).name).toBeTruthy();
  });

  it("checks vendor and product ids the way the server does", () => {
    expect(
      validateForm(form({ kind: "vid_pid", vid: "SanDisk" })).vid,
    ).toBeTruthy();
    expect(validateForm(form({ kind: "vid_pid", vid: "0x0781" }))).toEqual({});
    expect(
      validateForm(form({ kind: "vid_pid", vid: "0781", pid: "55" })).pid,
    ).toBeTruthy();
  });

  it("refuses classes no agent sees, and read-only on a printer", () => {
    expect(validateForm(form({ kind: "class", cls: "phone" })).cls).toMatch(
      /not seen/i,
    );
    expect(
      validateForm(form({ kind: "class", cls: "bluetooth" })).cls,
    ).toBeTruthy();
    expect(
      validateForm(form({ kind: "class", cls: "printer", action: "read_only" }))
        .action,
    ).toBeTruthy();
    expect(
      validateForm(form({ kind: "class", cls: "printer", action: "block" })),
    ).toEqual({});
  });

  it("refuses a Windows port id as a serial", () => {
    expect(
      validateForm(form({ kind: "serial", serial: "6&2C5B1E&0" })).serial,
    ).toMatch(/port/);
    expect(
      validateForm(form({ kind: "serial", serial: " S1" })).serial,
    ).toBeTruthy();
    expect(validateForm(form({ kind: "serial", serial: "S1" }))).toEqual({});
  });
});

describe("toRule and toPolicyInput", () => {
  it("sends only what the match kind uses, normalised", () => {
    expect(
      toRule(
        form({
          kind: "vid_pid",
          vid: "0x0781",
          pid: "55A3",
          serial: "left over",
        }),
      ),
    ).toEqual({
      match: { kind: "vid_pid", vid: "0781", pid: "55a3" },
      action: "read_only",
    });
    expect(
      toRule(form({ kind: "vid_pid", vid: "0781", pid: "" })).match,
    ).toEqual({
      kind: "vid_pid",
      vid: "0781",
    });
  });

  it("carries the device group and message when set", () => {
    const r = toRule(form({ group: "g-1", message: "  Ask IT  " }));
    expect(r.device_group).toBe("g-1");
    expect(r.message).toBe("Ask IT");
  });

  it("builds a policy whose document carries the rule", () => {
    const p = toPolicyInput(
      form({ kind: "serial", serial: "S1", action: "allow" }),
      1000,
      false,
    );
    expect(p.document.device_control).toEqual({
      match: { kind: "serial", serial: "S1" },
      action: "allow",
    });
    expect(p.enabled).toBe(false);
    expect(p.eval_order).toBe(1000);
    expect(p.severity).toBe("low");
  });

  it("round-trips through formFromRule", () => {
    const f = form({
      kind: "vid_pid",
      vid: "0781",
      pid: "5583",
      action: "encrypted_only",
    });
    expect(toRule(formFromRule("Rule", toRule(f)))).toEqual(toRule(f));
  });
});

describe("order", () => {
  const blockAll = listed("block", {
    match: { kind: "any_removable" },
    action: "block",
  });
  const vendor = listed("vendor", {
    match: { kind: "vid_pid", vid: "0781" },
    action: "read_only",
  });

  it("puts a new serial rule ahead of broader ones", () => {
    const serial: DeviceRule = {
      match: { kind: "serial", serial: "S1" },
      action: "allow",
    };
    expect(insertionIndex([vendor, blockAll], serial)).toBe(0);
  });

  it("puts a vendor rule after serials and before any-removable", () => {
    const rules = [
      listed("s", { match: { kind: "serial", serial: "S" }, action: "allow" }),
      blockAll,
    ];
    expect(
      insertionIndex(rules, {
        match: { kind: "vid_pid", vid: "0781", pid: "5583" },
        action: "allow",
      }),
    ).toBe(1);
  });

  it("appends a broad rule at the end", () => {
    expect(
      insertionIndex([vendor], {
        match: { kind: "any_removable" },
        action: "block",
      }),
    ).toBe(1);
  });

  it("moves a rule one place and stops at the ends", () => {
    expect(moveRule(["a", "b", "c"], "b", -1)).toEqual(["b", "a", "c"]);
    expect(moveRule(["a", "b", "c"], "c", 1)).toEqual(["a", "b", "c"]);
    expect(moveRule(["a", "b", "c"], "x", 1)).toEqual(["a", "b", "c"]);
  });

  it("warns when an earlier enforcing rule covers a later one", () => {
    const allowStick = listed("allow", {
      match: { kind: "serial", serial: "S1" },
      action: "allow",
    });
    expect(shadowedBy([blockAll, allowStick], 1)?.policy_id).toBe("block");
    expect(shadowedBy([allowStick, blockAll], 1)).toBeUndefined();
    // A rule still in simulate decides nothing yet, so it shadows nothing.
    expect(
      shadowedBy([{ ...blockAll, stage: "simulate" }, allowStick], 1),
    ).toBeUndefined();
    // A group-scoped rule does not cover all devices.
    expect(
      shadowedBy(
        [
          { ...blockAll, rule: { ...blockAll.rule, device_group: "g" } },
          allowStick,
        ],
        1,
      ),
    ).toBeUndefined();
  });
});

describe("enforcedOn", () => {
  it("says Linux blocks USB rules and Windows records until the driver", () => {
    const on = enforcedOn({
      match: { kind: "any_removable" },
      action: "read_only",
    });
    expect(on.linux).toEqual({ outcome: "enforced", text: "Linux ✓" });
    expect(on.windows.outcome).toBe("recorded");
    expect(on.windows.text).toMatch(/until the driver ships/);
    expect(on.macos).toEqual({ outcome: "none", text: "macOS: not yet" });
  });

  it("reads printers from the print row", () => {
    const on = enforcedOn({
      match: { kind: "class", class: "printer" },
      action: "block",
    });
    expect(on.windows.outcome).toBe("recorded");
    expect(on.linux.outcome).toBe("none");
  });
});

describe("Allow this device from an event", () => {
  it("links a USB event with a serial to a prefilled allow rule", () => {
    const href = allowSerialHref(event({}))!;
    expect(href.startsWith("/device-control?")).toBe(true);
    const f = formFromQuery(href.slice(href.indexOf("?")))!;
    expect(f.action).toBe("allow");
    expect(f.kind).toBe("serial");
    expect(f.serial).toBe("4C530001120207115172");
    expect(f.name).toContain("0781:5583");
    expect(validateForm(f)).toEqual({});
  });

  it("offers nothing for events without a device serial", () => {
    expect(allowableSerial(event({ destination_detail: "" }))).toBeUndefined();
    expect(
      allowableSerial(
        event({ channel: "browser_upload", destination_kind: "external" }),
      ),
    ).toBeUndefined();
    expect(
      allowableSerial(event({ destination_detail: "/Volumes/STICK" })),
    ).toBeUndefined();
    expect(
      allowableSerial(event({ destination_detail: "6&2C5B1E&0" })),
    ).toBeUndefined();
  });

  it("ignores an unrelated query string", () => {
    expect(formFromQuery("?tab=rules")).toBeUndefined();
  });

  it("escapes the serial in the link", () => {
    const href = allowSerialHref(event({ destination_detail: "AB CD+1" }))!;
    expect(formFromQuery(href.slice(href.indexOf("?")))!.serial).toBe(
      "AB CD+1",
    );
  });
});

describe("describeMatch", () => {
  it("reads like the list", () => {
    expect(
      describeMatch({ match: { kind: "any_removable" }, action: "block" }),
    ).toBe("Any removable storage");
    expect(
      describeMatch({
        match: { kind: "vid_pid", vid: "0781" },
        action: "block",
      }),
    ).toBe("USB vendor 0781, any product");
    expect(normaliseUSBID(" 0X0781 ")).toBe("0781");
  });
});
