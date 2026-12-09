import { describe, expect, it } from "vitest";
import type { EventRow } from "./api";
import {
  EXPIRY_CHOICES,
  allowLinkHint,
  allowSerialHref,
  allowableSerial,
  canExpire,
  describeExpiry,
  prefillFromQuery,
  stageNote,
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
  withAction,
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
      validateForm(form({ kind: "class", cls: "bluetooth", action: "block" })),
    ).toEqual({});
    expect(
      validateForm(
        form({ kind: "class", cls: "bluetooth", action: "read_only" }),
      ).action,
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
    expect(on.windows.outcome).toBe("enforced");
    expect(on.macos.outcome).toBe("enforced");
    expect(on.linux.outcome).toBe("enforced");
  });
});

describe("Allow this USB device from an event", () => {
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

describe("expiry", () => {
  const now = new Date("2026-11-26T10:00:00Z");
  const serial = {
    serial: "S1",
    kind: "serial" as const,
    action: "allow" as const,
  };

  it("offers No expiry and 1, 7 and 30 days", () => {
    expect(EXPIRY_CHOICES.map((c) => c.label)).toEqual([
      "No expiry",
      "1 day",
      "7 days",
      "30 days",
    ]);
    expect(emptyForm().expiry).toBe("none");
  });

  it("counts the end date from when the rule is saved", () => {
    expect(
      toRule(form({ ...serial, expiry: "none" }), now).expires_at,
    ).toBeUndefined();
    expect(toRule(form({ ...serial, expiry: "1d" }), now).expires_at).toBe(
      "2026-11-27T10:00:00.000Z",
    );
    expect(toRule(form({ ...serial, expiry: "7d" }), now).expires_at).toBe(
      "2026-12-03T10:00:00.000Z",
    );
    expect(toRule(form({ ...serial, expiry: "30d" }), now).expires_at).toBe(
      "2026-12-26T10:00:00.000Z",
    );
    const doc = toPolicyInput(form({ ...serial, expiry: "1d" }), 10, true, now)
      .document as { device_control: DeviceRule };
    expect(doc.device_control.expires_at).toBe("2026-11-27T10:00:00.000Z");
  });

  it("keeps an edited rule's own end date unless another is picked", () => {
    const r: DeviceRule = {
      match: { kind: "serial", serial: "S1" },
      action: "allow",
      expires_at: "2026-12-01T00:00:00Z",
    };
    const f = formFromRule("x", r);
    expect(f.expiry).toBe("keep");
    expect(toRule(f, now).expires_at).toBe("2026-12-01T00:00:00Z");
    expect(toRule({ ...f, expiry: "none" }, now).expires_at).toBeUndefined();
  });

  it("clears the expiry when the action leaves Allow", () => {
    const f = form({ ...serial, expiry: "7d" });
    const blocked = withAction(f, "block");
    expect(blocked.action).toBe("block");
    expect(blocked.expiry).toBe("none");
    expect(withAction(blocked, "allow").expiry).toBe("none");
    expect(withAction(f, "allow").expiry).toBe("7d");
    const kept = formFromRule("x", {
      match: { kind: "serial", serial: "S1" },
      action: "allow",
      expires_at: "2026-12-01T00:00:00Z",
    });
    const ro = withAction(kept, "read_only");
    expect(ro.expiry).toBe("none");
    expect(ro.expiresAt).toBe("");
    expect(toRule(ro, now).expires_at).toBeUndefined();
  });

  it("sends an end date only for an Allow", () => {
    expect(canExpire("allow")).toBe(true);
    for (const action of ["block", "read_only", "encrypted_only"] as const) {
      expect(canExpire(action)).toBe(false);
      expect(
        toRule(form({ ...serial, action, expiry: "7d" }), now).expires_at,
      ).toBeUndefined();
      const kept = formFromRule("x", {
        match: { kind: "serial", serial: "S1" },
        action,
        expires_at: "2026-12-01T00:00:00Z",
      });
      expect(toRule(kept, now).expires_at).toBeUndefined();
    }
  });

  it("says when a rule expires or has expired", () => {
    const r: DeviceRule = { match: { kind: "any_removable" }, action: "allow" };
    expect(describeExpiry(r, now)).toBe("");
    expect(
      describeExpiry({ ...r, expires_at: "2026-12-01T00:00:00Z" }, now),
    ).toMatch(/^Expires /);
    expect(
      describeExpiry({ ...r, expires_at: "2026-11-01T00:00:00Z" }, now),
    ).toMatch(/^Expired .*: devices no longer apply it$/);
  });

  it("an expired enforcing rule shadows nothing", () => {
    const all: DeviceRule = {
      match: { kind: "any_removable" },
      action: "allow",
    };
    const one: DeviceRule = {
      match: { kind: "serial", serial: "S1" },
      action: "block",
    };
    const rules = [
      listed("a", { ...all, expires_at: "2026-11-01T00:00:00Z" }),
      listed("b", one),
    ];
    expect(shadowedBy(rules, 1, now)).toBeUndefined();
    rules[0] = listed("a", { ...all, expires_at: "2026-12-01T00:00:00Z" });
    expect(shadowedBy(rules, 1, now)?.policy_id).toBe("a");
  });
});

describe("Allow this USB device: scope and stage", () => {
  const G = "11111111-1111-4111-8111-111111111111";
  const block = listed(
    "block-1",
    { match: { kind: "any_removable" }, action: "block" },
    { stage: "notify" },
  );

  it("links with the computer's group and the deciding policy", () => {
    const href = allowSerialHref(
      event({ device_group_id: G, policy_id: "block-1" }),
    )!;
    const q = new URLSearchParams(href.slice(href.indexOf("?")));
    expect(q.get("group")).toBe(G);
    expect(q.get("policy")).toBe("block-1");
  });

  it("scopes to the group and starts in the deciding rule's stage", () => {
    const p = prefillFromQuery(
      `?allow_serial=S1&group=${G}&policy=block-1`,
      [block],
      [G],
    )!;
    expect(p.form.group).toBe(G);
    expect(p.groupFromDevice).toBe(true);
    expect(p.form.stage).toBe("notify");
    expect(p.stageFrom?.policy_id).toBe("block-1");
    expect(p.form.name).toBe("Allow USB device S1");
  });

  it("falls back to all devices and Simulate", () => {
    const p = prefillFromQuery(
      `?allow_serial=S1&group=${G}&policy=content-9`,
      [block],
      [],
    )!;
    expect(p.form.group).toBe("");
    expect(p.groupFromDevice).toBe(false);
    expect(p.form.stage).toBe("simulate");
    expect(p.stageFrom).toBeUndefined();
  });

  it("the link's tooltip says where the scope starts", () => {
    expect(allowLinkHint(event({ device_group_id: G }))).toContain(
      "scoped to this computer's device group",
    );
    expect(allowLinkHint(event({}))).toContain(
      "as this computer is in no device group",
    );
  });

  it("says what a stage short of Enforce does", () => {
    expect(stageNote("enforce")).toBe("");
    expect(stageNote("simulate")).toContain("exempts no device");
    expect(stageNote("notify")).toContain("warns the person");
  });
});

describe("the mockup's summaries", () => {
  it("drops a passed end date from a duplicate, and keeps one still ahead", async () => {
    const { duplicateForm } = await import("./deviceControl");
    const now = new Date("2026-11-28T00:00:00Z");
    const rule = {
      match: { kind: "serial" as const, serial: "S1" },
      action: "allow" as const,
    };
    const past = duplicateForm(
      "Stick",
      { ...rule, expires_at: "2026-11-01T00:00:00Z" },
      "simulate",
      now,
    );
    expect(past).toMatchObject({
      name: "Stick (copy)",
      expiry: "none",
      expiresAt: "",
      stage: "simulate",
    });
    const ahead = duplicateForm(
      "Stick",
      { ...rule, expires_at: "2026-12-31T00:00:00Z" },
      "enforce",
      now,
    );
    expect(ahead).toMatchObject({
      expiry: "keep",
      expiresAt: "2026-12-31T00:00:00Z",
      stage: "enforce",
    });
  });

  it("reads OS families and writes an end date the mockup's way", async () => {
    const { osFamily, expiryDate } = await import("./deviceControl");
    expect(osFamily("Windows")).toBe("windows");
    expect(osFamily("darwin")).toBe("macos");
    expect(osFamily("linux")).toBe("linux");
    expect(osFamily("plan9")).toBeUndefined();
    const now = new Date("2026-11-28T00:00:00Z");
    expect(expiryDate("2026-12-31T12:00:00Z", now)).toBe("31 Dec 2026");
    expect(expiryDate("2026-11-01T12:00:00Z", now)).toBe("Expired 1 Nov 2026");
    expect(expiryDate(undefined, now)).toBe("");
  });
});

describe("seen in the fleet", () => {
  it("reads status, model and outcome from a seen row", async () => {
    const { seenStatus, seenModel, seenOutcome } =
      await import("./deviceControl");
    const row = {
      vid: "0781",
      pid: "5583",
      serial: "S1",
      device_id: "d1",
      hostname: "ACME-BLR-008",
      events_7d: 8,
      blocked_7d: 0,
      would_block_7d: 6,
      copies_7d: 6,
    };
    // No device rule restricts it: allowed and recorded, never "not
    // allowed" for want of an allow-list entry (D-1).
    expect(seenStatus(row)).toBe("recorded");
    expect(seenStatus({ ...row, serial: "" })).toBe("recorded");
    expect(seenStatus({ ...row, allowed_rule_id: "p" })).toBe(
      "allowed_pending",
    );
    expect(
      seenStatus({ ...row, allowed_rule_id: "p", allowed_enforcing: true }),
    ).toBe("allowed");
    // With rules: an enforcing restricting rule decides; a simulated one is
    // what it would be held to, below an allow-list entry.
    const blocked = {
      ...row,
      restricted_rule_id: "b",
      restricted_action: "block" as const,
      restricted_enforcing: true,
    };
    expect(seenStatus(blocked)).toBe("restricted");
    expect(seenStatus({ ...blocked, allowed_rule_id: "p" })).toBe("restricted");
    expect(seenStatus({ ...blocked, restricted_enforcing: false })).toBe(
      "would_restrict",
    );
    expect(
      seenStatus({
        ...blocked,
        restricted_enforcing: false,
        allowed_rule_id: "p",
        allowed_enforcing: true,
      }),
    ).toBe("allowed");
    expect(seenModel(row)).toBe("USB 0781:5583");
    expect(seenModel({ ...row, vid: undefined })).toBe("USB device");
    expect(seenOutcome(row)).toEqual({
      label: "Would block ×6",
      tone: "danger",
    });
    expect(
      seenOutcome({ ...row, would_block_7d: 0, copies_7d: 0, events_7d: 2 }),
    ).toEqual({ label: "Recorded ×2", tone: "neutral" });
  });

  it("allows a seen device on its computer, in the stage of the rule that restricts it", async () => {
    const { allowFormFromSeen, toRule } = await import("./deviceControl");
    const row = {
      vid: "0781",
      pid: "5583",
      serial: "S1",
      device_id: "d1",
      hostname: "h",
      user_ref: "ravi.k",
      events_7d: 1,
      blocked_7d: 0,
      would_block_7d: 1,
      copies_7d: 1,
    };
    const rules = [
      {
        policy_id: "b",
        name: "Block USB",
        enabled: true,
        stage: "enforce" as const,
        eval_order: 1000,
        version: 1,
        rule: {
          match: { kind: "any_removable" as const },
          action: "block" as const,
        },
        updated_at: "",
      },
    ];
    const f = allowFormFromSeen(row, rules);
    expect(f.stage).toBe("enforce");
    expect(toRule(f)).toEqual({
      match: { kind: "serial", serial: "S1" },
      action: "allow",
      device: "d1",
    });
    expect(toRule({ ...f, scope: "user" }).user).toBe("ravi.k");
    const bare = allowFormFromSeen(
      { ...row, serial: "", user_pseudonym: true },
      [],
    );
    expect(bare.kind).toBe("vid_pid");
    expect(bare.user).toBe("");
    expect(bare.stage).toBe("simulate");
  });

  it("writes an expiry as a date, not a timestamp", async () => {
    const { describeExpiryAt } = await import("./deviceControl");
    expect(
      describeExpiryAt(
        "2026-12-08T07:44:03Z",
        new Date("2026-11-27T00:00:00Z"),
      ),
    ).toBe("Expires 8 Dec 2026");
  });
});
