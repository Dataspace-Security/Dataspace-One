/**
 * Device-control rules: USB storage and printers, matched by kind of device,
 * vendor and product id, or one device's serial, and allowed, made
 * read-only, blocked, or allowed to take writes only when encrypted.
 *
 * A rule is an ordinary policy whose document carries `device_control`; the
 * server compiles the match and action from it on every save
 * (internal/policy/devicecontrol.go), so this form only ever sends the rule.
 * Rules are ordered among themselves and the first one that matches a device
 * decides for it -- which is how "block every stick except the ones IT
 * issued" works when the rest of the product is strictest-wins.
 *
 * The form logic lives here, apart from the page, so it is tested on its own.
 */
import {
  request,
  type EventRow,
  type PolicyInput,
  type PolicyStage,
} from "./api";
import {
  ENFORCEMENT,
  OSES,
  outcome,
  type OS,
  type Outcome,
} from "./enforcement";

export type DeviceMatchKind = "any_removable" | "class" | "vid_pid" | "serial";
export type DeviceClass = "mass_storage" | "printer" | "phone" | "bluetooth";
export type DeviceAction = "allow" | "read_only" | "block" | "encrypted_only";

/** policy.DeviceRule as the server stores it. */
export interface DeviceRule {
  match: {
    kind: DeviceMatchKind;
    class?: DeviceClass;
    vid?: string;
    pid?: string;
    serial?: string;
  };
  action: DeviceAction;
  device_group?: string;
  message?: string;
}

/** One row of GET /api/v1/device-control/rules. */
export interface DeviceControlRule {
  policy_id: string;
  name: string;
  enabled: boolean;
  stage: PolicyStage;
  eval_order: number;
  version: number;
  rule: DeviceRule;
  updated_at: string;
}

export const deviceControlApi = {
  rules: () =>
    request<{ rules: DeviceControlRule[] | null }>(
      "/api/v1/device-control/rules",
    ).then((r) => r.rules ?? []),
  /** Sets the evaluation order, first to last. Admin only. */
  reorder: (policyIds: string[]) =>
    request<{ policy_ids: string[] }>("/api/v1/device-control/order", {
      method: "POST",
      body: JSON.stringify({ policy_ids: policyIds }),
    }),
};

/* --- Vocabulary -------------------------------------------------------------- */

export const ACTION_LABELS: Record<DeviceAction, string> = {
  allow: "Allow",
  read_only: "Read-only",
  block: "Block",
  encrypted_only: "Allow encrypted only",
};

export const ACTION_HINTS: Record<DeviceAction, string> = {
  allow:
    "The device can be used, and no later device rule applies to it. Rules about sensitive data still do.",
  read_only: "Files on the device can be opened; nothing can be copied to it.",
  block: "The device cannot be used at all, reading included.",
  encrypted_only:
    "Writes are allowed only to a BitLocker To Go, LUKS or encrypted APFS volume. A drive whose encryption cannot be confirmed counts as not encrypted.",
};

export interface ClassOption {
  value: DeviceClass;
  label: string;
  /** False: no agent sees this class yet, and the server refuses it. */
  available: boolean;
  note: string;
}

export const CLASSES: readonly ClassOption[] = [
  {
    value: "mass_storage",
    label: "USB storage",
    available: true,
    note: "Sticks and external disks: today the same as any removable storage.",
  },
  {
    value: "printer",
    label: "Printers",
    available: true,
    note: "Printing. Allow or Block only.",
  },
  {
    value: "phone",
    label: "Phones and cameras (MTP)",
    available: false,
    note: "Not seen by the agent yet: a phone does not mount as a drive.",
  },
  {
    value: "bluetooth",
    label: "Bluetooth",
    available: false,
    note: "Not seen by the agent yet.",
  },
];

/* --- The form ---------------------------------------------------------------- */

export interface DeviceRuleForm {
  name: string;
  kind: DeviceMatchKind;
  cls: DeviceClass;
  vid: string;
  pid: string;
  serial: string;
  action: DeviceAction;
  /** "" for every device. */
  group: string;
  message: string;
}

export function emptyForm(): DeviceRuleForm {
  return {
    name: "",
    kind: "any_removable",
    cls: "mass_storage",
    vid: "",
    pid: "",
    serial: "",
    action: "read_only",
    group: "",
    message: "",
  };
}

export function formFromRule(name: string, r: DeviceRule): DeviceRuleForm {
  return {
    ...emptyForm(),
    name,
    kind: r.match.kind,
    cls: r.match.class ?? "mass_storage",
    vid: r.match.vid ?? "",
    pid: r.match.pid ?? "",
    serial: r.match.serial ?? "",
    action: r.action,
    group: r.device_group ?? "",
    message: r.message ?? "",
  };
}

/** Four hex digits, lowercase, without "0x"; "" when it is not one. Mirrors
 *  policy.NormaliseUSBID. */
export function normaliseUSBID(s: string): string {
  const v = s.trim().toLowerCase().replace(/^0x/, "");
  return /^[0-9a-f]{4}$/.test(v) ? v : "";
}

export type FormErrors = Partial<
  Record<
    "name" | "vid" | "pid" | "serial" | "cls" | "action" | "message",
    string
  >
>;

/** The checks the server makes, so the form says so before saving. */
export function validateForm(f: DeviceRuleForm): FormErrors {
  const e: FormErrors = {};
  if (!f.name.trim()) e.name = "Give the rule a name.";
  else if (f.name.length > 200) e.name = "At most 200 characters.";
  if (f.kind === "class") {
    const c = CLASSES.find((x) => x.value === f.cls);
    if (!c || !c.available) e.cls = c?.note ?? "Choose a class.";
    else if (
      f.cls === "printer" &&
      (f.action === "read_only" || f.action === "encrypted_only")
    )
      e.action = "A printer can only be allowed or blocked.";
  }
  if (f.kind === "vid_pid") {
    if (!normaliseUSBID(f.vid)) e.vid = "Four hex digits, like 0781.";
    if (f.pid.trim() && !normaliseUSBID(f.pid))
      e.pid = "Four hex digits, like 5583, or empty for every product.";
  }
  if (f.kind === "serial") {
    const s = f.serial;
    if (!s.trim()) e.serial = "Enter the device's serial.";
    else if (s.trim() !== s) e.serial = "No leading or trailing spaces.";
    else if (s.length > 128) e.serial = "At most 128 characters.";
    else if (s.includes("&"))
      e.serial =
        "That is a Windows port id, not a serial: the device reports none. Match it by vendor and product instead.";
  }
  if (f.message.length > 300) e.message = "At most 300 characters.";
  return e;
}

export function toRule(f: DeviceRuleForm): DeviceRule {
  const match: DeviceRule["match"] = { kind: f.kind };
  if (f.kind === "class") match.class = f.cls;
  if (f.kind === "vid_pid") {
    match.vid = normaliseUSBID(f.vid);
    if (f.pid.trim()) match.pid = normaliseUSBID(f.pid);
  }
  if (f.kind === "serial") match.serial = f.serial;
  const rule: DeviceRule = { match, action: f.action };
  if (f.group) rule.device_group = f.group;
  if (f.message.trim()) rule.message = f.message.trim();
  return rule;
}

/**
 * The policy the form saves. The match and action here are placeholders the
 * server replaces with the compiled rule; they are sent because a policy
 * document always carries both.
 */
export function toPolicyInput(
  f: DeviceRuleForm,
  evalOrder: number,
  enabled: boolean,
): PolicyInput {
  const rule = toRule(f);
  return {
    name: f.name.trim(),
    severity: rule.action === "allow" ? "low" : "medium",
    eval_order: evalOrder,
    enabled,
    document: {
      match: { channel: [rule.match.class === "printer" ? "print" : "usb"] },
      action: { verdict: rule.action === "allow" ? "allow" : "block" },
      device_control: rule,
    },
  };
}

/* --- Reading a rule ---------------------------------------------------------- */

export function describeMatch(r: DeviceRule): string {
  let what: string;
  switch (r.match.kind) {
    case "any_removable":
      what = "Any removable storage";
      break;
    case "class":
      what =
        CLASSES.find((c) => c.value === r.match.class)?.label ??
        r.match.class ??
        "Class";
      break;
    case "vid_pid":
      what = r.match.pid
        ? `USB ${r.match.vid}:${r.match.pid}`
        : `USB vendor ${r.match.vid}, any product`;
      break;
    case "serial":
      what = `Serial ${r.match.serial}`;
      break;
  }
  return what;
}

export function describeScope(
  r: DeviceRule,
  groupName?: (id: string) => string | undefined,
): string {
  if (!r.device_group) return "All devices";
  return groupName?.(r.device_group) ?? "A device group";
}

/** How specific a match is: lower is more specific. New rules go in front of
 *  the first rule that is less specific, so "allow this serial" lands ahead
 *  of "block all USB" without anybody having to drag it there. */
export function specificity(r: DeviceRule): number {
  switch (r.match.kind) {
    case "serial":
      return 0;
    case "vid_pid":
      return r.match.pid ? 1 : 2;
    default:
      return 3;
  }
}

/** Where a new rule goes: the index to insert it at in the current order. */
export function insertionIndex(
  rules: readonly { rule: DeviceRule }[],
  added: DeviceRule,
): number {
  const s = specificity(added);
  const i = rules.findIndex((r) => specificity(r.rule) > s);
  return i === -1 ? rules.length : i;
}

/** The order with `id` moved one place up (-1) or down (+1). */
export function moveRule(
  ids: readonly string[],
  id: string,
  by: -1 | 1,
): string[] {
  const out = [...ids];
  const i = out.indexOf(id);
  const j = i + by;
  if (i < 0 || j < 0 || j >= out.length) return out;
  const moved = out[i]!;
  out[i] = out[j]!;
  out[j] = moved;
  return out;
}

/** Rules a later rule never reaches for some devices: an earlier enforcing
 *  rule that matches every device the later one does. Shown as a warning, so
 *  "block all" placed above "allow this stick" does not look like it works. */
export function shadowedBy(
  rules: readonly DeviceControlRule[],
  index: number,
): DeviceControlRule | undefined {
  const later = rules[index];
  if (!later) return undefined;
  for (let i = 0; i < index; i++) {
    const r = rules[i];
    if (!r || !r.enabled || r.stage !== "enforce") continue;
    if (covers(r.rule, later.rule)) return r;
  }
  return undefined;
}

function covers(a: DeviceRule, b: DeviceRule): boolean {
  if (a.device_group && a.device_group !== b.device_group) return false;
  const printerA = a.match.kind === "class" && a.match.class === "printer";
  const printerB = b.match.kind === "class" && b.match.class === "printer";
  if (printerA || printerB) return printerA && printerB;
  if (
    a.match.kind === "any_removable" ||
    (a.match.kind === "class" && a.match.class === "mass_storage")
  )
    return true;
  if (a.match.kind === "vid_pid" && b.match.kind === "vid_pid")
    return (
      a.match.vid === b.match.vid &&
      (!a.match.pid || a.match.pid === b.match.pid)
    );
  if (a.match.kind === "serial" && b.match.kind === "serial")
    return (
      (a.match.serial ?? "").toLowerCase() ===
      (b.match.serial ?? "").toLowerCase()
    );
  return false;
}

/* --- Where a rule is carried out --------------------------------------------- */

export interface Enforced {
  outcome: Outcome;
  /** "Linux ✓", "Windows: records only until the driver ships", ... */
  text: string;
}

const OS_NAMES: Record<OS, string> = {
  windows: "Windows",
  macos: "macOS",
  linux: "Linux",
};

/**
 * What a rule comes to on each system, read from the same table as the
 * page's per-OS grid (lib/enforcement.ts) so the two cannot disagree.
 */
export function enforcedOn(r: DeviceRule): Record<OS, Enforced> {
  const printer = r.match.kind === "class" && r.match.class === "printer";
  const row = ENFORCEMENT.find(
    (e) => e.channel === (printer ? "print" : "usb"),
  )!;
  const verdict = r.action === "allow" ? "allow" : "block";
  const out = {} as Record<OS, Enforced>;
  for (const os of OSES) {
    const o = outcome(row[os], verdict);
    let text: string;
    if (o === "none") text = `${OS_NAMES[os]}: not yet`;
    else if (o === "recorded")
      text =
        os === "windows"
          ? "Windows: records only until the driver ships"
          : `${OS_NAMES[os]}: records only`;
    else text = `${OS_NAMES[os]} ✓`;
    out[os] = { outcome: o, text };
  }
  return out;
}

/* --- "Allow this device" from an event --------------------------------------- */

/**
 * The serial an event's device can be allowed by, or undefined. Only a USB
 * storage event with a device serial: a path, a host or a Windows port id is
 * not one, and an event with no serial can only be allowed by vendor and
 * product.
 */
export function allowableSerial(e: EventRow): string | undefined {
  if (e.channel !== "usb" || e.destination_kind !== "removable")
    return undefined;
  const s = (e.destination_detail ?? "").trim();
  if (!s || s.length > 128 || /[&/\\:]/.test(s)) return undefined;
  return s;
}

/** The Device control link that opens a prefilled Allow rule for the event's
 *  device, or undefined when it has no serial to allow. */
export function allowSerialHref(e: EventRow): string | undefined {
  const serial = allowableSerial(e);
  if (!serial) return undefined;
  const q = new URLSearchParams({ allow_serial: serial });
  if (e.destination_vid) q.set("vid", e.destination_vid);
  if (e.destination_pid) q.set("pid", e.destination_pid);
  return `/device-control?${q.toString()}`;
}

/** The form a link from allowSerialHref opens, or undefined for any other
 *  query string. */
export function formFromQuery(search: string): DeviceRuleForm | undefined {
  const q = new URLSearchParams(search);
  const serial = q.get("allow_serial")?.trim();
  if (!serial) return undefined;
  const vid = normaliseUSBID(q.get("vid") ?? "");
  const pid = normaliseUSBID(q.get("pid") ?? "");
  const model = vid ? (pid ? ` (${vid}:${pid})` : ` (${vid})`) : "";
  return {
    ...emptyForm(),
    name: `Allow device ${serial}${model}`.slice(0, 200),
    kind: "serial",
    serial,
    action: "allow",
  };
}
