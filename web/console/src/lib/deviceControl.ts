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
  /** One person: the signed-in user devices report, any case. At most one
   *  of device_group, user and device (policy.DeviceRule). */
  user?: string;
  /** One computer, by device id. */
  device?: string;
  message?: string;
  /** When the rule stops applying, RFC 3339; absent means never. Compiled
   *  into the rule's match, so each device stops applying it at that moment
   *  by its own clock -- never earlier than the last time the server gave it
   *  -- with no publish in between (policy.Condition.Before); a publish after
   *  it leaves the rule out. Only an Allow can carry one. */
  expires_at?: string;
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
    available: true,
    note: "Files sent over Bluetooth. Allow or Block only. Linux blocks the send; Windows and macOS record it.",
  },
];

/* --- Expiry ------------------------------------------------------------------- */

/** "keep" is an edited rule's own end date, left as it is. */
export type ExpiryChoice = "none" | "1d" | "7d" | "30d" | "keep";

const DAY_MS = 24 * 60 * 60 * 1000;

/** The end dates a rule can be given, counted from when it is saved. */
export const EXPIRY_CHOICES: readonly {
  value: Exclude<ExpiryChoice, "keep">;
  label: string;
  ms?: number;
}[] = [
  { value: "none", label: "No expiry" },
  { value: "1d", label: "1 day", ms: DAY_MS },
  { value: "7d", label: "7 days", ms: 7 * DAY_MS },
  { value: "30d", label: "30 days", ms: 30 * DAY_MS },
];

export const EXPIRY_HINT =
  "Counted from when you save the rule; at that moment each device stops applying it with no publish needed, by its own clock or the last time the server gave it if that is later, and an agent too old to read an expiry never applies the rule at all.";

/** Only an Allow can expire: an agent too old to read an expiry never
 *  applies a rule that carries one, which for anything but an Allow would
 *  mean it stops nothing there. The server refuses the rest
 *  (policy.DeviceRule.Validate). */
export function canExpire(action: DeviceAction): boolean {
  return action === "allow";
}

/** The form with a new action. Moving away from Allow clears the expiry
 *  chosen for it, so switching back does not quietly bring it back. */
export function withAction(
  f: DeviceRuleForm,
  action: DeviceAction,
): DeviceRuleForm {
  if (canExpire(action) || f.action === action) return { ...f, action };
  return {
    ...f,
    action,
    expiry: "none",
    expiresAt: canExpire(f.action) ? "" : f.expiresAt,
  };
}

/** The end date a form gives its rule, or undefined for none. */
export function expiresAt(f: DeviceRuleForm, now: Date): string | undefined {
  if (!canExpire(f.action)) return undefined;
  if (f.expiry === "keep") return f.expiresAt || undefined;
  const c = EXPIRY_CHOICES.find((x) => x.value === f.expiry);
  if (!c?.ms) return undefined;
  return new Date(now.getTime() + c.ms).toISOString();
}

/** Whether a rule's end date has passed. */
export function isExpired(r: DeviceRule, now: Date): boolean {
  if (!r.expires_at) return false;
  const t = new Date(r.expires_at).getTime();
  return !Number.isNaN(t) && t <= now.getTime();
}

/** "Expires <time>", "Expired <time>: devices no longer apply it", or "". */
export function describeExpiryAt(iso: string | undefined, now: Date): string {
  if (!iso) return "";
  // The date the way the allow-list writes it ("8 Dec 2026"), not a
  // locale timestamp.
  const when = shortDate(iso);
  const t = new Date(iso).getTime();
  return !Number.isNaN(t) && t <= now.getTime()
    ? `Expired ${when}: devices no longer apply it`
    : `Expires ${when}`;
}

export function describeExpiry(r: DeviceRule, now: Date): string {
  return describeExpiryAt(r.expires_at, now);
}

/** What a new rule does in its stage before it is moved on; "" in Enforce.
 *  An Allow exempts devices only while it enforces
 *  (internal/policy/devicecontrol.go, ApplyDeviceControlOrder). */
export function stageNote(stage: PolicyStage): string {
  switch (stage) {
    case "simulate":
      return " In Simulate it records what it would do and stops nothing, and an Allow exempts no device from the rules below it until it is in Enforce.";
    case "notify":
      return " In Notify it warns the person and stops nothing, and an Allow exempts no device from the rules below it until it is in Enforce.";
    default:
      return "";
  }
}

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
  /** Who or what the rule applies to; "all" and "group" read `group`. */
  scope: RuleScope;
  /** The person, when scope is "user". */
  user: string;
  /** The computer's device id, when scope is "device". */
  device: string;
  message: string;
  expiry: ExpiryChoice;
  /** The rule's own end date when expiry is "keep". */
  expiresAt: string;
  /** The stage a new rule is created in. An edit leaves the stage alone:
   *  it is changed from the list. */
  stage: PolicyStage;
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
    scope: "all",
    user: "",
    device: "",
    message: "",
    expiry: "none",
    expiresAt: "",
    stage: "simulate",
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
    scope: r.user
      ? "user"
      : r.device
        ? "device"
        : r.device_group
          ? "group"
          : "all",
    user: r.user ?? "",
    device: r.device ?? "",
    message: r.message ?? "",
    expiry: r.expires_at ? "keep" : "none",
    expiresAt: r.expires_at ?? "",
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
    | "name"
    | "vid"
    | "pid"
    | "serial"
    | "cls"
    | "action"
    | "message"
    | "user"
    | "device",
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
      (f.cls === "printer" || f.cls === "bluetooth") &&
      (f.action === "read_only" || f.action === "encrypted_only")
    )
      e.action =
        f.cls === "printer"
          ? "A printer can only be allowed or blocked."
          : "A Bluetooth transfer can only be allowed or blocked.";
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
  if (f.scope === "user") {
    if (!f.user.trim()) e.user = "Enter the person's user name.";
    else if (f.user.trim() !== f.user)
      e.user = "No leading or trailing spaces.";
    else if (f.user.length > 256) e.user = "At most 256 characters.";
  }
  if (f.scope === "device" && !f.device) e.device = "Choose the computer.";
  return e;
}

export function toRule(f: DeviceRuleForm, now: Date = new Date()): DeviceRule {
  const match: DeviceRule["match"] = { kind: f.kind };
  if (f.kind === "class") match.class = f.cls;
  if (f.kind === "vid_pid") {
    match.vid = normaliseUSBID(f.vid);
    if (f.pid.trim()) match.pid = normaliseUSBID(f.pid);
  }
  if (f.kind === "serial") match.serial = f.serial;
  const rule: DeviceRule = { match, action: f.action };
  if (f.scope === "user" && f.user) rule.user = f.user;
  else if (f.scope === "device" && f.device) rule.device = f.device;
  else if (f.scope !== "user" && f.scope !== "device" && f.group)
    rule.device_group = f.group;
  if (f.message.trim()) rule.message = f.message.trim();
  const until = expiresAt(f, now);
  if (until) rule.expires_at = until;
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
  now: Date = new Date(),
): PolicyInput {
  const rule = toRule(f, now);
  return {
    name: f.name.trim(),
    severity: rule.action === "allow" ? "low" : "medium",
    eval_order: evalOrder,
    enabled,
    document: {
      match: { channel: [ruleChannel(rule)] },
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
  deviceName?: (id: string) => string | undefined,
): string {
  if (r.user) return r.user;
  if (r.device) return deviceName?.(r.device) ?? "One computer";
  if (!r.device_group) return "All devices";
  return groupName?.(r.device_group) ?? "A device group";
}

/** Who or what a rule applies to. */
export type RuleScope = "all" | "group" | "user" | "device";

export function scopeKind(r: DeviceRule): RuleScope {
  if (r.user) return "user";
  if (r.device) return "device";
  return r.device_group ? "group" : "all";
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
  now: Date = new Date(),
): DeviceControlRule | undefined {
  const later = rules[index];
  if (!later) return undefined;
  for (let i = 0; i < index; i++) {
    const r = rules[i];
    if (!r || !r.enabled || r.stage !== "enforce") continue;
    // An expired rule is about no device any more, so it hides nothing.
    if (isExpired(r.rule, now)) continue;
    if (covers(r.rule, later.rule)) return r;
  }
  return undefined;
}

/** The channel a rule compiles to (policy.DeviceRule.Scope). */
export function ruleChannel(r: DeviceRule): "print" | "bluetooth" | "usb" {
  if (r.match.kind === "class" && r.match.class === "printer") return "print";
  if (r.match.kind === "class" && r.match.class === "bluetooth")
    return "bluetooth";
  return "usb";
}

function covers(a: DeviceRule, b: DeviceRule): boolean {
  if (a.device_group && a.device_group !== b.device_group) return false;
  if (a.device && a.device !== b.device) return false;
  if (a.user && (a.user ?? "").toLowerCase() !== (b.user ?? "").toLowerCase())
    return false;
  const chA = ruleChannel(a);
  const chB = ruleChannel(b);
  if (chA !== "usb" || chB !== "usb") return chA === chB;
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
  const channel = ruleChannel(r);
  const row = ENFORCEMENT.find((e) => e.channel === channel)!;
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

/* --- "Allow this USB device" from an event ----------------------------------- */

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
 *  USB device, or undefined when it has no serial to allow. It carries the
 *  group of the computer the event came from and the policy that decided the
 *  event, so the rule can start scoped to that group and in that policy's
 *  stage (prefillFromQuery). */
export function allowSerialHref(e: EventRow): string | undefined {
  const serial = allowableSerial(e);
  if (!serial) return undefined;
  const q = new URLSearchParams({ allow_serial: serial });
  if (e.destination_vid) q.set("vid", e.destination_vid);
  if (e.destination_pid) q.set("pid", e.destination_pid);
  if (e.device_group_id) q.set("group", e.device_group_id);
  if (e.policy_id) q.set("policy", e.policy_id);
  return `/device-control?${q.toString()}`;
}

/** The link's one-sentence tooltip, true to where the rule's scope will
 *  start. */
export function allowLinkHint(e: EventRow): string {
  const scope = e.device_group_id
    ? "scoped to this computer's device group"
    : "applying to all devices, as this computer is in no device group";
  return `Opens a new Allow rule for this USB stick's serial on Device control, ${scope}; nothing is saved until you add it.`;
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
    name: `Allow USB device ${serial}${model}`.slice(0, 200),
    kind: "serial",
    serial,
    action: "allow",
  };
}

/** A prefilled Allow rule, and where its scope and stage came from. */
export interface AllowPrefill {
  form: DeviceRuleForm;
  /** The group came from the event's computer. False: it is in no group
   *  (or one since deleted), so the rule applies to every device. */
  groupFromDevice: boolean;
  /** The device rule that decided the event, whose stage the new rule
   *  starts in; undefined when no device rule did, and it starts in
   *  Simulate. */
  stageFrom?: DeviceControlRule;
}

/**
 * The form an "Allow this USB device" link opens, once the page has the
 * rules and groups to read it against:
 *
 *  - Applies to: the group of the computer the event came from, when it is
 *    one of this workspace's groups, else every device.
 *  - Stage: the stage of the device rule that decided the event. An Allow
 *    only takes the device away from the rules below it while it enforces
 *    (internal/policy/devicecontrol.go), so one created in Simulate beside
 *    an enforcing Block would do nothing; created in the Block's own stage
 *    it takes effect at the next publish. Simulate when no device rule
 *    decided the event.
 */
export function prefillFromQuery(
  search: string,
  rules: readonly DeviceControlRule[],
  groupIds: readonly string[],
): AllowPrefill | undefined {
  const form = formFromQuery(search);
  if (!form) return undefined;
  const q = new URLSearchParams(search);
  const group = q.get("group") ?? "";
  const groupFromDevice = group !== "" && groupIds.includes(group);
  if (groupFromDevice) form.group = group;
  const policy = q.get("policy") ?? "";
  const stageFrom = policy
    ? rules.find((r) => r.policy_id === policy)
    : undefined;
  if (stageFrom) form.stage = stageFrom.stage;
  return { form, groupFromDevice, stageFrom };
}

/* --- The mockup's one-line summaries ----------------------------------------- */

function joinAnd(names: string[]): string {
  if (names.length <= 1) return names[0] ?? "";
  return `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

/**
 * Where a rule is carried out, in one line under Applies to (the mockup's
 * "macOS records only", "All three OS", "Windows only"), read from the same
 * per-system outcome as the chips it replaces.
 */
export function enforcedSummary(r: DeviceRule): string {
  const on = enforcedOn(r);
  const enforced = OSES.filter((os) => on[os].outcome === "enforced");
  const recorded = OSES.filter((os) => on[os].outcome === "recorded");
  const names = (list: OS[]) => joinAnd(list.map((os) => OS_NAMES[os]));
  if (enforced.length === OSES.length) return "All three systems";
  const parts: string[] = [];
  if (enforced.length > 0)
    parts.push(`${names(enforced)}${enforced.length === 1 ? " only" : ""}`);
  if (recorded.length > 0) parts.push(`${names(recorded)} records only`);
  return parts.length > 0 ? parts.join(" · ") : "Not on any system yet";
}

/** A device's OS family from the agent's own OS string; undefined for one
 *  this console does not know. */
export function osFamily(os: string): OS | undefined {
  const v = os.trim().toLowerCase();
  if (v.startsWith("win")) return "windows";
  if (v === "darwin" || v.startsWith("mac") || v === "osx") return "macos";
  if (v === "linux" || v.includes("linux")) return "linux";
  return undefined;
}

/** A device still in the fleet: neither retired nor uninstalled. */
function inFleet(d: {
  RetiredAt?: string | null;
  UninstalledAt?: string | null;
}): boolean {
  return !d.RetiredAt && !d.UninstalledAt;
}

/** How many devices of each system are in the fleet, and the newest agent
 *  version among them (for the OS cards' sub-line). */
export function fleetByOs(
  devices: readonly {
    OS: string;
    AgentVersion: string;
    RetiredAt?: string | null;
    UninstalledAt?: string | null;
  }[],
): Record<OS, { devices: number; agent?: string }> {
  const out = {
    windows: { devices: 0 },
    macos: { devices: 0 },
    linux: { devices: 0 },
  } as Record<OS, { devices: number; agent?: string }>;
  for (const d of devices) {
    if (!inFleet(d)) continue;
    const os = osFamily(d.OS);
    if (!os) continue;
    const slot = out[os];
    slot.devices += 1;
    if (
      d.AgentVersion &&
      (!slot.agent ||
        d.AgentVersion.localeCompare(slot.agent, undefined, {
          numeric: true,
        }) > 0)
    )
      slot.agent = d.AgentVersion;
  }
  return out;
}

/** How many fleet devices a rule's scope covers: every device, or its
 *  group's. */
export function devicesInScope(
  r: DeviceRule,
  devices: readonly {
    ID?: string;
    DeviceGroupID?: string | null;
    RetiredAt?: string | null;
    UninstalledAt?: string | null;
  }[],
): number | undefined {
  // A person can sign in anywhere, so no device count is true for them.
  if (r.user) return undefined;
  if (r.device) return devices.filter((d) => d.ID === r.device).length;
  return devices.filter(
    (d) =>
      inFleet(d) && (!r.device_group || d.DeviceGroupID === r.device_group),
  ).length;
}

/** An allow-list end date as the mockup writes it ("31 Dec 2026"), or
 *  "Expired 31 Dec 2026" once passed; "" for none. */
export function expiryDate(iso: string | undefined, now: Date): string {
  if (!iso) return "";
  const t = new Date(iso);
  if (Number.isNaN(t.getTime())) return iso;
  const day = shortDate(iso);
  return t.getTime() <= now.getTime() ? `Expired ${day}` : day;
}

/** "31 Dec 2026", the date format the mockups use; the input as it is when
 *  it is not a date. */
export function shortDate(iso: string): string {
  const t = new Date(iso);
  if (Number.isNaN(t.getTime())) return iso;
  return t.toLocaleDateString("en-GB", {
    day: "numeric",
    month: "short",
    year: "numeric",
  });
}

/** The New-rule form filled from an existing rule (Duplicate): its match,
 *  action, scope, message and stage, a name marked as a copy, and its end
 *  date only while that is still ahead. */
export function duplicateForm(
  name: string,
  r: DeviceRule,
  stage: PolicyStage,
  now: Date = new Date(),
): DeviceRuleForm {
  const form = formFromRule(`${name} (copy)`, r);
  const t = r.expires_at ? new Date(r.expires_at).getTime() : NaN;
  if (form.expiry === "keep" && !(t > now.getTime())) {
    form.expiry = "none";
    form.expiresAt = "";
  }
  return { ...form, stage };
}

/* --- Seen in the fleet (GET /api/v1/device-control/seen) ------------------ */

/** The fields of a seen row these helpers read (lib/api-p6 RemovableSeenRow). */
export interface SeenDevice {
  vid?: string;
  pid?: string;
  serial?: string;
  device_id: string;
  hostname: string;
  user_ref?: string;
  user_pseudonym?: boolean;
  events_7d: number;
  blocked_7d: number;
  would_block_7d: number;
  copies_7d: number;
  allowed_rule_id?: string;
  allowed_enforcing?: boolean;
  restricted_rule_id?: string;
  restricted_action?: "block" | "read_only" | "encrypted_only";
  restricted_enforcing?: boolean;
}

/**
 * What the device rules do to a seen device on that computer:
 * - restricted: an enforcing block, read-only or encrypted-only rule decides;
 * - allowed: an enforcing allow-list entry covers it;
 * - allowed_pending: an allow-list entry covers it but is not enforcing yet;
 * - would_restrict: a restricting rule covers it in Simulate or Notify, so
 *   it can still be used and its use is recorded as what the rule would do;
 * - recorded: no device rule restricts it, so it can be used and every
 *   connection is recorded.
 */
export type SeenStatus =
  "restricted" | "allowed" | "allowed_pending" | "would_restrict" | "recorded";

/** The status the server's evaluation-order walk answers
 *  (gaps_p6.go restrictingRuleFor, allowRuleFor). An enforcing restricting
 *  rule above any allow decides first; an allow-list entry exempts only
 *  while it enforces. Never "not allowed" for want of an allow-list entry:
 *  with no restricting rule a device is allowed and recorded. */
export function seenStatus(d: SeenDevice): SeenStatus {
  if (d.restricted_rule_id && d.restricted_enforcing) return "restricted";
  if (d.allowed_rule_id)
    return d.allowed_enforcing ? "allowed" : "allowed_pending";
  if (d.restricted_rule_id) return "would_restrict";
  return "recorded";
}

/** The word for what a restricting rule does to a device: "Blocked",
 *  "Read-only", "Encrypted only". */
export function restrictedWord(
  action: SeenDevice["restricted_action"],
): string {
  switch (action) {
    case "read_only":
      return "Read-only";
    case "encrypted_only":
      return "Encrypted only";
    default:
      return "Blocked";
  }
}

/** "USB 0781:5583", or "USB device" when it reported no vendor. The ids, not
 *  a name: the server keeps no sourced USB id table to name a model by. */
export function seenModel(d: SeenDevice): string {
  if (!d.vid) return "USB device";
  return d.pid ? `USB ${d.vid}:${d.pid}` : `USB ${d.vid}`;
}

/** The Last 7 days chip: what happened on the device, in the mockup's words. */
export function seenOutcome(d: SeenDevice): {
  label: string;
  tone: "danger" | "neutral";
} {
  if (d.blocked_7d > 0)
    return { label: `Blocked ×${d.blocked_7d}`, tone: "danger" };
  if (d.would_block_7d > 0)
    return { label: `Would block ×${d.would_block_7d}`, tone: "danger" };
  if (d.copies_7d > 0)
    return { label: `Copied ×${d.copies_7d}`, tone: "neutral" };
  if (d.events_7d > 0)
    return { label: `Recorded ×${d.events_7d}`, tone: "neutral" };
  return { label: "Nothing in 7 days", tone: "neutral" };
}

/**
 * The New rule form an "Allow this device…" opens for a seen device: its
 * serial (or, with none, its vendor and product), Allow, scoped to the
 * computer it was seen on, in the stage of the first switched-on rule above
 * it that restricts USB storage -- an Allow only takes devices away from
 * the rules below it while it enforces, so one in Simulate beside an
 * enforcing block would do nothing. Simulate when no rule restricts it.
 */
export function allowFormFromSeen(
  d: SeenDevice,
  rules: readonly DeviceControlRule[],
): DeviceRuleForm {
  const bySerial = !!d.serial;
  const model = d.vid ? (d.pid ? ` (${d.vid}:${d.pid})` : ` (${d.vid})`) : "";
  const restricting = rules.find(
    (r) =>
      r.enabled &&
      r.rule.action !== "allow" &&
      (r.rule.match.kind === "any_removable" ||
        (r.rule.match.kind === "class" &&
          r.rule.match.class === "mass_storage") ||
        (r.rule.match.kind === "vid_pid" && r.rule.match.vid === d.vid)),
  );
  return {
    ...emptyForm(),
    name: (bySerial
      ? `Allow USB device ${d.serial}${model}`
      : `Allow USB model ${d.vid ?? ""}${d.pid ? `:${d.pid}` : ""}`
    ).slice(0, 200),
    kind: bySerial ? "serial" : "vid_pid",
    serial: d.serial ?? "",
    vid: d.vid ?? "",
    pid: d.pid ?? "",
    action: "allow",
    scope: "device",
    device: d.device_id,
    // A pseudonym is not the name devices report, so it cannot scope a rule.
    user: d.user_pseudonym ? "" : (d.user_ref ?? ""),
    stage: restricting?.stage ?? "simulate",
  };
}
