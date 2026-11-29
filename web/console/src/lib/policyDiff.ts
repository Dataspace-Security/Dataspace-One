/**
 * What changed between two saved versions of one policy, field by field
 * (E-2), in four sections an administrator reads them in:
 *
 * - Mode: the verdict (Log, Warn, Justify, Block, ...). The stage is not
 *   part of a version -- it has its own switch and its own audit row.
 * - Conditions: what the rule matches -- channels, data, destinations,
 *   operations -- anywhere in the condition tree.
 * - Scope: who and where it applies -- people, groups, devices,
 *   applications, and their exceptions.
 * - Actions: everything else the action carries -- the message, incident,
 *   evidence, the justify reasons.
 *
 * A device-control rule's own fields count as Conditions (what device) and
 * Scope (which computer, group or person), with its action under Mode.
 *
 * Every leaf of each document is compared by its path, so nothing a version
 * carries is left out of the diff, including fields the editor has no
 * control for.
 */

export type DiffSection = "Mode" | "Conditions" | "Scope" | "Actions";

export interface DiffRow {
  section: DiffSection;
  /** The field, in words: "Channels", "Data › Data type", "All #2 › Channels". */
  field: string;
  /** The value before, in words; undefined when the field was not set. */
  before?: string;
  /** The value after; undefined when the field was removed. */
  after?: string;
  /** For a list: the items added and removed, when both sides are lists. */
  added?: string[];
  removed?: string[];
}

export const DIFF_SECTIONS: readonly DiffSection[] = [
  "Mode",
  "Conditions",
  "Scope",
  "Actions",
];

type Leaf = string | number | boolean | null | (string | number | boolean)[];

const SCOPE_KEYS = new Set([
  "subject",
  "device",
  "application",
  "user",
  "device_group",
]);

const WORDS: Record<string, string> = {
  match: "",
  action: "",
  device_control: "Device rule",
  channel: "Channels",
  operation: "Operations",
  data: "Data",
  detector: "Data type",
  label: "Classification label",
  min_count: "Minimum count",
  min_confidence: "Minimum confidence",
  source_domains: "Downloaded from",
  destination: "Destination",
  kinds: "Kinds",
  domains: "Hostnames",
  groups: "Groups",
  account: "Account",
  subject: "People",
  users: "Users",
  device: "Devices",
  ids: "Computers",
  os: "Operating systems",
  application: "Applications",
  processes: "Processes",
  all: "All of",
  any: "Any of",
  not: "Except",
  verdict: "Verdict",
  notify_user: "Tell the person",
  message: "Message",
  create_incident: "Open an incident",
  capture_evidence: "Evidence",
  redact_content: "Redact content",
  sanitize_attachment: "Clean attachments",
  reasons: "Justify reasons",
  instead: "What to do instead",
  approved_ai_tool: "Approved AI tool",
  translations: "Translations",
  policy_link: "Policy link",
  fail_closed: "Fail closed",
  kind: "Match",
  class: "Class",
  vid: "Vendor id",
  pid: "Product id",
  serial: "Serial",
  user: "Person",
  device_group: "Device group",
  expires_at: "Ends",
};

const VERDICT_WORDS: Record<string, string> = {
  log: "Log",
  allow: "Allow",
  warn: "Warn",
  justify: "Justify",
  approve: "Justify (approval)",
  block: "Block",
  quarantine: "Block and quarantine",
  read_only: "Read-only",
  encrypted_only: "Allow encrypted only",
};

function isPrimitive(v: unknown): v is string | number | boolean | null {
  return v === null || ["string", "number", "boolean"].includes(typeof v);
}

/** Every leaf of a document by its path ("match.all.1.channel"). A list of
 *  plain values is one leaf; a list of conditions is walked by index. */
function leaves(
  value: unknown,
  path: string[] = [],
  out = new Map<string, { path: string[]; value: Leaf }>(),
) {
  if (value === undefined) return out;
  if (isPrimitive(value)) {
    out.set(path.join("."), { path, value });
  } else if (Array.isArray(value)) {
    if (value.every(isPrimitive)) {
      out.set(path.join("."), {
        path,
        value: value as (string | number | boolean)[],
      });
    } else {
      value.forEach((v, i) => leaves(v, [...path, String(i)], out));
    }
  } else if (typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>))
      leaves(v, [...path, k], out);
  }
  return out;
}

function sectionOf(path: string[]): DiffSection {
  const [root, ...rest] = path;
  if (root === "action") return rest[0] === "verdict" ? "Mode" : "Actions";
  if (root === "device_control") {
    if (rest[0] === "action") return "Mode";
    if (rest[0] === "message") return "Actions";
    if (
      ["device_group", "user", "device", "expires_at"].includes(rest[0] ?? "")
    )
      return "Scope";
    return "Conditions";
  }
  return rest.some((k) => SCOPE_KEYS.has(k)) ? "Scope" : "Conditions";
}

function fieldWords(path: string[]): string {
  const parts: string[] = [];
  for (let i = 0; i < path.length; i++) {
    const k = path[i]!;
    if (/^\d+$/.test(k)) {
      // "All of #2": the index belongs to the list before it.
      if (parts.length) parts[parts.length - 1] += ` #${Number(k) + 1}`;
      continue;
    }
    if (i === 0 && (k === "match" || k === "action")) continue;
    // Inside a device rule its own action is a field ("Device rule ›
    // Action"); its match is only the container of Match, Serial, ...
    if (k === "action") parts.push("Action");
    else parts.push(WORDS[k] ?? k.replace(/_/g, " "));
  }
  return parts.filter(Boolean).join(" › ") || "Rule";
}

function valueWords(path: string[], v: Leaf): string {
  const last = path[path.length - 1];
  if (Array.isArray(v)) return v.length ? v.join(", ") : "none";
  if (typeof v === "boolean") return v ? "On" : "Off";
  if (v === null) return "none";
  if (
    (last === "verdict" ||
      (path[0] === "device_control" && last === "action")) &&
    typeof v === "string"
  )
    return VERDICT_WORDS[v] ?? v;
  return String(v);
}

/**
 * The field-level changes from `before` to `after`; every change when
 * `before` is undefined (the first version), as additions.
 */
export function diffPolicyDocuments(
  before: unknown,
  after: unknown,
): DiffRow[] {
  const a = leaves(before);
  const b = leaves(after);
  const keys = [...new Set([...a.keys(), ...b.keys()])];
  const rows: DiffRow[] = [];
  for (const key of keys) {
    const was = a.get(key);
    const now = b.get(key);
    if (was && now && JSON.stringify(was.value) === JSON.stringify(now.value))
      continue;
    const path = (now ?? was)!.path;
    const row: DiffRow = {
      section: sectionOf(path),
      field: fieldWords(path),
      before: was ? valueWords(path, was.value) : undefined,
      after: now ? valueWords(path, now.value) : undefined,
    };
    if (was && now && Array.isArray(was.value) && Array.isArray(now.value)) {
      const w = was.value.map(String);
      const n = now.value.map(String);
      row.added = n.filter((x) => !w.includes(x));
      row.removed = w.filter((x) => !n.includes(x));
    }
    rows.push(row);
  }
  return rows.sort(
    (x, y) =>
      DIFF_SECTIONS.indexOf(x.section) - DIFF_SECTIONS.indexOf(y.section) ||
      x.field.localeCompare(y.field),
  );
}
