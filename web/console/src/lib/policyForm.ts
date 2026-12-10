/**
 * The guided policy editor's form state, and the mapping between it and the
 * stored policy document. Pure: no React, no DOM, so every rule here is
 * testable on its own (policyForm.test.ts).
 *
 * The contract this module keeps, and the reason it exists as a module:
 * **saving never changes a part of the rule the form did not show.** The
 * earlier editor rebuilt the document from its own fields alone, so a clause
 * it could not render was dropped on save -- usually widening the rule,
 * since the clauses sit under an `all` and dropping one removes a
 * restriction. It then refused to open any policy it could not round-trip,
 * which was safe but meant the product's own example policy ("Block Aadhaar
 * to removable media") could only be edited over the API.
 *
 * Now the form renders every selector the evaluator can act on (see
 * internal/policy/model.go: channel, operation, data, file, destination,
 * subject, device, application, and the action's modifiers), and anything else it
 * finds in a stored document -- a `not` wrapped around something other than
 * a destination, a `data` clause combining selectors, a selector the API has
 * since stopped accepting, an `exceptions` list, an action key this build
 * does not know -- is carried in `Passthrough` verbatim, named in a notice,
 * and written back exactly as it was read.
 *
 * Clause order is remembered too. `all` is commutative to the evaluator, but
 * a version history where every edit also reorders the clauses is a history
 * nobody can read, so a loaded rule is written back in the order it came.
 */
import {
  DESTINATION_KINDS,
  type PolicyDocument,
  type PolicyInput,
} from "./api";
import {
  absorbContext,
  contextClauses,
  contextProblems,
  emptyContextState,
  readSchedule,
  SCHEDULE_KEYS,
  scheduleKeys,
  type ContextState,
} from "./policyContext";

type Raw = Record<string, unknown>;

/** Every policy.Channel constant in internal/policy/model.go, in its order. */
export const POLICY_CHANNELS = [
  "usb",
  "print",
  "clipboard",
  "browser_upload",
  "email",
  "cloud_sync",
  "network_share",
  "archive",
  "screenshot",
  "ai_prompt",
  "ai_response",
  "fim",
  "file",
  "code_push",
  "bluetooth",
  "messaging",
  "rdp",
  "file_transfer",
] as const;

/**
 * Every type the agent names from a file's bytes (internal/extract.TrueTypes),
 * in its order. The server refuses any other word in file.true_type.
 */
export const TRUE_TYPES = [
  "pdf",
  "docx",
  "xlsx",
  "pptx",
  "odf",
  "zip",
  "jar",
  "apk",
  "doc",
  "xls",
  "ppt",
  "msi",
  "ole",
  "exe",
  "dll",
  "elf",
  "macho",
  "script",
  "png",
  "jpg",
  "gif",
  "bmp",
  "tif",
  "webp",
  "gzip",
  "7z",
  "rar",
  "bzip2",
  "xz",
  "tar",
  "sqlite",
  "mp3",
  "mp4",
  "text",
] as const;

export const TRUE_TYPE_LABELS: Record<string, string> = {
  pdf: "PDF",
  docx: "Word (.docx)",
  xlsx: "Excel (.xlsx)",
  pptx: "PowerPoint (.pptx)",
  odf: "OpenDocument",
  zip: "ZIP archive",
  jar: "Java archive",
  apk: "Android app",
  doc: "Word 97 (.doc)",
  xls: "Excel 97 (.xls)",
  ppt: "PowerPoint 97 (.ppt)",
  msi: "Windows installer",
  ole: "Other Office (encrypted)",
  exe: "Windows program",
  dll: "Windows library",
  elf: "Linux program",
  macho: "macOS program",
  script: "Script",
  png: "PNG image",
  jpg: "JPEG image",
  gif: "GIF image",
  bmp: "Bitmap image",
  tif: "TIFF image",
  webp: "WebP image",
  gzip: "gzip",
  "7z": "7-Zip",
  rar: "RAR",
  bzip2: "bzip2",
  xz: "xz",
  tar: "tar",
  sqlite: "SQLite database",
  mp3: "MP3 audio",
  mp4: "MP4 video",
  text: "Plain text",
};

/**
 * "Excel (.xlsx) -- disguised: its name says another type." What the file's
 * bytes showed on the device (PRD 37), and whether its name hid that.
 */
export function trueTypeSentence(
  trueType: string,
  disguised?: boolean,
): string {
  const label = TRUE_TYPE_LABELS[trueType] ?? trueType;
  return disguised
    ? `${label} — disguised: its name says another type.`
    : label;
}

export const CHANNEL_LABELS: Record<string, string> = {
  usb: "USB",
  print: "Print",
  clipboard: "Clipboard",
  browser_upload: "Browser upload",
  email: "Email",
  cloud_sync: "Cloud sync",
  network_share: "Network share",
  archive: "Archive",
  screenshot: "Screenshot",
  ai_prompt: "AI prompt",
  ai_response: "AI response",
  fim: "File integrity",
  file: "File write",
  code_push: "Code push",
  bluetooth: "Bluetooth",
  messaging: "Messaging apps",
  rdp: "Remote Desktop",
  file_transfer: "File transfer (FTP/SFTP)",
};

/**
 * Every verdict the server's validVerdict accepts. `allow` is here for a
 * rule that should be logged as allowed (it never overrides a stricter
 * policy: the strictest match wins); `approve` is here because the
 * schema has them, with the same publish-time refusals the server applies
 * mirrored in documentProblems so the form says no before the server does.
 */
export const POLICY_VERDICTS = [
  { value: "allow", label: "Allow" },
  { value: "log", label: "Log only" },
  { value: "warn", label: "Warn" },
  { value: "justify", label: "Justify" },
  { value: "approve", label: "Approve" },
  { value: "block", label: "Block" },
  // Blocks, then moves a local file into the device's encrypted vault, where
  // an administrator can release or delete it (Linux; elsewhere it blocks).
  {
    value: "quarantine",
    label:
      "Quarantine (blocks; on Linux also moves the file to the device vault)",
  },
  // Blocks, then encrypts a local file where it is with the workspace key, so
  // only managed devices open it (Linux; elsewhere, and for uploads, email
  // and print, it blocks).
  {
    value: "encrypt",
    label:
      "Encrypt (blocks; on Linux also encrypts the file for our devices only)",
  },
] as const;

export const DETECTORS = [
  "aadhaar",
  "pan",
  "gstin",
  "ifsc",
  "payment_card",
  "in_bank_account",
  "upi_vpa",
  "in_mobile",
  "email",
  "aws_access_key",
  "private_key",
  "jwt",
  "in_passport",
  "in_voter_id",
  "in_driving_licence",
  "iban",
  "swift_bic",
  "micr",
  "abha_number",
  "medical_record_number",
  "icd10_code",
  "us_ssn",
  "nhs_number",
  "es_nif",
  "nl_bsn",
  "us_npi",
  "us_dea",
  "github_token",
  "google_api_key",
  "slack_token",
  "stripe_live_key",
  "azure_storage_key",
  "db_connection_string",
  "macros_present",
  "encrypted_file",
] as const;

const DETECTOR_LABELS: Record<string, string> = {
  aadhaar: "Aadhaar number",
  pan: "PAN",
  gstin: "GSTIN",
  ifsc: "IFSC code",
  payment_card: "Payment card number",
  in_bank_account: "Indian bank account number",
  // The id older agents and seed data report for the same detector
  // (format.ts DETECTOR_SHORT has the same alias).
  bank_account: "Bank account number",
  upi_vpa: "UPI ID",
  in_mobile: "Indian mobile number",
  email: "Email address",
  aws_access_key: "AWS access key",
  private_key: "Private key",
  jwt: "JSON web token",
  in_passport: "Indian passport number",
  in_voter_id: "Voter ID (EPIC)",
  in_driving_licence: "Indian driving licence",
  iban: "IBAN",
  swift_bic: "SWIFT / BIC code",
  micr: "MICR code",
  abha_number: "ABHA health ID",
  medical_record_number: "Medical record number (MRN / UHID)",
  icd10_code: "Diagnosis code (ICD-10)",
  us_ssn: "US Social Security number",
  nhs_number: "NHS number",
  es_nif: "Spanish NIF",
  nl_bsn: "Dutch BSN",
  us_npi: "US provider ID (NPI)",
  us_dea: "US DEA registration",
  github_token: "GitHub token",
  google_api_key: "Google API key",
  slack_token: "Slack token",
  stripe_live_key: "Stripe live key",
  azure_storage_key: "Azure storage key",
  db_connection_string: "Database password in a connection string",
  macros_present: "Office document with macros",
  encrypted_file: "Password-protected file (ZIP, Office, PDF)",
};

/** The name an administrator reads for a detector id; the id itself for
 *  one this console does not know (a newer server's). */
export function detectorLabel(id: string): string {
  return DETECTOR_LABELS[id] ?? id;
}

export const LABELS = [
  "",
  "HIGHLY_RESTRICTED",
  "RESTRICTED",
  "CONFIDENTIAL",
  "INTERNAL",
  "PUBLIC",
] as const;

/** Built-in labels, then names this workspace defined. The current value
 *  stays in the list when it is neither, so a saved condition is not dropped. */
export function policyLabelOptions(
  custom: readonly string[],
  current: string,
): string[] {
  const out: string[] = [...LABELS];
  const known = new Set(out.map((s) => s.toUpperCase()));
  for (const name of custom) {
    const n = name.trim();
    if (!n || known.has(n.toUpperCase())) continue;
    known.add(n.toUpperCase());
    out.push(n);
  }
  if (current && !known.has(current.toUpperCase())) out.push(current);
  return out;
}

export const DESTINATION_KIND_LABELS: Record<string, string> = {
  removable: "Removable media",
  external: "External service",
  personal: "Personal account",
  printer: "Printer",
  share: "Network share",
  internal: "Internal",
};

/**
 * The channels each action modifier has synchronous machinery on. These are
 * the server's redactSafeChannels, sanitizeSafeChannels and
 * approvalSafeChannels (internal/server/api/policies.go) -- the server
 * refuses a rule outside them at publish time, and policies_test.go's
 * TestTheEditorsSafeChannelListsMatchTheServer keeps these in step.
 */
export const REDACT_SAFE_CHANNELS = ["ai_prompt", "browser_upload"] as const;
export const SANITIZE_SAFE_CHANNELS = ["browser_upload"] as const;
export const APPROVE_SAFE_CHANNELS = [
  "browser_upload",
  "ai_prompt",
  "print",
] as const;
/** Where a Warn notice or a Justify prompt can be shown (the server's
 *  promptSafeChannels): the browser host and the webmail add-in. */
export const PROMPT_SAFE_CHANNELS = [
  "browser_upload",
  "ai_prompt",
  "ai_response",
  "email",
] as const;

export interface DetectorRow {
  detector: string;
  /** 0 means the evaluator's default of 1. */
  minCount: number;
  /** 0 means no confidence threshold. */
  minConfidence: number;
}

/** How several detector rows combine: every one must hit, or any one. */
export type DetectorMode = "all" | "any";

/**
 * `deny` matches the named destinations (the rule fires *on* them); `allow`
 * matches every destination except the named ones, written as a `not`
 * around the same selector -- an allowlist of sanctioned destinations.
 */
export type DestinationMode = "deny" | "allow";

/**
 * Everything in a stored document that the form has no control for, carried
 * through a save untouched. `kept` is the human-readable list the editor
 * shows; it is computed at load so a duplicate clause can be named as one.
 */
export interface Passthrough {
  /** Top-level `all` members the form cannot show, in stored order. */
  clauses: Raw[];
  /** Action keys the form has no control for. */
  action: Raw;
  /** Document keys other than match and action, e.g. exceptions. */
  document: Raw;
  /** Clause keys in the order they were stored; see buildMatch. */
  order: string[];
  /** Whether the stored match was wrapped in `all` even with one member. */
  wrapAll: boolean;
  /** What was kept, described for the notice. Empty when nothing was. */
  kept: string[];
}

/**
 * The guided form's state. The document is derived from it on save. The
 * context conditions and the schedule (PRD 3.2, 3.1) are in ContextState
 * (policyContext.ts).
 */
export interface EditorState extends ContextState {
  name: string;
  /** The plain line the Policies list shows under the name (GA20). */
  description: string;
  /** The catalogue template a new policy is created from (GA25). */
  templateId: string;
  severity: string;
  evalOrder: number;
  enabled: boolean;

  // Unselected means "every channel"/"every operation", as before.
  channels: string[];
  operations: string[];

  detectors: DetectorRow[];
  detectorMode: DetectorMode;
  label: string;
  dataset: string;
  minRecords: number;
  minFields: number;
  fingerprint: string;
  minSimilarity: number;

  destinationMode: DestinationMode;
  destinationKinds: string[];
  destinationDomains: string[];
  /** Named destination lists (Protect > Destinations) by slug. */
  destinationGroups: string[];
  usbVids: string[];
  usbPids: string[];
  serials: string[];

  users: string[];
  /** Directory (SCIM) groups by id: subject.groups (gaps-p5 GA23). */
  directoryGroups: string[];
  deviceIds: string[];
  deviceOS: string[];
  /** Device groups by id: device.groups, expanded by the server. */
  deviceGroups: string[];
  /** People and directory groups the policy never matches: a "not". */
  excludedUsers: string[];
  excludedGroups: string[];
  processes: string[];
  /** application.agent: the process is on the workspace MCP list. */
  agentProcess: boolean;

  verdict: string;
  notifyUser: boolean;
  /**
   * Whether each match opens an incident (action.create_incident). Follows
   * the verdict -- {@link incidentByDefault} -- until the author touches the
   * box; see {@link withVerdict}.
   */
  createIncident: boolean;
  /**
   * The author chose createIncident rather than leaving it at the verdict's
   * default: ticked or cleared the box, or loaded a policy stored with a
   * value other than its verdict's default. Not written to the document.
   */
  createIncidentChosen: boolean;
  message: string;
  captureEvidence: string;
  redactContent: boolean;
  sanitizeAttachment: boolean;
  /** The choices a Justify prompt offers; written only on a justify verdict. */
  reasons: string[];
  /** One line the person who is stopped reads: what to do instead. */
  instead: string;
  /** https URL of the sanctioned AI tool, offered on an ai_prompt stop. */
  approvedAITool: string;
  /** Whose account the destination is: "" (either), personal or corporate. */
  destinationAccount: "" | "personal" | "corporate";
  /** Where a file came from (Mark-of-the-Web / macOS download source). */
  sourceDomains: string[];
  /** file.true_type: what the file's bytes show it to be (PRD 37). */
  trueTypes: string[];
  /** file.disguised: only files whose name claims a different type. */
  disguisedOnly: boolean;
  /** The message in other languages, by language tag (gaps-p5 GA24). */
  translations: Record<string, string>;
  /** https link to the organisation's data-handling policy (GA24). */
  policyLink: string;

  passthrough: Passthrough;
}

export function emptyPassthrough(): Passthrough {
  return {
    clauses: [],
    action: {},
    document: {},
    order: [],
    wrapAll: false,
    kept: [],
  };
}

export function emptyDetectorRow(): DetectorRow {
  // 0 leaves the threshold to the detector. A fixed 0.8 here silently
  // disabled every rule on a detector without a checksum (PAN, IFSC, ABHA,
  // passport...), which scores about 0.7 with its label beside it.
  return { detector: "", minCount: 1, minConfidence: 0 };
}

/** Verdicts whose matches open an incident unless the policy says otherwise. */
const INCIDENT_BY_DEFAULT: ReadonlySet<string> = new Set([
  "warn",
  "justify",
  "approve",
  "block",
  "quarantine",
  "encrypt",
]);

/**
 * Whether a match under this verdict opens an incident by default: warn and
 * stronger do, allow and log do not. The same rule as the server's
 * policy.Verdict.OpensIncidentByDefault, which is also what it applies to a
 * policy it cannot read the choice of.
 */
export function incidentByDefault(verdict: string): boolean {
  return INCIDENT_BY_DEFAULT.has(verdict);
}

/**
 * The state with a new verdict. "Open an incident" follows the verdict's
 * default until the author has chosen it themselves, so switching Warn to
 * Log clears it and back ticks it again, but a box the author set stays set.
 */
export function withVerdict(state: EditorState, verdict: string): EditorState {
  return {
    ...state,
    verdict,
    createIncident: state.createIncidentChosen
      ? state.createIncident
      : incidentByDefault(verdict),
  };
}

export function emptyEditorState(): EditorState {
  return {
    name: "",
    description: "",
    templateId: "",
    severity: "medium",
    evalOrder: 100,
    enabled: false,
    channels: [],
    operations: [],
    detectors: [],
    detectorMode: "all",
    label: "",
    dataset: "",
    minRecords: 0,
    minFields: 0,
    fingerprint: "",
    minSimilarity: 0,
    destinationMode: "deny",
    destinationKinds: [],
    destinationDomains: [],
    destinationGroups: [],
    usbVids: [],
    usbPids: [],
    serials: [],
    users: [],
    directoryGroups: [],
    deviceIds: [],
    deviceOS: [],
    deviceGroups: [],
    excludedUsers: [],
    excludedGroups: [],
    processes: [],
    agentProcess: false,
    // Log, not Warn: a blank policy covers every channel, and Warn can only
    // be shown on the browser and webmail ones (PROMPT_SAFE_CHANNELS), so a
    // Warn default would be refused by the server the moment it was saved.
    verdict: "log",
    notifyUser: true,
    createIncident: incidentByDefault("log"),
    createIncidentChosen: false,
    message: "",
    captureEvidence: "",
    redactContent: false,
    sanitizeAttachment: false,
    reasons: [],
    instead: "",
    approvedAITool: "",
    destinationAccount: "",
    sourceDomains: [],
    trueTypes: [],
    disguisedOnly: false,
    translations: {},
    policyLink: "",
    passthrough: emptyPassthrough(),
    ...emptyContextState(),
  };
}

/** The detail shape the editor loads from. */
export interface PolicyDetail {
  description?: string;
  template_id?: string;
  Name: string;
  Severity: string;
  EvalOrder: number;
  Enabled: boolean;
  document: PolicyDocument;
}

// --- Small helpers ----------------------------------------------------------

function isObject(v: unknown): v is Raw {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function strings(v: unknown): string[] | undefined {
  return Array.isArray(v) && v.every((x) => typeof x === "string")
    ? (v as string[])
    : undefined;
}

function num(v: unknown): number {
  return typeof v === "number" && Number.isFinite(v) ? v : 0;
}

/** A key counts as set the way Go's omitempty sees it: present and non-empty. */
function isSet(v: unknown): boolean {
  if (v === undefined || v === null) return false;
  if (Array.isArray(v)) return v.length > 0;
  return true;
}

function setKeys(c: Raw): string[] {
  return Object.keys(c).filter((k) => isSet(c[k]));
}

/** Whether every set key of `c` is one of `allowed`. */
function keysWithin(c: Raw, allowed: readonly string[]): boolean {
  return setKeys(c).every((k) => allowed.includes(k));
}

/** Toggles a value in a list without changing the order of the rest. */
export function toggle(list: string[], value: string): string[] {
  return list.includes(value)
    ? list.filter((v) => v !== value)
    : [...list, value];
}

/**
 * Splits what somebody typed into a list field into entries: commas,
 * semicolons and newlines separate; whitespace is trimmed; blanks and
 * repeats are dropped. Spaces inside an entry are kept, because a process
 * name may contain one.
 */
export function parseList(text: string): string[] {
  const out: string[] = [];
  for (const piece of text.split(/[,;\n]/)) {
    const v = piece.trim();
    if (v && !out.includes(v)) out.push(v);
  }
  return out;
}

// --- Form -> document ------------------------------------------------------

const DESTINATION_KEYS = [
  "kinds",
  "domains",
  "groups",
  "account",
  "usb_vids",
  "usb_pids",
  "serials",
] as const;

function destinationSelector(state: EditorState): Raw | undefined {
  const sel: Raw = {};
  if (state.destinationKinds.length) sel.kinds = state.destinationKinds;
  if (state.destinationDomains.length) sel.domains = state.destinationDomains;
  if (state.destinationGroups.length) sel.groups = state.destinationGroups;
  if (state.destinationAccount) sel.account = state.destinationAccount;
  if (state.usbVids.length) sel.usb_vids = state.usbVids;
  if (state.usbPids.length) sel.usb_pids = state.usbPids;
  if (state.serials.length) sel.serials = state.serials;
  return Object.keys(sel).length ? sel : undefined;
}

function detectorClause(row: DetectorRow): Raw {
  const data: Raw = { detector: row.detector };
  if (row.minCount > 0) data.min_count = row.minCount;
  if (row.minConfidence > 0) data.min_confidence = row.minConfidence;
  return { data };
}

/**
 * The clauses the form's own fields produce, keyed so buildMatch can put them
 * back in the order a loaded document had them. The default order here is
 * what a new policy gets.
 */
function formClauses(state: EditorState): Array<[string, Raw]> {
  const out: Array<[string, Raw]> = [];

  if (state.channels.length) out.push(["channel", { channel: state.channels }]);
  if (state.operations.length) {
    out.push(["operation", { operation: state.operations }]);
  }

  const rows = state.detectors.filter((r) => r.detector);
  if (rows.length >= 2 && state.detectorMode === "any") {
    out.push(["detectors", { any: rows.map(detectorClause) }]);
  } else {
    rows.forEach((row, i) => out.push([`detector:${i}`, detectorClause(row)]));
  }

  if (state.label) out.push(["label", { data: { label: state.label } }]);

  if (state.dataset) {
    const data: Raw = { dataset: state.dataset };
    if (state.minRecords > 0) data.min_records = state.minRecords;
    if (state.minFields > 0) data.min_fields = state.minFields;
    out.push(["dataset", { data }]);
  }
  if (state.fingerprint) {
    const data: Raw = { fingerprint: state.fingerprint };
    if (state.minSimilarity > 0) data.min_similarity = state.minSimilarity;
    out.push(["fingerprint", { data }]);
  }

  if (state.sourceDomains.length) {
    out.push(["source", { data: { source_domains: state.sourceDomains } }]);
  }

  // Two clauses, not one selector with both fields: each is its own row in
  // the form, and the evaluator ANDs them under the all either way.
  if (state.trueTypes.length) {
    out.push(["true_type", { file: { true_type: state.trueTypes } }]);
  }
  if (state.disguisedOnly) {
    out.push(["disguised", { file: { disguised: true } }]);
  }

  const destination = destinationSelector(state);
  if (destination) {
    out.push([
      "destination",
      state.destinationMode === "allow"
        ? { not: { destination } }
        : { destination },
    ]);
  }

  if (state.users.length || state.directoryGroups.length) {
    const subject: Raw = {};
    if (state.users.length) subject.users = state.users;
    if (state.directoryGroups.length) subject.groups = state.directoryGroups;
    out.push(["subject", { subject }]);
  }
  if (state.excludedUsers.length || state.excludedGroups.length) {
    const subject: Raw = {};
    if (state.excludedUsers.length) subject.users = state.excludedUsers;
    if (state.excludedGroups.length) subject.groups = state.excludedGroups;
    out.push(["exclude", { not: { subject } }]);
  }
  if (
    state.deviceIds.length ||
    state.deviceOS.length ||
    state.deviceGroups.length
  ) {
    const device: Raw = {};
    if (state.deviceIds.length) device.ids = state.deviceIds;
    if (state.deviceOS.length) device.os = state.deviceOS;
    if (state.deviceGroups.length) device.groups = state.deviceGroups;
    out.push(["device", { device }]);
  }
  if (state.processes.length || state.agentProcess) {
    const application: Raw = {};
    if (state.processes.length) application.processes = state.processes;
    if (state.agentProcess) application.agent = true;
    out.push(["application", { application }]);
  }

  // Time, network, location, risk, compliance, owner (policyContext.ts).
  out.push(...contextClauses(state));

  return out;
}

/** The match condition: the form's clauses plus every pass-through clause. */
export function buildMatch(state: EditorState): Raw {
  const entries = formClauses(state);
  state.passthrough.clauses.forEach((c, i) => entries.push([`extra:${i}`, c]));

  // Stored order first, then anything new in the form's default order.
  const rank = new Map(state.passthrough.order.map((k, i) => [k, i]));
  const ordered = entries
    .map(([key, clause], i) => ({
      clause,
      rank: rank.has(key) ? rank.get(key)! : entries.length + i,
    }))
    .sort((a, b) => a.rank - b.rank)
    .map((e) => e.clause);

  if (ordered.length === 1 && !state.passthrough.wrapAll) return ordered[0]!;
  return { all: ordered };
}

/**
 * Builds the document the API stores.
 *
 * Every Action field is always written, zero values included, because the
 * server echoes every one of them back (internal/policy/model.go's Action
 * has no omitempty), and the round-trip tests compare the two byte for byte.
 * Keys the form does not know follow, unchanged.
 */
export function buildDocument(state: EditorState): PolicyDocument {
  const action: Raw = {
    verdict: state.verdict,
    notify_user: state.notifyUser,
    message: state.message,
    create_incident: state.createIncident,
    capture_evidence: state.captureEvidence,
    redact_content: state.redactContent,
    sanitize_attachment: state.sanitizeAttachment,
    ...state.passthrough.action,
  };
  // Reasons are omitempty on the server, and mean something only to a
  // justify prompt: a list kept in the form while the author tries another
  // rung is not written onto a verdict that would never ask.
  if (state.verdict === "justify" && state.reasons.length > 0) {
    action.reasons = state.reasons;
  }
  // Both are omitempty on the server: written only when set.
  if (state.instead.trim()) action.instead = state.instead.trim();
  if (state.approvedAITool.trim()) {
    action.approved_ai_tool = state.approvedAITool.trim();
  }
  // Omitempty on the server too (gaps-p5 GA24).
  const translations = Object.fromEntries(
    Object.entries(state.translations)
      .map(([tag, text]) => [tag.trim(), text.trim()] as const)
      .filter(([tag, text]) => tag && text),
  );
  if (Object.keys(translations).length > 0) action.translations = translations;
  if (state.policyLink.trim()) action.policy_link = state.policyLink.trim();
  const document: Raw = {
    match: buildMatch(state),
    action,
    ...state.passthrough.document,
    // Scheduled activation (omitempty on the server).
    ...scheduleKeys(state),
  };
  // api.ts's Condition type names the common selectors; the document built
  // here is the full schema, so it is typed as the raw object it is.
  return document as unknown as PolicyDocument;
}

export function toInput(state: EditorState): PolicyInput {
  const input: PolicyInput = {
    name: state.name,
    severity: state.severity,
    eval_order: state.evalOrder,
    enabled: state.enabled,
    document: buildDocument(state),
    description: state.description.trim(),
  };
  if (state.templateId) input.template_id = state.templateId;
  return input;
}

// --- Document -> form ------------------------------------------------------

const DETECTOR_KEYS = ["detector", "min_count", "min_confidence"] as const;

function detectorRowOf(data: Raw): DetectorRow | undefined {
  if (typeof data.detector !== "string" || !data.detector) return undefined;
  if (!keysWithin(data, DETECTOR_KEYS)) return undefined;
  return {
    detector: data.detector,
    minCount: num(data.min_count),
    minConfidence: num(data.min_confidence),
  };
}

function destinationOf(sel: unknown): Partial<EditorState> | undefined {
  if (!isObject(sel) || !keysWithin(sel, DESTINATION_KEYS)) return undefined;
  if (setKeys(sel).length === 0) return undefined;
  const kinds = strings(sel.kinds) ?? [];
  const domains = strings(sel.domains) ?? [];
  const groups = strings(sel.groups) ?? [];
  const account =
    sel.account === "personal" || sel.account === "corporate"
      ? sel.account
      : "";
  if (isSet(sel.account) && !account) return undefined;
  const vids = strings(sel.usb_vids) ?? [];
  const pids = strings(sel.usb_pids) ?? [];
  const serials = strings(sel.serials) ?? [];
  if (
    [
      sel.kinds,
      sel.domains,
      sel.groups,
      sel.usb_vids,
      sel.usb_pids,
      sel.serials,
    ].some((v) => isSet(v) && strings(v) === undefined)
  ) {
    return undefined;
  }
  return {
    destinationKinds: kinds,
    destinationDomains: domains,
    destinationGroups: groups,
    destinationAccount: account,
    usbVids: vids,
    usbPids: pids,
    serials,
  };
}

/** Describes a clause the form could not absorb, for the kept-list notice. */
function describeClause(c: Raw): string {
  const keys = setKeys(c);
  if (keys.length !== 1) {
    return keys.length === 0
      ? "an empty condition"
      : `a condition combining ${keys.join(" + ")}`;
  }
  const key = keys[0]!;
  const v = c[key];
  if (key === "all" || key === "any") {
    const n = Array.isArray(v) ? v.length : 0;
    return `an \`${key}\` group of ${n} condition${n === 1 ? "" : "s"}`;
  }
  if (key === "not") return "a `not` condition";
  if (isObject(v)) return `${key}.${setKeys(v).join("+")}`;
  return key;
}

/**
 * Tries to absorb one top-level clause into the form. Returns the clause key
 * it was stored under (for ordering), or undefined if the form cannot show
 * it and it must pass through.
 */
function absorb(
  c: Raw,
  state: EditorState,
  used: Set<string>,
): string | undefined {
  const keys = setKeys(c);
  if (keys.length !== 1) return undefined;
  const key = keys[0]!;
  const v = c[key];

  // A context clause, or a not{network}: policyContext.ts reads those.
  const context = absorbContext(c, state, used);
  if (context !== null) return context;

  switch (key) {
    case "channel": {
      const list = strings(v);
      if (!list || used.has("channel")) return undefined;
      used.add("channel");
      state.channels = list;
      return "channel";
    }
    case "operation": {
      const list = strings(v);
      if (!list || used.has("operation")) return undefined;
      used.add("operation");
      state.operations = list;
      return "operation";
    }
    case "any": {
      // A group of detectors, any of which may hit. Anything else under
      // `any` is beyond the form.
      if (
        !Array.isArray(v) ||
        v.length === 0 ||
        used.has("detectors") ||
        used.has("detector-rows")
      ) {
        return undefined;
      }
      const rows: DetectorRow[] = [];
      for (const member of v) {
        if (!isObject(member) || setKeys(member).join() !== "data") {
          return undefined;
        }
        const row = isObject(member.data)
          ? detectorRowOf(member.data)
          : undefined;
        if (!row) return undefined;
        rows.push(row);
      }
      used.add("detectors");
      state.detectors = rows;
      state.detectorMode = "any";
      return "detectors";
    }
    case "data": {
      if (!isObject(v)) return undefined;
      const row = detectorRowOf(v);
      if (row) {
        // Rows under `all` and a row inside an `any` group cannot share one
        // mode control, so a document mixing them keeps the leftover.
        if (used.has("detectors")) return undefined;
        used.add("detector-rows");
        state.detectors = [...state.detectors, row];
        state.detectorMode = "all";
        return `detector:${state.detectors.length - 1}`;
      }
      if (typeof v.label === "string" && v.label && keysWithin(v, ["label"])) {
        if (used.has("label")) return undefined;
        used.add("label");
        state.label = v.label;
        return "label";
      }
      if (
        typeof v.dataset === "string" &&
        v.dataset &&
        keysWithin(v, ["dataset", "min_records", "min_fields"])
      ) {
        if (used.has("dataset")) return undefined;
        used.add("dataset");
        state.dataset = v.dataset;
        state.minRecords = num(v.min_records);
        state.minFields = num(v.min_fields);
        return "dataset";
      }
      if (
        typeof v.fingerprint === "string" &&
        v.fingerprint &&
        keysWithin(v, ["fingerprint", "min_similarity"])
      ) {
        if (used.has("fingerprint")) return undefined;
        used.add("fingerprint");
        state.fingerprint = v.fingerprint;
        state.minSimilarity = num(v.min_similarity);
        return "fingerprint";
      }
      if (keysWithin(v, ["source_domains"])) {
        const domains = strings(v.source_domains);
        if (!domains || domains.length === 0 || used.has("source")) {
          return undefined;
        }
        used.add("source");
        state.sourceDomains = domains;
        return "source";
      }
      return undefined;
    }
    case "destination":
    case "not": {
      // An exclusion of people or directory groups (gaps-p5 GA23).
      if (key === "not" && isObject(v) && setKeys(v).join() === "subject") {
        const sub = v.subject;
        if (
          !isObject(sub) ||
          !keysWithin(sub, ["users", "groups"]) ||
          used.has("exclude")
        )
          return undefined;
        const users = isSet(sub.users) ? strings(sub.users) : [];
        const groups = isSet(sub.groups) ? strings(sub.groups) : [];
        if (!users || !groups || (users.length === 0 && groups.length === 0))
          return undefined;
        used.add("exclude");
        state.excludedUsers = users;
        state.excludedGroups = groups;
        return "exclude";
      }
      let mode: DestinationMode = "deny";
      let sel: unknown = v;
      if (key === "not") {
        if (!isObject(v) || setKeys(v).join() !== "destination") {
          return undefined;
        }
        mode = "allow";
        sel = v.destination;
      }
      const fields = destinationOf(sel);
      if (!fields || used.has("destination")) return undefined;
      used.add("destination");
      Object.assign(state, fields);
      state.destinationMode = mode;
      return "destination";
    }
    case "subject": {
      if (
        !isObject(v) ||
        !keysWithin(v, ["users", "groups"]) ||
        used.has("subject")
      )
        return undefined;
      const users = isSet(v.users) ? strings(v.users) : [];
      const groups = isSet(v.groups) ? strings(v.groups) : [];
      if (!users || !groups || (users.length === 0 && groups.length === 0))
        return undefined;
      used.add("subject");
      state.users = users;
      state.directoryGroups = groups;
      return "subject";
    }
    case "device": {
      if (
        !isObject(v) ||
        !keysWithin(v, ["ids", "os", "groups"]) ||
        used.has("device")
      ) {
        return undefined;
      }
      const ids = isSet(v.ids) ? strings(v.ids) : [];
      const os = isSet(v.os) ? strings(v.os) : [];
      const groups = isSet(v.groups) ? strings(v.groups) : [];
      if (
        !ids ||
        !os ||
        !groups ||
        (ids.length === 0 && os.length === 0 && groups.length === 0)
      )
        return undefined;
      used.add("device");
      state.deviceIds = ids;
      state.deviceOS = os;
      state.deviceGroups = groups;
      return "device";
    }
    case "file": {
      if (!isObject(v)) return undefined;
      if (keysWithin(v, ["true_type"])) {
        const types = strings(v.true_type);
        if (!types || types.length === 0 || used.has("true_type")) {
          return undefined;
        }
        used.add("true_type");
        state.trueTypes = types;
        return "true_type";
      }
      // Only "disguised: true" has a control; "disguised: false" (honest
      // names only) passes through unchanged.
      if (keysWithin(v, ["disguised"]) && v.disguised === true) {
        if (used.has("disguised")) return undefined;
        used.add("disguised");
        state.disguisedOnly = true;
        return "disguised";
      }
      return undefined;
    }
    case "application": {
      if (
        !isObject(v) ||
        !keysWithin(v, ["processes", "agent"]) ||
        used.has("application")
      ) {
        return undefined;
      }
      const processes = strings(v.processes) ?? [];
      const agent = v.agent === true;
      if (processes.length === 0 && !agent) {
        return undefined;
      }
      used.add("application");
      state.processes = processes;
      state.agentProcess = agent;
      return "application";
    }
    default:
      return undefined;
  }
}

const ACTION_KEYS = [
  "verdict",
  "notify_user",
  "message",
  "create_incident",
  "capture_evidence",
  "redact_content",
  "sanitize_attachment",
  "reasons",
  "instead",
  "approved_ai_tool",
  "translations",
  "policy_link",
] as const;

/**
 * Fills the form from a stored policy -- the inverse of buildDocument, and
 * kept beside it so the pair can be read together. What the form cannot
 * show goes into `state.passthrough`, described in `passthrough.kept`.
 */
/** Top-level keys of a stored policy that the form edits directly. */
const ENVELOPE_KEYS = new Set([
  "id",
  "name",
  "order",
  "enabled",
  "version",
  "severity",
]);

export function stateFromDetail(detail: PolicyDetail): EditorState {
  const state = emptyEditorState();
  state.name = detail.Name;
  state.description = detail.description ?? "";
  state.templateId = detail.template_id ?? "";
  state.severity = detail.Severity || "medium";
  state.evalOrder = detail.EvalOrder;
  state.enabled = detail.Enabled;

  const doc = (detail.document ?? {}) as unknown as Raw;
  const kept: string[] = [];

  // Match.
  const match = doc.match;
  let members: Raw[] = [];
  if (isObject(match)) {
    const only = setKeys(match);
    if (only.length === 1 && only[0] === "all" && Array.isArray(match.all)) {
      state.passthrough.wrapAll = true;
      members = match.all.filter(isObject);
    } else if (only.length > 0) {
      members = [match];
    }
  }
  const used = new Set<string>();
  for (const clause of members) {
    const key = absorb(clause, state, used);
    if (key) {
      state.passthrough.order.push(key);
    } else {
      const i = state.passthrough.clauses.push(clause) - 1;
      state.passthrough.order.push(`extra:${i}`);
      kept.push(`match: ${describeClause(clause)}`);
    }
  }

  // Action.
  const action = isObject(doc.action) ? doc.action : {};
  state.verdict = typeof action.verdict === "string" ? action.verdict : "warn";
  state.notifyUser = action.notify_user === true;
  // The server gives a document without create_incident its verdict's
  // default (internal/policy/action_json.go); so does the form.
  state.createIncident =
    typeof action.create_incident === "boolean"
      ? action.create_incident
      : incidentByDefault(state.verdict);
  state.createIncidentChosen =
    state.createIncident !== incidentByDefault(state.verdict);
  state.message = typeof action.message === "string" ? action.message : "";
  state.captureEvidence =
    typeof action.capture_evidence === "string" ? action.capture_evidence : "";
  state.redactContent = action.redact_content === true;
  state.sanitizeAttachment = action.sanitize_attachment === true;
  const reasons = isSet(action.reasons) ? strings(action.reasons) : [];
  state.reasons = reasons ?? [];
  state.instead = typeof action.instead === "string" ? action.instead : "";
  state.approvedAITool =
    typeof action.approved_ai_tool === "string" ? action.approved_ai_tool : "";
  state.translations = {};
  if (isObject(action.translations)) {
    for (const [tag, text] of Object.entries(action.translations))
      if (typeof text === "string") state.translations[tag] = text;
  }
  state.policyLink =
    typeof action.policy_link === "string" ? action.policy_link : "";
  for (const key of Object.keys(action)) {
    // A reasons value that is not a list of strings is not one the form can
    // show; it is kept as stored, like any other unknown action key.
    if (key === "reasons" && reasons === undefined) {
      state.passthrough.action[key] = action[key];
      kept.push(`action.${key}`);
      continue;
    }
    if (!(ACTION_KEYS as readonly string[]).includes(key)) {
      state.passthrough.action[key] = action[key];
      kept.push(`action.${key}`);
    }
  }

  // The schedule has controls of its own.
  readSchedule(doc, state);

  // Everything else on the document.
  for (const key of Object.keys(doc)) {
    if (key === "match" || key === "action") continue;
    if ((SCHEDULE_KEYS as readonly string[]).includes(key)) continue;
    if (!isSet(doc[key])) continue;
    state.passthrough.document[key] = doc[key];
    // The envelope is the stored policy's own id, name, order, enabled,
    // version and severity. The form has a control for each, so listing them
    // as "settings this form has no control for" told the author the form
    // could not edit what it plainly can.
    if (ENVELOPE_KEYS.has(key)) continue;
    const v = doc[key];
    kept.push(
      Array.isArray(v)
        ? `${key} (${v.length} ${v.length === 1 ? "entry" : "entries"})`
        : key,
    );
  }

  state.passthrough.kept = kept;
  return state;
}

/**
 * Whether saving a stored rule unchanged through the form would write back
 * the same document. With pass-through this holds for every well-formed
 * document; the tests assert it as the invariant the module is built around
 * rather than the console using it as a gate.
 */
export function editorCanRepresent(detail: PolicyDetail): boolean {
  return (
    canonical(detail.document) ===
    canonical(buildDocument(stateFromDetail(detail)))
  );
}

/**
 * A stable string for comparing two documents by value. Keys are sorted so
 * key order never reads as a difference; arrays are not, so clause order
 * does -- which is what the order-preserving tests need.
 */
export function canonical(value: unknown): string {
  return JSON.stringify(sortKeys(value));
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === "object") {
    const out: Raw = {};
    for (const key of Object.keys(value as Raw).sort()) {
      out[key] = sortKeys((value as Raw)[key]);
    }
    return out;
  }
  return value;
}

// --- Channel reasoning, ported from internal/server/api/policies.go ---------

/**
 * Whether `c` can only ever match on a channel in `safe`. The same
 * node-by-node dispatch as the server's conditionIsChannelSafe, and the same
 * conservative choices: an `all` is safe if any branch is, an `any` only if
 * every branch is, a `not` never is, and a leaf other than `channel` does not
 * restrict the channel at all.
 */
export function conditionIsChannelSafe(
  c: Raw,
  safe: ReadonlySet<string>,
): boolean {
  if (Array.isArray(c.all) && c.all.length > 0) {
    return c.all.some(
      (sub) => isObject(sub) && conditionIsChannelSafe(sub, safe),
    );
  }
  if (Array.isArray(c.any) && c.any.length > 0) {
    return c.any.every(
      (sub) => isObject(sub) && conditionIsChannelSafe(sub, safe),
    );
  }
  if (isObject(c.not)) return false;
  const channels = strings(c.channel);
  if (channels && channels.length > 0) {
    return channels.every((ch) => safe.has(ch));
  }
  return false;
}

/**
 * Whether `c` could ever match on `ch` -- the server's
 * conditionCanReachChannel, with the AND/OR duality flipped to suit the
 * inverted question: an `all` reaches it only if every branch can, an `any`
 * if any branch can, a `not` conservatively can, a `channel` leaf only if it
 * names it, and any other leaf or an empty condition can.
 */
export function conditionCanReachChannel(c: Raw, ch: string): boolean {
  if (Array.isArray(c.all) && c.all.length > 0) {
    return c.all.every(
      (sub) => isObject(sub) && conditionCanReachChannel(sub, ch),
    );
  }
  if (Array.isArray(c.any) && c.any.length > 0) {
    return c.any.some(
      (sub) => isObject(sub) && conditionCanReachChannel(sub, ch),
    );
  }
  if (isObject(c.not)) return true;
  const channels = strings(c.channel);
  if (channels && channels.length > 0) return channels.includes(ch);
  return true;
}

function conditionIsEmpty(c: Raw): boolean {
  return setKeys(c).length === 0;
}

/** Whether the modifier can be turned on for the rule as currently built. */
export function modifierAllowed(
  state: EditorState,
  safe: readonly string[],
): boolean {
  return conditionIsChannelSafe(buildMatch(state), new Set(safe));
}

// --- Justification reasons -------------------------------------------------

/** Reasons an author can pick for a Justify prompt with one click. */
export const SUGGESTED_REASONS = [
  "Business need, approved by manager",
  "Sending to the customer it belongs to",
  "False positive",
  "Other (explain)",
] as const;

/** The server's bounds on action.reasons (internal/server/api/policies.go). */
export const MAX_REASONS = 8;
export const MAX_REASON_LENGTH = 120;

/** What the server would refuse in a reasons list, in the form's words. */
export function reasonProblems(reasons: readonly string[]): string[] {
  const problems: string[] = [];
  if (reasons.length > MAX_REASONS) {
    problems.push(`A justify prompt can offer at most ${MAX_REASONS} reasons.`);
  }
  const seen = new Set<string>();
  for (const r of reasons) {
    if (!r.trim()) {
      problems.push("A reason is blank.");
      continue;
    }
    if (r !== r.trim()) {
      problems.push(`“${r}” has spaces at its start or end.`);
    }
    if (r.length > MAX_REASON_LENGTH) {
      problems.push(
        `“${r.slice(0, 40)}…” is longer than ${MAX_REASON_LENGTH} characters.`,
      );
    }
    // eslint-disable-next-line no-control-regex
    if (/[\u0000-\u001f\u007f]/.test(r)) {
      problems.push(`“${r}” contains a line break or control character.`);
    }
    const key = r.toLowerCase();
    if (seen.has(key)) problems.push(`“${r}” is listed twice.`);
    seen.add(key);
  }
  return problems;
}

// --- Validation, mirroring the server's validate() -------------------------

/**
 * The editor's three steps: what data, where and who, and what happens.
 * Every problem belongs to one, so the step header can say where to look.
 */
export const EDITOR_STEPS = ["what", "where", "then"] as const;
export type EditorStep = (typeof EDITOR_STEPS)[number];

export const STEP_LABELS: Record<EditorStep, string> = {
  what: "What",
  where: "Where & who",
  then: "What happens",
};

export interface StepProblem {
  step: EditorStep;
  message: string;
}

/**
 * What the server would refuse this document for, in the form's own words
 * and before the request is made. The name is checked by the caller, because
 * a simulation runs fine without one.
 */
export function documentProblems(
  state: EditorState,
  ceilings: Record<string, number> = {},
): string[] {
  return stepProblems(state, ceilings).map((p) => p.message);
}

/** The problems on one step. */
export function problemsOnStep(
  state: EditorState,
  step: EditorStep,
  ceilings: Record<string, number> = {},
): string[] {
  return stepProblems(state, ceilings)
    .filter((p) => p.step === step)
    .map((p) => p.message);
}

/** The first step with a problem, or undefined when the rule is ready. */
export function firstStepWithProblems(
  state: EditorState,
  ceilings: Record<string, number> = {},
): EditorStep | undefined {
  const steps = new Set(stepProblems(state, ceilings).map((p) => p.step));
  return EDITOR_STEPS.find((s) => steps.has(s));
}

/** Every problem, tagged with the step whose controls fix it. */
export function stepProblems(
  state: EditorState,
  ceilings: Record<string, number> = {},
): StepProblem[] {
  const out: StepProblem[] = [];
  const add = (step: EditorStep, message: string) =>
    out.push({ step, message });
  const match = buildMatch(state);

  if (state.detectors.some((r) => !r.detector)) {
    add(
      "what",
      "Pick a detector for every detector row, or remove the empty row.",
    );
  }
  if (conditionIsEmpty(match)) {
    add(
      "where",
      "Add at least one condition. A policy with no conditions would never fire.",
    );
  }
  if (!POLICY_VERDICTS.some((v) => v.value === state.verdict)) {
    add("then", `"${state.verdict}" is not a verdict the server accepts.`);
  }
  for (const message of contextProblems(state)) add("where", message);
  if (state.captureEvidence === "full") {
    add(
      "then",
      "Full evidence capture is not available yet: it would store regulated identifiers in plaintext. Use redacted, which keeps masked values only.",
    );
  } else if (
    !["", "none", "hash", "redacted"].includes(state.captureEvidence)
  ) {
    add(
      "then",
      `Evidence capture must be none, hash or redacted, not "${state.captureEvidence}".`,
    );
  }
  if (
    state.verdict === "justify" &&
    conditionCanReachChannel(match, "ai_response")
  ) {
    add(
      "then",
      "Justify cannot hold an AI response open: the reply has already rendered by the time the agent sees it, and the event would be lost rather than merely unenforced. Scope the channels away from ai_response or pick another verdict.",
    );
  }
  if (
    (state.verdict === "warn" || state.verdict === "justify") &&
    !conditionIsChannelSafe(match, new Set(PROMPT_SAFE_CHANNELS))
  ) {
    add(
      "then",
      `${state.verdict === "warn" ? "Warn shows the employee a notice" : "Justify asks the employee why"} only on the Browser upload, AI prompt, AI response and Email channels; anywhere else, such as USB or print, the server refuses it. Scope the channels to those, or pick Log only or Block.`,
    );
  }
  if (
    state.verdict === "approve" &&
    !conditionIsChannelSafe(match, new Set(APPROVE_SAFE_CHANNELS))
  ) {
    add(
      "then",
      "Approve only has approval machinery on the browser_upload, ai_prompt and print channels (a print job is held in the queue); elsewhere it silently resolves to allow. Scope the channels to those or pick another verdict.",
    );
  }
  if (
    state.sanitizeAttachment &&
    !conditionIsChannelSafe(match, new Set(SANITIZE_SAFE_CHANNELS))
  ) {
    add(
      "then",
      "Sanitise attachment only works on the browser_upload channel; elsewhere a file has nowhere synchronous to send a disarmed copy back to. Scope the channels to browser_upload or turn it off.",
    );
  }
  if (
    state.redactContent &&
    !conditionIsChannelSafe(match, new Set(REDACT_SAFE_CHANNELS))
  ) {
    add(
      "then",
      "Redact content only works on the ai_prompt and browser_upload channels; elsewhere the endpoint has nowhere synchronous to send the masked content back to. Scope the channels to those or turn it off.",
    );
  }
  if (state.redactContent && state.sanitizeAttachment) {
    add(
      "then",
      "Redact content and sanitise attachment cannot both be set on one rule: only the redaction would apply and the macro would still go through. Use two rules.",
    );
  }
  if (
    state.destinationKinds.some(
      (k) => !(DESTINATION_KINDS as readonly string[]).includes(k),
    )
  ) {
    add(
      "where",
      "A destination kind outside the known vocabulary matches nothing.",
    );
  }
  if (state.instead.length > 300 || /[\r\n]/.test(state.instead)) {
    add("then", "What to do instead is one line of at most 300 characters.");
  }
  if (state.approvedAITool.trim()) {
    if (!/^https:\/\/[^\s/]+/i.test(state.approvedAITool.trim())) {
      add("then", "The approved AI tool must be an https:// address.");
    }
    if (state.channels.length > 0 && !state.channels.includes("ai_prompt")) {
      add(
        "then",
        "An approved AI tool is offered only on AI prompts: add the AI prompt channel or clear it.",
      );
    }
  }
  if (state.detectors.some((r) => r.minConfidence > 1)) {
    add("what", "Minimum confidence is a fraction between 0 and 1.");
  }
  // The ceilings come from the server (GET /api/v1/content), which computes
  // them from the engine's own scoring; the server refuses the same thing.
  for (const r of state.detectors) {
    const ceiling = ceilings[r.detector];
    if (ceiling !== undefined && r.minConfidence > ceiling + 1e-9) {
      add(
        "what",
        `${detectorLabel(r.detector)} can score at most ${ceiling.toFixed(2)}, so a minimum confidence of ${r.minConfidence} means this rule would never fire. Leave it at 0 to use the detector's own threshold.`,
      );
    }
  }
  if (state.minSimilarity > 1) {
    add("what", "Minimum similarity is a fraction between 0 and 1.");
  }
  if (state.verdict === "justify") {
    for (const m of reasonProblems(state.reasons)) add("then", m);
  }
  return out;
}
