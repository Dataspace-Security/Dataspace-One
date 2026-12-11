import type { AuditEntry } from "./api";
import { fullTime } from "./format";

/**
 * An audit entry's action as a plain sentence ("Requested a remote session
 * on ACME-BLR-005", "Changed retention: event 180 → 400 days"), for the
 * Audit log, a remote session's activity and Security controls' recent
 * changes.
 *
 * Every sentence is built only from the action key and the detail the
 * server recorded with the entry; nothing is guessed. Actions this file
 * does not name get a sentence made from the key itself
 * ("notification_route.delete" → "Deleted notification route"), and the
 * raw key always stays reachable next to it (tooltip, expanded row).
 */

/** A sentence in parts: plain text, and the names it mentions in bold. */
export type Part = string | { b: string };

type Detail = Record<string, unknown> | undefined;

const str = (d: Detail, k: string): string | undefined => {
  const v = d?.[k];
  if (typeof v === "string" && v.trim()) return v.trim();
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return undefined;
};

/** The fleet rings by number, as the Rollout page names them: the audit
 *  row records 0-4, a person reads "pilot". A name passes through. */
const RING_NAMES = ["pilot", "canary", "early", "broad", "general"];
export function ringName(ring: string | undefined): string | undefined {
  if (ring === undefined) return undefined;
  const n = Number(ring);
  return Number.isInteger(n) && RING_NAMES[n] ? RING_NAMES[n] : ring;
}

/** Words that are written as acronyms or proper names, not lower case. */
const ACRONYMS: Record<string, string> = {
  api: "API",
  rbac: "RBAC",
  scim: "SCIM",
  siem: "SIEM",
  sso: "SSO",
  saml: "SAML",
  oidc: "OIDC",
  dsar: "DSAR",
  fim: "FIM",
  totp: "TOTP",
  ip: "IP",
  mfa: "MFA",
  csv: "CSV",
  zip: "ZIP",
  pdf: "PDF",
  usb: "USB",
  kev: "KEV",
  url: "URL",
};

/** Lower-case words with the acronyms restored: "api key" → "API key". */
export function acronyms(text: string): string {
  return text.replace(/\b[a-z]+\b/g, (w) => ACRONYMS[w] ?? w);
}

/** "remote_connect" → "Remote connect"; "api_key" → "API key". */
export function words(key: string): string {
  const w = acronyms(key.replace(/[_.-]+/g, " ").trim());
  return w ? w[0]!.toUpperCase() + w.slice(1) : key;
}

/** The `{from, to}` day pairs that changed: "event 180 → 400 days". */
function retentionChanges(d: Detail): Part[] {
  const out: Part[] = [];
  const names: Record<string, string> = {
    event_days: "event",
    evidence_days: "evidence",
    incident_days: "incident",
    lake_days: "archive",
  };
  for (const [k, label] of Object.entries(names)) {
    const v = d?.[k];
    if (v && typeof v === "object" && "from" in v && "to" in v) {
      const { from, to } = v as { from: unknown; to: unknown };
      if (from !== to) {
        if (out.length) out.push(", ");
        out.push(`${label} `, { b: `${String(from)} → ${String(to)} days` });
      }
    }
  }
  return out;
}

const CONSENT_WORD: Record<string, string> = {
  accepted: "accepted a remote session",
  denied: "declined a remote session",
  timed_out: "did not answer a remote session request",
  unavailable: "could not be asked about a remote session",
  cancelled: "saw a remote session request cancelled",
};

function named(verb: string, fallback: string, d: Detail): Part[] {
  const name = str(d, "name") ?? str(d, "filename");
  return name ? [`${verb} `, { b: name }] : [fallback];
}

const who = (d: Detail) => str(d, "local_user") ?? "The person at the device";
const on = (d: Detail): Part[] => {
  const host = str(d, "hostname");
  return host ? [" on ", { b: host }] : [];
};

/** Hand-written sentences for the actions people look for most. */
const SENTENCES: Record<string, (d: Detail, e: AuditEntry) => Part[]> = {
  "remote.session.request": (d) => ["Requested a remote session", ...on(d)],
  "remote.session.dispatch": (d) => [
    "Connected an unattended remote session",
    ...on(d),
  ],
  "remote.session.approve": () => ["Approved an unattended remote session"],
  "remote.session.consent": (d) => {
    const verb = CONSENT_WORD[str(d, "outcome") ?? ""];
    if (!verb)
      return ["Recorded the answer to a remote session request", ...on(d)];
    return [{ b: who(d) }, ` ${verb}`, ...on(d)];
  },
  "remote.session.capability.granted": (d) => [
    { b: who(d) },
    ` allowed ${str(d, "capability") ?? "a capability"} in a remote session`,
  ],
  "remote.session.capability.revoked": (d) => [
    { b: who(d) },
    ` took back ${str(d, "capability") ?? "a capability"} in a remote session`,
  ],
  "remote.session.closed": (d) => ["Closed the remote session", ...on(d)],
  "remote.settings.update": () => ["Changed the remote connect settings"],
  "remote.device.tag": (d) => {
    const tag = str(d, "tag");
    return tag
      ? ["Tagged a device ", { b: tag }, " for remote connect"]
      : ["Removed a device's remote connect tag"];
  },
  "retention.configure": (d) => {
    const changes = retentionChanges(d);
    return changes.length
      ? ["Changed retention: ", ...changes]
      : ["Changed the retention windows"];
  },
  "retention.legal_hold": () => ["Placed a legal hold"],
  "retention.legal_hold_release": () => ["Released the legal hold"],
  "retention.swept": () => ["Deleted data past its retention window"],
  "retention.partition_dropped": () => [
    "Dropped event storage past its retention window",
  ],
  "retention.lake_swept": () => [
    "Deleted archived data past its retention window",
  ],
  "retention.activity_swept": () => [
    "Deleted archived activity past its retention window",
  ],
  "capability.enable": (_d, e) => [
    "Turned on ",
    { b: words(e.target_id ?? "a capability") },
  ],
  "capability.disable": (_d, e) => [
    "Turned off ",
    { b: words(e.target_id ?? "a capability") },
  ],
  "capability.options": (_d, e) => [
    "Changed the options of ",
    { b: words(e.target_id ?? "a capability") },
  ],
  // Says which way it went (D8): the row records from and to.
  "agent.tamper_protection": (d) =>
    d?.to === true
      ? ["Turned on tamper protection for the whole workspace"]
      : d?.to === false
        ? ["Turned off tamper protection for the whole workspace"]
        : ["Changed tamper protection for the whole workspace"],
  "agent.secrets.rotate": (d) => {
    const scope = str(d, "scope");
    if (scope === "codes") return ["Rotated the uninstall codes"];
    if (scope === "certificates") return ["Rotated the device certificates"];
    return ["Rotated every agent secret"];
  },
  "agent.security_policy": () => [
    "Changed the agent rotation schedule or update mode",
  ],
  "change_approval.policy": () => ["Changed the change approval rules"],
  // The Requests page's settings: how long a request waits, and who decides.
  "approval.settings": () => ["Changed the request settings"],
  "change_approval.configure": (d) => {
    const action = str(d, "action");
    return action
      ? ["Changed whether ", { b: action }, " needs a second approver"]
      : ["Changed what needs a second approver"];
  },
  "device.pin_ring": (d) => {
    const ring = ringName(str(d, "ring"));
    return ring
      ? ["Pinned a device to the ", { b: ring }, " ring"]
      : ["Pinned a device to a ring"];
  },
  "device.unpin_ring": () => ["Returned a device to its group's ring"],
  "device.query": () => ["Asked a device for its live status"],
  "device_control.reorder": () => ["Reordered the device control rules"],
  "deployment.activated": (d) =>
    d?.bypasses_maintenance_window === true
      ? [
          "Approved an emergency patch deployment that bypasses the maintenance window",
        ]
      : ["Approved a patch deployment"],
  "patch.install_halt": () => ["Stopped new patch installs for the workspace"],
  "patch.install_resume": () => ["Allowed patch installs to start again"],
  "patch.rule_created": (d) =>
    named("Created patch rule", "Created a patch rule", d),
  "patch.rule_updated": (d) =>
    named("Changed patch rule", "Changed a patch rule", d),
  "patch.rule_deleted": (d) =>
    named("Deleted patch rule", "Deleted a patch rule", d),
  "incident.resolve": () => ["Resolved an incident"],
  // The decision is the sentence, not a "Approve: true" detail (I-9).
  "approval.decide": (d) =>
    d?.approve === false
      ? ["Denied a request"]
      : d?.once === true
        ? ["Approved a request once"]
        : ["Approved a request"],
  "onboarding.dismiss": () => ["Hid the Get started checklist"],
  "onboarding.restore": () => ["Brought back the Get started checklist"],
  "incident.breach_notification_draft": () => [
    "Drafted a breach notification for an incident",
  ],
  "mail_addin.token_issue": () => ["Issued the Outlook add-in token"],
  "mail_addin.token_revoke": () => ["Revoked the Outlook add-in token"],
  "rollout.ring_skipped": (d) => {
    const ring = str(d, "ring");
    return ring
      ? ["Skipped the ", { b: ring }, " ring in a rollout"]
      : ["Skipped a ring in a rollout"];
  },
  "audit.export": (d) => [
    `Exported the audit log as ${(str(d, "format") ?? "csv").toUpperCase()}`,
  ],
  "remote.session.note": (d) => [
    "Added a note to the remote session",
    ...on(d),
  ],
  "remote.session.secure_attention": (d) => [
    "Sent Ctrl+Alt+Del",
    ...(str(d, "hostname") ? [" to ", { b: str(d, "hostname")! }] : []),
  ],
  "remote.session.paste": (d) => {
    const n = str(d, "chars");
    return [
      "Pasted text",
      ...(str(d, "hostname")
        ? [" to ", { b: str(d, "hostname")! }]
        : [" to the device"]),
      ...(n ? [` (${n} ${n === "1" ? "character" : "characters"})`] : []),
    ];
  },
  "compliance.owner_set": (d, e) => {
    const owner = str(e.after, "owner");
    const ref = str(d, "ref");
    return owner
      ? [
          "Made ",
          { b: owner },
          " the owner of ",
          ...(ref ? [{ b: ref }] : ["a control"]),
        ]
      : ["Cleared the owner of ", ...(ref ? [{ b: ref }] : ["a control"])];
  },
  "compliance.evidence_upload": (_d, e) =>
    named("Uploaded outside evidence", "Uploaded outside evidence", e.after),
  "compliance.evidence_download": (d) => {
    const f = str(d, "filename");
    return f
      ? ["Downloaded outside evidence ", { b: f }]
      : ["Downloaded outside evidence"];
  },
  "compliance.evidence_delete": (_d, e) =>
    named("Deleted outside evidence", "Deleted outside evidence", e.before),
  "report_pack.link_issue": () => ["Emailed a report pack download link"],
  "report_pack.link_create": (d) => {
    const label = str(d, "label");
    return label
      ? ["Made a share link to a report pack for ", { b: label }]
      : ["Made a share link to a report pack"];
  },
  "report_pack.link_revoke": (d) => {
    const who = str(d, "recipient");
    return who
      ? ["Revoked the report pack link for ", { b: who }]
      : ["Revoked a report pack link"];
  },
  "report_pack.link_download": () => [
    "A report pack was downloaded through its emailed link",
  ],
  "report_pack.settings": () => [
    "Changed how long report packs and links are kept",
  ],
  "notice.publish": (d) => {
    const v = str(d, "version");
    return v
      ? ["Published the employee notice ", { b: `v${v}` }]
      : ["Published the employee notice"];
  },
  "dsar.export_zip": () => ["Exported a person's data as a ZIP"],
  "device.uninstall_code.reveal": () => ["Was shown a device's uninstall code"],
  "device.tamper.acknowledge": () => ["Marked tamper reports as dealt with"],
  "agent_update.halt": () => ["Held the agent update"],
  "agent_update.auto_set": (d) =>
    str(d, "to") === "true"
      ? ["Turned automatic agent updates on"]
      : ["Turned automatic agent updates off"],
  "agent_update.auto_start": (d) => {
    const v = str(d, "version");
    return v
      ? ["Automatic agent updates started ", { b: v }, " in the pilot ring"]
      : ["Automatic agent updates started an agent update"];
  },
  "agent_update.auto_device_offer": (d) => {
    const v = str(d, "version");
    return v
      ? ["Offered ", { b: v }, " to the always-automatic devices"]
      : ["Offered an agent update to the always-automatic devices"];
  },
  "agent_update.device_now": (d) => {
    const v = str(d, "version");
    return v
      ? ["Updated a device's agent to ", { b: v }]
      : ["Updated a device's agent"];
  },
  "agent_update.device_mode": (d) => {
    const to = str(d, "to");
    return to === "hold"
      ? ["Held a device's agent at its version"]
      : to === "auto"
        ? ["Set a device's agent to update automatically"]
        : ["Set a device's agent to follow the workspace's updates"];
  },
  "identity.settings": () => ["Changed the sign-in security settings"],
  "signin.recovery_code_rotated": () => ["Made a new sign-in recovery code"],
  "mfa.reset": () => ["Reset a member's two-step sign-in"],
  "mfa.verify": () => ["Passed a two-step sign-in check"],
  "mfa.verify_failed": () => ["Failed a two-step sign-in check"],
  "break_glass.review": () => ["Reviewed a use of emergency access"],
  "break_glass.activate": () => ["Started emergency access"],
  "breakglass.activate": () => ["Started emergency access"],
  "breakglass.activated": () => ["Started emergency access"],
  "break_glass.expire": () => ["Emergency access ran out"],
  "breakglass.ended": () => ["Emergency access ended"],
  "break_glass.revoke": () => ["Ended someone's emergency access"],
  "breakglass.revoke": () => ["Ended someone's emergency access"],
  "breakglass.request": () => ["Asked for emergency access"],
  "breakglass.requested": () => ["Asked for emergency access"],
  "breakglass.view": () => ["Viewed emergency access"],
  "report_schedule.run": (d) =>
    named("Ran report schedule", "Ran a report schedule", d),
  "policy.create": (d) => named("Created policy", "Created a policy", d),
  "policy.update": (d) => named("Changed policy", "Changed a policy", d),
  "policy.restore": (d) => {
    const from = str(d, "restored_version");
    const name = str(d, "name");
    const what: Part[] = name ? [{ b: name }] : ["a policy"];
    return from
      ? ["Restored ", ...what, ` to its v${from} rule`]
      : ["Restored an earlier version of ", ...what];
  },
  "policy.delete": (d) => named("Deleted policy", "Deleted a policy", d),
  "policy.import": () => ["Imported policies"],
  "policy.stage": (d) =>
    named("Changed the stage of policy", "Changed a policy's stage", d),
  "bundle.publish": () => ["Published the policy bundle"],
  "evidence.view": () => ["Viewed match evidence"],
  "evidence.denied": () => ["Was refused match evidence"],
  "authz.denied": () => ["Was refused an action their role does not allow"],
  "compliance.snapshot": () => ["Took a compliance snapshot"],
  "report_pack.generate": () => ["Generated a report pack"],
  "report_pack.download": () => ["Downloaded a report pack"],
  "dsar.export": () => ["Searched for a person's data"],
  "dsar.summary": () => ["Downloaded a person's data summary"],
  "dsar.erase": () => ["Erased a person's data"],
  "notice.update": () => ["Changed the employee notice"],
  "session.create": () => ["Signed in"],
  "stepup.authorise": () => ["Confirmed their identity again (step-up)"],
  "invitation.create": (d) => {
    const email = str(d, "email");
    return email ? ["Invited ", { b: email }] : ["Sent an invitation"];
  },
  "device.retire": () => ["Retired a device"],
  "device.remove_agent": () => ["Asked an agent to uninstall itself"],
  "device.enroll": () => ["Enrolled a device"],
  "incident.assign": () => ["Assigned an incident"],
  "incident.status": () => ["Changed an incident's status"],
  "incident.note": () => ["Added a note to an incident"],
};

/** Past-tense verbs for the last part of an action key. */
const VERBS: Record<string, string> = {
  create: "Created",
  created: "Created",
  update: "Changed",
  updated: "Changed",
  delete: "Deleted",
  deleted: "Deleted",
  remove: "Removed",
  enable: "Turned on",
  disable: "Turned off",
  configure: "Configured",
  revoke: "Revoked",
  rotate: "Rotated",
  rotated: "Rotated",
  publish: "Published",
  approve: "Approved",
  approved: "Approved",
  deny: "Denied",
  cancel: "Cancelled",
  cancelled: "Cancelled",
  test: "Tested",
  put: "Saved",
  upload: "Uploaded",
  view: "Viewed",
  download: "Downloaded",
  export: "Exported",
  exported: "Exported",
  grant: "Granted",
  assign: "Assigned",
  assigned: "Assigned",
  halt: "Held",
  promote: "Promoted",
  rollback: "Rolled back",
  start: "Started",
  restore: "Restored",
  reinstate: "Reinstated",
  suspend: "Suspended",
  resend: "Resent",
  retire: "Retired",
  issue: "Issued",
  acknowledge: "Acknowledged",
  escalate: "Escalated",
  tag: "Tagged",
  untag: "Untagged",
  isolate: "Isolated",
  release: "Released",
  run: "Ran",
  archive: "Archived",
  request: "Requested",
  reveal: "Revealed",
  set: "Set",
  clear: "Cleared",
  dismiss: "Dismissed",
  generate: "Generated",
  activate: "Activated",
  expire: "Expired",
  add: "Added",
  pause: "Paused",
  resume: "Resumed",
  confirm: "Confirmed",
  notify: "Notified",
  reject: "Rejected",
  sign_in: "Signed in",
  sign_out: "Signed out",
  enter: "Entered",
  decide: "Decided",
  verify: "Verified",
  review: "Reviewed",
  enrol: "Enrolled",
};

/** The action as a sentence, in parts. */
export function actionParts(e: AuditEntry): Part[] {
  const known = SENTENCES[e.action];
  if (known) return known(e.detail, e);
  const segs = e.action.split(".").filter(Boolean);
  if (segs.length === 0) return [e.action];
  const last = segs[segs.length - 1]!;
  let verb = VERBS[last];
  let object = acronyms(segs.slice(0, -1).join(" ").replace(/_/g, " "));
  if (!verb && last.includes("_")) {
    // "rule_created": the verb is the last word of the last part.
    const bits = last.split("_");
    const v = VERBS[bits[bits.length - 1]!];
    if (v) {
      verb = v;
      object = acronyms(
        [...segs.slice(0, -1), ...bits.slice(0, -1)]
          .join(" ")
          .replace(/_/g, " "),
      );
    }
  }
  if (verb && object) return [`${verb} ${object}`];
  // No verb we know: the key's own words, so the sentence never claims
  // more than the key says.
  return [words(segs.join(" · ").replace(/_/g, " "))];
}

/** The action as one plain string (for search, tooltips and tests). */
export function actionSentence(e: AuditEntry): string {
  return actionParts(e)
    .map((p) => (typeof p === "string" ? p : p.b))
    .join("");
}

/** The detail shapes a sentence varies on, beyond "nothing recorded":
 *  tamper protection says which way it went. */
const PROBE_DETAILS: Detail[] = [undefined, { to: true }, { to: false }];

/**
 * AUD-1: the actions whose sentence, as this file words it, contains the
 * search, from the candidates (the workspace's own actions) and every
 * action with a hand-written sentence. The server matches the names,
 * reasons and other recorded detail itself; it cannot know that the
 * console words mfa.totp_remove "Removed MFA TOTP", so the Audit log
 * sends these alongside the search (q_actions). Only the fixed words of a
 * sentence are compared: the names in it come from the detail, which the
 * server searches. Empty for a search under 3 characters, which would
 * match almost every action.
 */
export function actionsWorded(
  q: string,
  candidates: Iterable<string> = [],
): string[] {
  const needle = q.trim().toLowerCase();
  if (needle.length < 3) return [];
  const all = new Set<string>([...Object.keys(SENTENCES), ...candidates]);
  const out: string[] = [];
  for (const action of all) {
    const hit = PROBE_DETAILS.some((detail) =>
      actionSentence({ action, detail } as AuditEntry)
        .toLowerCase()
        .includes(needle),
    );
    if (hit) out.push(action);
    if (out.length >= 300) break;
  }
  return out.sort();
}

/** The sentence with its first letter lowered, to follow a name
 *  ("Samiran turned on Remote connect"). A sentence that starts with a
 *  bold name is left as it is. */
export function lowerFirst(parts: Part[]): Part[] {
  const [first, ...rest] = parts;
  if (typeof first !== "string" || !first) return parts;
  return [first[0]!.toLowerCase() + first.slice(1), ...rest];
}

/** The category an action belongs to, from its key's first part
 *  ("remote.session.request" → "remote"), for the Action type filter. */
export function actionCategory(action: string): string {
  return action.split(".")[0] ?? action;
}

/** Detail keys that are identifiers or bookkeeping, not something a reader
 *  of the sub-line needs. They stay in the expanded row's JSON. */
const QUIET_KEYS = new Set([
  "step_up",
  "elevation_grant",
  "device_id",
  "user_id",
  "tenant_id",
  "session_id",
  "policy_id",
  "id",
  "hash",
  "sha256",
  "token_hash",
  "filters",
  "local_user",
  "technician",
  "hostname",
  "outcome",
  "note",
]);

/** Ids an Audit log page resolved to names (the list's `names`): a
 *  person's email, a device's hostname, a policy's name, INC-0006. */
export type AuditNames = Readonly<Record<string, string>>;

function phraseValue(v: unknown, names?: AuditNames): string | undefined {
  if (v === null || v === undefined || v === "") return undefined;
  if (typeof v === "boolean") return v ? "yes" : "no";
  if (typeof v === "number") return v.toLocaleString();
  if (typeof v === "string") {
    // AUD-2: a recorded time in the console's format, an id by its name.
    if (ISO_TIME.test(v)) return fullTime(v) || v;
    const named = names?.[v];
    if (named) return named;
    return v.length > 60 ? `${v.slice(0, 57)}…` : v;
  }
  if (Array.isArray(v)) {
    const items = v
      .map((x) => phraseValue(x, names))
      .filter((x): x is string => Boolean(x));
    if (items.length === 0) return undefined;
    return items.length > 3
      ? `${items.slice(0, 3).join(", ")} +${items.length - 3}`
      : items.join(", ");
  }
  if (typeof v === "object" && "from" in v && "to" in v) {
    const { from, to } = v as { from: unknown; to: unknown };
    return `${phraseValue(from, names) ?? "none"} → ${phraseValue(to, names) ?? "none"}`;
  }
  return undefined;
}

/**
 * A short human line under an entry's sentence ("Reason: Excel add-in
 * crashes · Capability: control"), built only from what the detail holds.
 * Identifiers and bookkeeping keys are left to the expanded row; nested
 * objects that are not a from/to pair are skipped rather than dumped.
 */
export function detailLine(e: AuditEntry, max = 3, names?: AuditNames): string {
  const d = e.detail;
  if (!d) return "";
  const parts: string[] = [];
  const reason = typeof d.reason === "string" ? d.reason.trim() : "";
  if (reason)
    parts.push(`“${reason.length > 60 ? `${reason.slice(0, 57)}…` : reason}”`);
  for (const [k, v] of Object.entries(d)) {
    if (parts.length >= max) break;
    if (
      k === "reason" ||
      QUIET_KEYS.has(k) ||
      k.endsWith("_id") ||
      k.endsWith("_ids")
    )
      continue;
    const text = phraseValue(v, names);
    if (!text) continue;
    parts.push(`${words(k)}: ${text}`);
  }
  return parts.join(" · ");
}

/** An entry's target as the Audit log shows it: the kind in words and the
 *  name the page resolved ("incident · INC-0006", "member ·
 *  meera@acme.in"), or the name the detail recorded, or the id itself
 *  (AUD-2). Undefined when the entry has no target. */
export function auditTargetText(
  e: AuditEntry,
  names?: AuditNames,
): string | undefined {
  const type = e.target_type ?? "";
  if (!type) return undefined;
  const noun =
    TARGET_NOUNS[type] ?? acronyms(type.toLowerCase().replace(/[_.-]+/g, " "));
  const id = e.target_id ?? "";
  if (!id) return noun;
  const recorded = UUID_RE.test(id)
    ? (str(e.detail, "name") ??
      str(e.detail, "hostname") ??
      str(e.detail, "email"))
    : undefined;
  return `${noun} · ${names?.[id] ?? recorded ?? id}`;
}

/* --- One person's own activity (My activity, I-9) ------------------------ */

/** What an entry acted on, as a person reads it, and where it opens. */
export interface AuditTarget {
  /** The kind, in words: "incident", "request", "fingerprint". */
  noun: string;
  /** Its name when the entry has one, else the id's first eight. */
  name: string;
  /** The console page that shows it, when there is one. */
  to?: string;
}

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const TARGET_NOUNS: Record<string, string> = {
  approval_request: "request",
  custom_detector: "detector",
  tenant_domain: "domain",
  user: "member",
  rbac_role: "role",
  service_account_token: "API key",
  enrollment_token: "enrollment token",
  siem_destination: "SIEM destination",
  ticketing_destination: "ticketing destination",
  notification_route: "alert route",
  webhook_endpoint: "webhook",
  policy_bundle: "policy bundle",
};

/** The page an entry's target opens on, by its kind; ids only. */
function targetLink(type: string, id: string): string | undefined {
  const enc = encodeURIComponent(id);
  switch (type) {
    case "incident":
      return `/incidents/${enc}`;
    case "approval_request":
      return `/approvals?id=${enc}`;
    case "device":
      return `/devices/${enc}`;
    case "enrollment_token":
      return "/devices/add#enrollment-tokens";
    case "policy":
      return `/policies?edit=${enc}`;
    case "remote_session":
      return `/remote/${enc}`;
    default:
      return undefined;
  }
}

/**
 * What an entry acted on, from its own target and detail: the name the
 * detail recorded (a policy's or a domain's), or the target id itself when
 * it is a name (a fingerprint, a detector's slug), or the id's first eight
 * with a link to its page. Undefined for workspace-wide actions.
 */
export function auditTarget(e: AuditEntry): AuditTarget | undefined {
  // Enrollment tokens were audited with target type "device" before the
  // server named them; read them as what they are, so the link does not
  // open a device page for a token id.
  const type = e.action?.startsWith("enrollment_token.")
    ? "enrollment_token"
    : (e.target_type ?? "");
  const id = e.target_id ?? "";
  if (!type || !id || type === "tenant" || type === "session") return undefined;
  const isId = UUID_RE.test(id);
  const named =
    str(e.detail, "name") ??
    str(e.detail, "label") ??
    str(e.detail, "domain") ??
    str(e.detail, "hostname") ??
    str(e.detail, "email") ??
    str(e.detail, "filename");
  return {
    noun: TARGET_NOUNS[type] ?? words(type).toLowerCase(),
    name: named ?? (isId ? id.slice(0, 8) : id),
    to: isId ? targetLink(type, id) : undefined,
  };
}

const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/;

/** A detail value as words, or undefined when it is not worth a reader's
 *  time on this line (nested settings beyond a from/to pair). */
function activityValue(
  v: unknown,
  time: (iso: string) => string,
): string | undefined {
  if (typeof v === "string" && ISO_TIME.test(v)) return time(v);
  return phraseValue(v);
}

/** The settings that changed between a {from, to} pair of objects:
 *  "expiry hours 48 → 24". */
function settingsChanges(from: unknown, to: unknown): string | undefined {
  if (!from || !to || typeof from !== "object" || typeof to !== "object")
    return undefined;
  const a = from as Record<string, unknown>;
  const b = to as Record<string, unknown>;
  const changed = [...new Set([...Object.keys(a), ...Object.keys(b)])].filter(
    (k) => JSON.stringify(a[k]) !== JSON.stringify(b[k]),
  );
  if (changed.length === 0) return "no setting changed";
  return changed
    .slice(0, 3)
    .map(
      (k) =>
        `${words(k).toLowerCase()} ${phraseValue(a[k]) ?? "none"} → ${phraseValue(b[k]) ?? "none"}`,
    )
    .join(", ")
    .concat(changed.length > 3 ? ` and ${changed.length - 3} more` : "");
}

/** Detail keys the sentence or the target already says. */
const SAID_BY_SENTENCE: Record<string, string[]> = {
  "approval.decide": ["approve", "once"],
};

/**
 * One person's own action detail as a short human line (My activity):
 * the reason first, then up to three facts. Hashes, ids and bookkeeping are
 * left out, times are written the console's way, a settings change says
 * what changed ("expiry hours 48 → 24"), and nested figures (a health
 * report) are left to the Audit log rather than dumped here.
 */
export function activityDetail(
  e: AuditEntry,
  time: (iso: string) => string,
  max = 3,
): string {
  const d = e.detail;
  if (!d) return "";
  const said = new Set([
    ...(SAID_BY_SENTENCE[e.action] ?? []),
    "name",
    "domain",
    "hostname",
    "email",
    "filename",
  ]);
  const parts: string[] = [];
  const reason = typeof d.reason === "string" ? d.reason.trim() : "";
  if (reason)
    parts.push(`“${reason.length > 80 ? `${reason.slice(0, 77)}…` : reason}”`);
  if (
    "from" in d &&
    "to" in d &&
    typeof d.from === "object" &&
    typeof d.to === "object"
  ) {
    const changes = settingsChanges(d.from, d.to);
    if (changes) parts.push(changes.charAt(0).toUpperCase() + changes.slice(1));
  }
  for (const [k, v] of Object.entries(d)) {
    if (parts.length >= max) break;
    if (
      k === "reason" ||
      k === "from" ||
      k === "to" ||
      said.has(k) ||
      QUIET_KEYS.has(k)
    )
      continue;
    if (
      k.endsWith("_id") ||
      k.endsWith("_ids") ||
      k.endsWith("_hash") ||
      k === "bulk"
    )
      continue;
    const text = activityValue(v, time);
    if (!text) continue;
    const label =
      k === "ring" || k.endsWith("_ring") ? (ringName(text) ?? text) : text;
    parts.push(`${words(k)}: ${label}`);
  }
  return parts.join(" · ");
}
