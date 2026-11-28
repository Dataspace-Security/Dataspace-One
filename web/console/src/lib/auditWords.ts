import type { AuditEntry } from "./api";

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

/** "remote_connect" → "Remote connect". */
export function words(key: string): string {
  const w = key.replace(/[_.-]+/g, " ").trim();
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
  const name = str(d, "name");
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
  "remote.session.dispatch": (d) => ["Connected an unattended remote session", ...on(d)],
  "remote.session.approve": () => ["Approved an unattended remote session"],
  "remote.session.consent": (d) => {
    const verb = CONSENT_WORD[str(d, "outcome") ?? ""];
    if (!verb) return ["Recorded the answer to a remote session request", ...on(d)];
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
  "retention.partition_dropped": () => ["Dropped event storage past its retention window"],
  "retention.lake_swept": () => ["Deleted archived data past its retention window"],
  "capability.enable": (_d, e) => ["Turned on ", { b: words(e.target_id ?? "a capability") }],
  "capability.disable": (_d, e) => ["Turned off ", { b: words(e.target_id ?? "a capability") }],
  "capability.options": (_d, e) => [
    "Changed the options of ",
    { b: words(e.target_id ?? "a capability") },
  ],
  "agent.tamper_protection": () => ["Changed tamper protection for the whole workspace"],
  "agent.secrets.rotate": () => ["Rotated every agent secret"],
  "device.uninstall_code.reveal": () => ["Was shown a device's uninstall code"],
  "device.tamper.acknowledge": () => ["Marked tamper reports as dealt with"],
  "agent_update.halt": () => ["Held the agent update"],
  "identity.settings": () => ["Changed the sign-in security settings"],
  "signin.recovery_code_rotated": () => ["Made a new sign-in recovery code"],
  "mfa.reset": () => ["Reset a member's two-step sign-in"],
  "policy.create": (d) => named("Created policy", "Created a policy", d),
  "policy.update": (d) => named("Changed policy", "Changed a policy", d),
  "policy.delete": (d) => named("Deleted policy", "Deleted a policy", d),
  "policy.import": () => ["Imported policies"],
  "policy.stage": (d) => named("Changed the stage of policy", "Changed a policy's stage", d),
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
  "device.enroll": () => ["Enrolled a device"],
  "incident.assign": () => ["Assigned an incident"],
  "incident.status": () => ["Changed an incident's status"],
  "incident.note": () => ["Added a note to an incident"],
};

/** Past-tense verbs for the last part of an action key. */
const VERBS: Record<string, string> = {
  create: "Created", created: "Created", update: "Changed", updated: "Changed",
  delete: "Deleted", deleted: "Deleted", remove: "Removed", enable: "Turned on",
  disable: "Turned off", configure: "Configured", revoke: "Revoked",
  rotate: "Rotated", rotated: "Rotated", publish: "Published", approve: "Approved",
  approved: "Approved", deny: "Denied", cancel: "Cancelled", cancelled: "Cancelled",
  test: "Tested", put: "Saved", upload: "Uploaded", view: "Viewed",
  download: "Downloaded", export: "Exported", exported: "Exported", grant: "Granted",
  assign: "Assigned", assigned: "Assigned", halt: "Held", promote: "Promoted",
  rollback: "Rolled back", start: "Started", restore: "Restored",
  reinstate: "Reinstated", suspend: "Suspended", resend: "Resent", retire: "Retired",
  issue: "Issued", acknowledge: "Acknowledged", escalate: "Escalated", tag: "Tagged",
  untag: "Untagged", isolate: "Isolated", release: "Released", run: "Ran",
  archive: "Archived", request: "Requested", reveal: "Revealed", set: "Set",
  clear: "Cleared", dismiss: "Dismissed", generate: "Generated",
  activate: "Activated", expire: "Expired", add: "Added", pause: "Paused",
  resume: "Resumed", confirm: "Confirmed", notify: "Notified", reject: "Rejected",
  sign_in: "Signed in", sign_out: "Signed out", enter: "Entered", decide: "Decided",
};

/** The action as a sentence, in parts. */
export function actionParts(e: AuditEntry): Part[] {
  const known = SENTENCES[e.action];
  if (known) return known(e.detail, e);
  const segs = e.action.split(".").filter(Boolean);
  if (segs.length === 0) return [e.action];
  const verb = VERBS[segs[segs.length - 1]!];
  const object = segs.slice(0, -1).join(" ").replace(/_/g, " ");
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
