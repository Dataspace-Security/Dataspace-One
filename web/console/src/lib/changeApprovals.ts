import type { ChangeAction, ChangeApproval, ChangeApprovalStatus } from "./api";

/**
 * The Change approvals page's rules, as plain functions.
 *
 * What an action label and its parameters read as in one row are the
 * decisions that keep a decision queue scannable, and the server's
 * refusal reasons are the rest of the page: whether a row is still
 * decidable, and who may decide it. All of it lives here so the tests
 * call it without rendering.
 */

export const CHANGE_ACTIONS: readonly ChangeAction[] = [
  "enforcement.disable",
  "retention.change",
  "billing.change",
  "bundle.publish",
  "agent.secrets.rotate",
  "patch.expedite",
  // gaps-p8 (GC6)
  "role.grant_admin",
  "integration.change",
  // PRD 1.4
  "label.downgrade",
];

export const ACTION_LABEL: Record<ChangeAction, string> = {
  "enforcement.disable": "Turn enforcement off",
  "retention.change": "Change data retention",
  "billing.change": "Change the billing plan",
  "bundle.publish": "Publish policies",
  "agent.secrets.rotate": "Rotate all agent secrets",
  "patch.expedite": "Expedite a known-exploited patch",
  "breakglass.activate": "Break-glass elevation",
  "role.grant_admin": "Make someone an Owner or Admin",
  "integration.change": "Change an integration",
  "label.downgrade": "Lower a file's label",
};

/** Actions that are always two-person, so have no mode to set and are not
 *  in CHANGE_ACTIONS, but still appear in the queue. breakglass.activate's
 *  mode lives on the owner's sign-in settings, not on the per-action list,
 *  so it too has no setting to show. */
const ALWAYS_TWO_PERSON_LABEL: Record<string, string> = {
  "script.run.high": "Run a high-tier script",
  "breakglass.activate": "Break-glass elevation",
};

export function actionLabel(action: string): string {
  // Not in CHANGE_ACTIONS: it always needs a second person, so it has no
  // setting to show (internal/server/api/remote.go).
  if (action === "remote.unattended") return "Unattended remote session";
  const known = CHANGE_ACTIONS.find((a) => a === action);
  return known
    ? ACTION_LABEL[known]
    : (ALWAYS_TWO_PERSON_LABEL[action] ?? action);
}

/** The row's "change" column: the parameters, flattened to a readable line. */
export function paramsLine(a: ChangeApproval): string {
  const p = a.params as Record<string, string | number> | undefined;
  if (!p || typeof p !== "object") return "";
  // A rotation has no parameters: the action says it all.
  if (Object.keys(p).length === 0) return "";
  // gaps-p8: a replayed change (role grant, integration) carries its own
  // summary; a widen request names the rollout; a scoped rotation its scope.
  if ("route" in p && "summary" in p) return String(p.summary);
  if ("rollout_id" in p)
    return `widen policy bundle v${String(p.bundle_version)} past the pilot ring`;
  if ("resume_rollout_id" in p)
    return `resume policy bundle v${String(p.bundle_version)}'s paused rollout at the pilot ring`;
  if ("scope" in p) {
    if (p.scope === "schedule")
      return `turn on automatic rotation${p.every_days ? ` every ${p.every_days} days` : ""}`;
    if (p.scope === "codes") return "uninstall codes only";
    if (p.scope === "certificates") return "device certificates only";
  }
  if ("session_id" in p && "hostname" in p)
    return `connect to ${String(p.hostname)} with nobody there to ask`;
  if ("restore_from" in p)
    return `restore v${String(p.restore_from)}'s content as a new version`;
  if ("draft" in p) {
    const speed = String(p.speed ?? "standard");
    const n = Number(p.policies ?? 0);
    const scope = p.device_group_id ? "one device group" : "all devices";
    // The note is the request's reason, shown on its own line already.
    return `${speed} publish of ${n} ${n === 1 ? "policy" : "policies"} to ${scope}`;
  }
  if ("script_name" in p) {
    // A high-tier script run: the exact version, how, and on how many.
    const n = Number(p.devices ?? 0);
    const how = p.mode === "dry_run" ? "dry run" : "run";
    return `${how} ${String(p.script_name)} v${String(p.version)} on ${n} ${n === 1 ? "device" : "devices"}`;
  }
  if ("reason" in p && typeof p.reason === "string" && "minutes" in p) {
    // A break-glass elevation request: its reason, and the window the
    // requester asked for (0 is "the default the server picks").
    const m = Number(p.minutes ?? 0);
    return m === 0
      ? `${p.reason} · the default window`
      : `${p.reason} · up to ${m} minutes`;
  }
  if ("reason" in p && typeof p.reason === "string") return p.reason;
  if ("event_days" in p)
    return `events ${p.event_days}d · evidence ${p.evidence_days}d · incidents ${p.incident_days}d · lake ${p.lake_days}d`;
  if ("plan" in p) return `${p.plan} · ${String(p.cycle)}`;
  return JSON.stringify(p);
}

const VIA_PHRASE: Record<string, string> = {
  oidc: "their SSO sign-in",
  saml: "their SAML sign-in",
  scim: "the identity provider's SCIM push",
};

/**
 * M1: an Owner or Admin grant nobody typed -- filed in the person's own name
 * when an SSO sign-in or a SCIM push would have made them one. The row reads
 * "<person> would become an Admin through their SAML sign-in", not "<person>
 * wants to ...": they did not ask, and they can never approve it themselves.
 * Undefined for every other request.
 */
export function autoElevationLine(
  a: ChangeApproval,
  mine = false,
): string | undefined {
  if (a.action !== "role.grant_admin") return undefined;
  const p = a.params as Record<string, unknown> | undefined;
  if (!p || p.route !== "user.role" || typeof p.via !== "string")
    return undefined;
  const role = p.role === "owner" ? "an Owner" : "an Admin";
  return `would become ${role} through ${VIA_PHRASE[p.via] ?? p.via}. Filed automatically; until someone else approves, ${mine ? "you keep" : "they keep"} a lower role.`;
}

/** The three terminal-plus statuses the "recently decided" list shows. */
export const DECIDED_STATUSES: readonly ChangeApprovalStatus[] = [
  "approved",
  "denied",
  "cancelled",
  "approved_apply_failed",
];

/** What the History table lists: every decided row, plus the requests the
 *  server expired because nobody decided them in time. */
export const HISTORY_STATUSES: readonly ChangeApprovalStatus[] = [
  ...DECIDED_STATUSES,
  "expired",
];

/** When a History row ended: its decision, else (an expired request) its
 *  deadline. */
export function endedAt(a: ChangeApproval): string | undefined {
  return a.decided_at ?? (a.status === "expired" ? a.expires_at : undefined);
}

/** The Decision chip's word, capitalised as the mockup writes it. "denied"
 *  is "Rejected", the word this page's Reject button uses. */
export function decisionLabel(status: ChangeApprovalStatus): string {
  switch (status) {
    case "approved":
      return "Approved";
    case "denied":
      return "Rejected";
    case "expired":
      return "Expired";
    case "cancelled":
      return "Cancelled";
    case "approved_apply_failed":
      return "Approved, apply failed";
    case "pending":
      return "Pending";
    default:
      return statusLabel(status);
  }
}

/** A pending row is decidable only while it is still pending and unexpired. */
export function isDecidable(a: ChangeApproval, now = Date.now()): boolean {
  return a.status === "pending" && new Date(a.expires_at).getTime() > now;
}

/** StatusBadge's tones are too narrow for the vocabulary, so the page has
 *  its own: pending wants attention, failed is the one red, the rest read. */
export function statusTone(
  status: ChangeApprovalStatus,
): "good" | "warning" | "serious" | "critical" | "neutral" | "info" {
  switch (status) {
    case "pending":
      return "warning";
    case "approved":
      return "good";
    case "denied":
      return "serious";
    case "cancelled":
      return "neutral";
    case "approved_apply_failed":
      return "critical";
    default:
      return "neutral";
  }
}

export function statusLabel(status: ChangeApprovalStatus): string {
  return status.replace(/_/g, " ");
}

/**
 * Whether this person may decide the row: they hold a deciding role (the
 * list endpoint has admitted them), they are not the requester, and the
 * row is still decidable. The server says the same again -- this only
 * keeps the buttons honest.
 */
export function mayDecide(
  a: ChangeApproval,
  sessionUserId: string,
  now = Date.now(),
): boolean {
  return isDecidable(a, now) && a.requested_by !== sessionUserId;
}

/**
 * Whether a role may approve a request for `action`. Mirrors the server's
 * gatedPermission: approving applies the change, so the approver has to be
 * someone who could have made it. An analyst holds approval.decide but not
 * retention.change or the kill switch, so they may deny those and not approve.
 * The server answers for custom roles; this keeps the built-in buttons honest.
 */
export function mayApproveAction(role: string, action: string): boolean {
  switch (action) {
    // Round 4: any other member of the workspace, of any role, approves an
    // Owner/Admin grant (never the requester or the person promoted -- the
    // server's may_approve says that per row).
    case "role.grant_admin":
      return true;
    case "retention.change":
    case "enforcement.disable":
    case "billing.change":
    case "bundle.publish":
    case "agent.secrets.rotate":
    case "patch.expedite":
    case "breakglass.activate":
      return role === "owner" || role === "admin";
    default:
      return role !== "auditor";
  }
}

/**
 * What a gated endpoint answers (202) when the tenant requires a second
 * person for the action: nothing was applied, and a request is waiting.
 */
export interface PendingChange {
  approval_id: string;
  status: string;
  message?: string;
}

/** Whether a save came back as "queued for a second person", not "saved". */
export function isPendingChange(result: unknown): result is PendingChange {
  return (
    typeof result === "object" &&
    result !== null &&
    typeof (result as { approval_id?: unknown }).approval_id === "string"
  );
}

/** Mirrors the server's minimum (changeapproval.ErrReasonTooShort). */
export const GATED_REASON_MIN = 10;

/**
 * Why a reason cannot be sent with a gated change, or undefined when it can.
 * The server refuses a shorter one; saying so before the request is what
 * keeps the form from offering a Save that can only fail.
 */
export function gatedReasonProblem(reason: string): string | undefined {
  const n = reason.trim().length;
  if (n >= GATED_REASON_MIN) return undefined;
  return n === 0
    ? "A second person has to approve this change. Say why it is needed."
    : `The reason needs at least ${GATED_REASON_MIN} characters.`;
}
