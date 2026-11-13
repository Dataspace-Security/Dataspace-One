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
];

export const ACTION_LABEL: Record<ChangeAction, string> = {
  "enforcement.disable": "Turn enforcement off",
  "retention.change": "Change data retention",
  "billing.change": "Change the billing plan",
};

export function actionLabel(action: string): string {
  const known = CHANGE_ACTIONS.find((a) => a === action);
  return known ? ACTION_LABEL[known] : action;
}

/** The row's "change" column: the parameters, flattened to a readable line. */
export function paramsLine(a: ChangeApproval): string {
  const p = a.params as Record<string, string | number> | undefined;
  if (!p || typeof p !== "object") return "";
  if ("reason" in p && typeof p.reason === "string") return p.reason;
  if ("event_days" in p)
    return `events ${p.event_days}d · evidence ${p.evidence_days}d · incidents ${p.incident_days}d · lake ${p.lake_days}d`;
  if ("plan" in p) return `${p.plan} · ${String(p.cycle)}`;
  return JSON.stringify(p);
}

/** The three terminal-plus statuses the "recently decided" list shows. */
export const DECIDED_STATUSES: readonly ChangeApprovalStatus[] = [
  "approved",
  "denied",
  "cancelled",
  "approved_apply_failed",
];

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
