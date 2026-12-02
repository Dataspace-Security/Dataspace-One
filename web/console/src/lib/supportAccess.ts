import { request } from "./api";
import { absoluteTime } from "./format";

/*
 * Vendor support access: the owner's time-boxed grant that lets Dataspace
 * support (a platform operator) enter this workspace. Every sentence the
 * console says about it is here.
 *
 * What the server does (api/support_access.go, store/support_access.go):
 *
 *  - Off unless an owner grants it, for 1 hour, 1 day or 3 days, with a
 *    reason, behind a second-factor check. Granting again replaces the grant.
 *  - Support enters as "Dataspace support", an administrator who cannot view
 *    evidence, for at most an hour per entry and never past the grant. Each
 *    entry, and each refused attempt, is on this workspace's audit log.
 *  - Revoking ends the grant and signs out any support session now; a
 *    session also stops working when the grant expires.
 */

export type SupportGrantDuration = "1h" | "1d" | "3d";

export interface SupportAccess {
  granted_at: string | null;
  granted_by_email?: string;
  expires_at: string | null;
  reason: string;
  revoked_at?: string | null;
  revoked_by_email?: string;
  /** Set until the owner grants access or dismisses the upgrade notice. */
  notice_pending: boolean;
}

export interface SupportAccessState {
  support_access: SupportAccess;
  active: boolean;
}

const PATH = "/api/v1/support-access";

export const supportAccessApi = {
  get: () => request<SupportAccessState>(PATH),
  /** Owner only and stepped up: the first attempt is refused with
   *  step_up_required and the console's step-up prompt retries it. */
  grant: (duration: SupportGrantDuration, reason: string) =>
    request<SupportAccessState>(PATH, {
      method: "PUT",
      body: JSON.stringify({ duration, reason }),
    }),
  revoke: () => request<SupportAccessState>(PATH, { method: "DELETE" }),
  dismissNotice: () =>
    request<SupportAccessState>(`${PATH}/notice/dismiss`, { method: "POST" }),
};

export const SUPPORT_DURATIONS: readonly {
  value: SupportGrantDuration;
  label: string;
  hint: string;
}[] = [
  {
    value: "1h",
    label: "1 hour",
    hint: "Support can enter for the next hour.",
  },
  {
    value: "1d",
    label: "1 day",
    hint: "Support can enter for the next 24 hours.",
  },
  {
    value: "3d",
    label: "3 days",
    hint: "Support can enter for the next 72 hours, the longest grant.",
  },
];

export const SUPPORT_REASON_MIN = 10;

export const SUPPORT_TITLE = "Vendor support access";

export const SUPPORT_ABOUT =
  "Lets Dataspace support sign in to this workspace as an administrator who cannot view evidence, until the time you choose. Each entry is on the audit log with the support engineer's reason.";

/** The upgrade notice, for owners, until they grant or dismiss it. Shown
 *  on every visit until then, so it must not read as something that just
 *  happened on this page load. */
export const SUPPORT_NOTICE =
  "For your information: since a product update, vendor support access is opt-in, so Dataspace support can't enter this workspace until an owner grants it below.";

export const SUPPORT_OFF = "Off";

/** "On until 27 Nov 2026, 10:00:00, granted by owner@acme.example". */
export function supportStatus(state: SupportAccessState): string {
  const a = state.support_access;
  if (!state.active || !a.expires_at) return SUPPORT_OFF;
  const by = a.granted_by_email ? `, granted by ${a.granted_by_email}` : "";
  return `On until ${absoluteTime(a.expires_at)}${by}`;
}

export const SUPPORT_GRANT_TITLE = "Grant vendor support access";
export const SUPPORT_GRANT_BODY =
  "Dataspace support can enter this workspace until the grant ends or you revoke it. You'll confirm with your second factor.";
export const SUPPORT_REASON_LABEL = "Reason";
export const SUPPORT_REASON_REQUIRED = `Say why, in at least ${SUPPORT_REASON_MIN} characters.`;

export const SUPPORT_GRANTED = "Support access granted.";
export const SUPPORT_REVOKED =
  "Support access revoked; any support session in this workspace has ended.";

export const SUPPORT_OWNER_ONLY = "Only an owner can change this.";

/* --- Tooltips (one sentence each, the console tooltip rule) ------------- */

export const SUPPORT_STATUS_HINT =
  "Whether Dataspace support can enter this workspace now, until when, and which owner allowed it.";
export const SUPPORT_GRANT_HINT =
  "Asks for how long and why, then lets Dataspace support enter this workspace until then, after you confirm with your second factor.";
export const SUPPORT_REVOKE_HINT =
  "Ends the grant now and signs out any Dataspace support session in this workspace.";
export const SUPPORT_DISMISS_HINT =
  "Hides this notice; support access stays off until an owner grants it.";
export const SUPPORT_OWNER_ONLY_HINT =
  "Granting and revoking support access needs the owner role and a second-factor check.";
export const SUPPORT_REASON_HINT =
  "Kept with the grant on this workspace's audit log, and shown on this card while the grant lasts.";
export const SUPPORT_CONFIRM_HINT =
  "Grants access for the chosen time; you'll be asked for your second factor first.";
