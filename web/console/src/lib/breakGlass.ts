import type { BreakGlassGrant, QueuedBreakGlass } from "./api";

/**
 * Whether a break-glass request came back as a queued approval (the owner's
 * two-person rule is on: nothing elevated yet, a second person has to
 * approve) rather than a live grant.
 */
export function isQueuedBreakGlass(
  r: BreakGlassGrant | QueuedBreakGlass,
): r is QueuedBreakGlass {
  return (
    typeof r === "object" &&
    r !== null &&
    (r as { queued?: unknown }).queued === true
  );
}

/**
 * The Break-glass page's rules, as plain functions.
 *
 * The server's limits (internal/server/breakglass): a reason of at least
 * 15 characters, a window of at most 120 minutes (default 30), one live
 * grant per person, no extension. These numbers drive the form's
 * validation so the page refuses what the server would refuse, and they
 * live here so the tests can call both sides without rendering.
 */

/** Mirrors breakglass.MinReasonLen. */
export const MIN_REASON_LEN = 15;
/** Mirrors breakglass.MaxDuration. */
export const MAX_MINUTES = 120;
/** Mirrors breakglass.DefaultDuration. */
export const DEFAULT_MINUTES = 30;

export function reasonProblem(reason: string): string | undefined {
  const n = reason.trim().length;
  if (n === 0)
    return "A reason is required; it is kept on the grant and in the audit log.";
  if (n < MIN_REASON_LEN)
    return `At least ${MIN_REASON_LEN} characters (${n} given). The reason is what the owners are told, and what the audit log records.`;
  return undefined;
}

/** The window choices the form offers; the server still answers 400 past
 *  MAX_MINUTES, a custom field is only a convenience. */
export const DURATION_CHOICES: readonly { minutes: number; label: string }[] = [
  { minutes: 15, label: "15 minutes" },
  { minutes: 30, label: "30 minutes" },
  { minutes: 60, label: "1 hour" },
  { minutes: 120, label: "2 hours" },
];

/** Whether the grant is still live at `now`. */
export function isLive(g: BreakGlassGrant, now = new Date()): boolean {
  return !g.revoked_at && new Date(g.expires_at) > now;
}

/** The row's state: live (until when), ended (how), the two words a glance reads. */
export function grantState(
  g: BreakGlassGrant,
  now = new Date(),
): { live: boolean; label: string } {
  if (!g.revoked_at && new Date(g.expires_at) > now)
    return { live: true, label: "live" };
  if (g.end_reason === "expired" || !g.revoked_at)
    return { live: false, label: "expired" };
  return { live: false, label: "revoked" };
}

/** "Expires in 23m" for a live grant; "expired 2h ago" / "revoked by …"
 *  for an ended one. */
export function expiryLine(g: BreakGlassGrant, now = new Date()): string {
  const state = grantState(g, now);
  if (state.live) {
    const ms = new Date(g.expires_at).getTime() - now.getTime();
    const minutes = Math.ceil(ms / 60_000);
    return minutes <= 1 ? "expires in a minute" : `expires in ${minutes} min`;
  }
  const endedAt = g.revoked_at ?? g.expires_at;
  const ms = now.getTime() - new Date(endedAt).getTime();
  const minutes = Math.round(ms / 60_000);
  const when =
    minutes < 1
      ? "just now"
      : minutes < 60
        ? `${minutes}m ago`
        : minutes < 48 * 60
          ? `${Math.round(minutes / 60)}h ago`
          : new Date(endedAt).toLocaleDateString();
  return state.label === "expired" ? `expired ${when}` : `revoked ${when}`;
}

/** The revoke button's rule: the holder may end their own grant;
 *  breakglass.revoke (the owners) may end any. */
export function mayRevoke(
  g: BreakGlassGrant,
  sessionUserId: string,
  isOwner: boolean,
  now = new Date(),
): boolean {
  if (!isLive(g, now)) return false;
  return g.user_id === sessionUserId || isOwner;
}
