/**
 * The sign-in page's one rule that is worth testing without rendering: which
 * panel shows.
 *
 * The tab strip lists only the methods the deployment offers, and a tab that
 * is not offered must never be the one showing -- a stale "token" choice has
 * to fall back once the server stops offering the developer token. Owner
 * recovery is the exception: it is a panel, not a tab, reached from the link
 * under the single sign-on form, so it is never in the strip and must not be
 * discarded for that.
 */
export type LoginTab = "sso" | "local" | "ldap" | "otp" | "token" | "recovery";

export function activeLoginTab(
  chosen: LoginTab,
  offered: readonly LoginTab[],
): LoginTab {
  if (chosen === "recovery") return "recovery";
  if (offered.includes(chosen)) return chosen;
  return offered[0] ?? "sso";
}
