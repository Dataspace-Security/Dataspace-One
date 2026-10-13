/**
 * What the workspace's plan includes, as the pages ask it. The server
 * decides (internal/server/billing/entitlements.go) and refuses with 402
 * whatever this would have offered by mistake; these only decide what to
 * say up front, so nobody fills in a form the plan will not accept.
 */
import type { AccountState, PlanFeature } from "./api";

export const PLAN_FEATURE_NAMES: Record<PlanFeature, string> = {
  ai_prompt: "AI-prompt monitoring",
  edm: "Exact data matching",
  siem: "SIEM export",
  ticketing: "Ticketing",
  sso: "Single sign-on",
};

/** Whether the plan includes a feature. True until the account has
 *  answered, and on a server too old to say: never tell someone to upgrade
 *  on a guess. */
export function planIncludes(
  account: Pick<AccountState, "features"> | undefined,
  feature: PlanFeature,
): boolean {
  return account?.features?.[feature] ?? true;
}

/** The notice a page shows when the plan does not include its feature. */
export function planNoticeText(feature: PlanFeature, isOwner: boolean): string {
  // SSO is the exception: a provider set up before a downgrade keeps
  // signing people in (taking it away could lock a company out).
  const kept =
    feature === "sso"
      ? "A sign-in provider already set up keeps working; it cannot be changed."
      : "Anything already set up here is kept but paused.";
  const lead = `${PLAN_FEATURE_NAMES[feature]} is on the Team plan. ${kept}`;
  return isOwner ? lead : `${lead} An owner can upgrade under Billing & plan.`;
}
