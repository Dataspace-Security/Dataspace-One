import { createContext, useContext } from "react";
import { Link } from "react-router-dom";
import type { AccountState, PlanFeature } from "../lib/api";
import { planIncludes, planNoticeText } from "../lib/plan";
import { Notice } from "./ui";

/** The account state and the signed-in role, provided once by the shell so
 *  any page can ask what the plan includes without fetching it again. */
export const PlanContext = createContext<{
  account: AccountState | undefined;
  isOwner: boolean;
}>({ account: undefined, isOwner: false });

export function usePlanIncludes(feature: PlanFeature): boolean {
  return planIncludes(useContext(PlanContext).account, feature);
}

/** "SIEM export is on the Team plan…", shown at the top of a page whose
 *  feature the plan does not include; nothing otherwise. */
export function PlanNotice({ feature }: { feature: PlanFeature }) {
  const { account, isOwner } = useContext(PlanContext);
  if (planIncludes(account, feature)) return null;
  return (
    <Notice tone="warning">
      {planNoticeText(feature, isOwner)}
      {isOwner ? (
        <>
          {" "}
          <Link to="/billing">See plans</Link>
        </>
      ) : null}
    </Notice>
  );
}
