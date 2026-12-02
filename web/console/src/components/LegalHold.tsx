import { api, type LegalHold } from "../lib/api";
import { legalHoldBanner } from "../lib/legalHold";
import { useAsync } from "../lib/useAsync";
import { Notice } from "./ui";

/** The legal hold banner, from a hold already read. Nothing when there is
 *  none, or while it is still loading. */
export function LegalHoldNotice({
  hold,
}: {
  hold: LegalHold | null | undefined;
}) {
  if (!hold) return null;
  return <Notice tone="info">{legalHoldBanner(hold)}</Notice>;
}

/** The banner for a page that does not read the hold itself (Incidents). A
 *  failed read shows nothing: the banner is a reminder, not the record. */
export function LegalHoldBanner({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const hold = useAsync(() => api.legalHold(), [], { onUnauthenticated });
  return <LegalHoldNotice hold={hold.data} />;
}
