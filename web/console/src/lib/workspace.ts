import type { LicenseState, SessionInfo } from "./api";

/**
 * What the top bar's workspace chip says.
 *
 * On a licensed (private) deployment the chip is the customer's name and the
 * seat count from the licence, so a fleet near its cap is visible on every
 * page and not only on the licence banner. On the multi-tenant service there
 * is no licence; the chip falls back to the tenant identifier, which is the
 * only workspace name the session carries today.
 */
export interface WorkspaceSummary {
  name: string;
  /** The small print after the name: seats, edition. Empty when unknown. */
  meta: string;
  /** "warn" within ten seats of the cap or over it; "neutral" otherwise. */
  tone: "neutral" | "warn";
  /** Sentence for the chip's title and label, for the hover and the screen reader. */
  title: string;
}

export const NEAR_CAP_SEATS = 10;

export function workspaceSummary(
  session: SessionInfo,
  license: LicenseState | null | undefined,
  /** The tenant's display name from GET /api/v1/tenant, when the caller
   *  may read it. Beats the identifier; loses to the licence's customer. */
  tenantName?: string,
): WorkspaceSummary {
  const fallback = tenantName?.trim() || session.tenant_id;
  if (!license?.licensed) {
    return {
      name: fallback,
      meta: "",
      tone: "neutral",
      title: `Workspace ${fallback}`,
    };
  }
  const name = license.customer?.trim() || fallback;
  const used = license.seats_used;
  const max = license.seats_max;
  const haveSeats = max > 0;
  const left = max - used;
  const nearCap = haveSeats && (license.over_seats || left <= NEAR_CAP_SEATS);
  const edition = license.edition
    ? license.edition[0]!.toUpperCase() + license.edition.slice(1)
    : "";
  const seats = haveSeats ? `${used}/${max}` : "";
  const meta = [edition, seats].filter(Boolean).join(" · ");
  const title = haveSeats
    ? left < 0
      ? `${name}: ${-left} device${-left === 1 ? "" : "s"} over the ${max}-seat licence`
      : `${name}: ${left} of ${max} seats free`
    : `Workspace ${name}`;
  return { name, meta, tone: nearCap ? "warn" : "neutral", title };
}

/** Fired on window with the new name (CustomEvent detail) after an owner
 *  renames the workspace, so the sidebar's chip follows without a reload. */
export const TENANT_RENAMED_EVENT = "dlp:tenant-renamed";
