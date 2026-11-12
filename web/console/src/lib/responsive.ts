import { Laptop, type LucideIcon } from "lucide-react";
import {
  PINNED,
  groupOf,
  groupsFor,
  matches,
  showsGroup,
  type NavContext,
  type NavItem,
} from "./nav";

/**
 * The three layouts the console shell takes, by viewport width.
 *
 * Below 900px it is a phone: the sidebar becomes a bottom tab bar and the
 * pages that are tables become card lists. From 900px to 1180px it is a
 * tablet: the sidebar collapses to an icon rail and the pages keep their
 * desktop shapes with one fewer column. Above that it is the desktop the
 * rest of the console was designed for.
 *
 * The numbers live here once, as data. The hook (useMediaQuery.ts) asks the
 * browser these exact queries and the stylesheet's media queries are written
 * from the same two numbers, so the DOM and the CSS cannot disagree about
 * where a phone ends. The queries avoid a shared edge: a 900px-wide window
 * is a tablet to both.
 */
export type Layout = "phone" | "tablet" | "desktop";

/** Widths strictly below this are a phone. */
export const PHONE_BELOW = 900;
/** Widths at or below this (and not a phone) are a tablet. */
export const TABLET_MAX = 1180;

export const PHONE_QUERY = `(max-width: ${PHONE_BELOW - 0.02}px)`;
export const TABLET_QUERY = `(min-width: ${PHONE_BELOW}px) and (max-width: ${TABLET_MAX}px)`;

export function layoutFor(width: number): Layout {
  if (width < PHONE_BELOW) return "phone";
  if (width <= TABLET_MAX) return "tablet";
  return "desktop";
}

/**
 * The phone's bottom tab bar: the three pinned pages plus the fleet, under
 * the board's shorter labels. Four tabs and a "More" is as many as 390px
 * fits at a readable size, so everything else goes into the sheet.
 */
export interface PhoneTab {
  to: string;
  label: string;
  icon: LucideIcon;
  end?: boolean;
}

const pinned = (to: string): NavItem => PINNED.find((i) => i.to === to)!;

export const PHONE_TABS: readonly PhoneTab[] = [
  { to: "/", label: "Overview", icon: pinned("/").icon, end: true },
  { to: "/incidents", label: "Incidents", icon: pinned("/incidents").icon },
  { to: "/approvals", label: "Approvals", icon: pinned("/approvals").icon },
  { to: "/devices", label: "Fleet", icon: Laptop },
];

/** The More tab's own id in activeTab's answer. */
export const MORE_TAB = "more";

/**
 * Which tab lights for a path.
 *
 * The Fleet tab stands for the whole Fleet group, so Events or Enrollment
 * opened from the sheet still show the person which part of the console
 * they are in. Any other page the sheet lists lights More; a path the
 * navigation does not know lights nothing.
 */
export function activeTab(path: string): string | undefined {
  const tab = PHONE_TABS.find((t) => matches(t, path));
  if (tab) return tab.to;
  const group = groupOf(path);
  if (group === "fleet") return "/devices";
  if (group) return MORE_TAB;
  return undefined;
}

export interface SheetGroup {
  id: string;
  label: string;
  items: readonly NavItem[];
}

/**
 * What the More sheet lists for a role: every group the sidebar would show
 * them, in sidebar order, minus the pages that already have a tab. A group
 * emptied by that (none today) is dropped rather than shown as a bare
 * heading, and a whole-group product gate (showsGroup) drops a pillar the
 * tenant has not purchased -- the phone sheet gates the Patcher pillar the
 * same way the desktop sidebar does. The per-item feature gate is applied
 * where the sheet renders its items (visibleItems with the same context).
 */
export function moreSheetGroups(
  role: string,
  ctx: NavContext = {},
): SheetGroup[] {
  const tabbed = new Set(PHONE_TABS.map((t) => t.to));
  return groupsFor(role)
    .filter((g) => showsGroup(g, ctx))
    .map((g) => ({
      id: g.id,
      label: g.label,
      items: g.items.filter((it) => !tabbed.has(it.to)),
    }))
    .filter((g) => g.items.length > 0);
}
