import type { LucideIcon } from "lucide-react";
import {
  SECTIONS,
  groupsFor,
  sectionOf,
  showsGroup,
  type NavContext,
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
 * The phone's bottom tab bar: the six sections, the same as the sidebar.
 * Six tabs fit 390px at a readable size with short labels, so there is no
 * "More" sheet: a section's own pages are the tabs across the top of the
 * page, exactly as on a desktop.
 */
export interface PhoneTab {
  to: string;
  label: string;
  icon: LucideIcon;
  end?: boolean;
  id: string;
}

export function phoneTabsFor(role: string, ctx: NavContext = {}): PhoneTab[] {
  return groupsFor(role)
    .filter((s) => showsGroup(s, ctx))
    .map((s) => ({
      id: s.id,
      to: s.to,
      label: s.label,
      icon: s.icon,
      end: s.end,
    }));
}

/** Every section as a tab, for a role that sees them all. */
export const PHONE_TABS: readonly PhoneTab[] = SECTIONS.map((s) => ({
  id: s.id,
  to: s.to,
  label: s.label,
  icon: s.icon,
  end: s.end,
}));

/** Which tab lights for a path: the id of the section holding it. */
export function activeTab(path: string): string | undefined {
  return sectionOf(path)?.id;
}
