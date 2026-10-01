import type { WorkspaceRow } from "./api";
import { NEAR_CAP_SEATS } from "./workspace";

/**
 * The All workspaces page and the switcher, minus the rendering.
 *
 * Everything here is a function of the rows GET /api/v1/workspaces returns.
 * The attention rule, the tab filters and the totals are what a partner or
 * an MSP reads the page for, so they live where a test can pin them rather
 * than inside JSX.
 */

export type WorkspaceTab = "all" | "owner" | "attention";

export const WORKSPACE_TABS: readonly { value: WorkspaceTab; label: string }[] =
  [
    { value: "all", label: "All" },
    { value: "owner", label: "I own" },
    { value: "attention", label: "Needs attention" },
  ];

/** How many devices may go quiet before the fleet itself is the problem. */
export const NOT_REPORTING_ATTENTION = 10;

/** Up to two letters from the start of the name's words: "Acme India" is AI,
 *  "DLP Lab (sandbox)" is DL. */
export function initials(name: string): string {
  return name
    .split(/[\s(]+/)
    .filter(Boolean)
    .map((w) => w.charAt(0))
    .join("")
    .slice(0, 2)
    .toUpperCase();
}

/** Seats left under the cap, or null where nothing caps the fleet. */
export function seatsLeft(w: WorkspaceRow): number | null {
  return w.seats.max === null ? null : w.seats.max - w.seats.used;
}

/** Within ten seats of the cap, or over it. Never true without a cap. */
export function nearCap(w: WorkspaceRow): boolean {
  const left = seatsLeft(w);
  return left !== null && left <= NEAR_CAP_SEATS;
}

/** Enrolled devices that have not checked in within the reporting window. */
export function notReporting(w: WorkspaceRow): number {
  return Math.max(0, w.seats.used - w.reporting);
}

/**
 * A workspace that needs someone to look at it: an incident past its SLA, a
 * fleet about to stop enrolling, or more than ten devices gone quiet.
 */
export function needsAttention(w: WorkspaceRow): boolean {
  return (
    w.overdue_incidents > 0 ||
    nearCap(w) ||
    notReporting(w) > NOT_REPORTING_ATTENTION
  );
}

export function inTab(w: WorkspaceRow, tab: WorkspaceTab): boolean {
  switch (tab) {
    case "all":
      return true;
    case "owner":
      return w.role === "owner";
    case "attention":
      return needsAttention(w);
  }
}

export function filterByTab(
  rows: readonly WorkspaceRow[],
  tab: WorkspaceTab,
): WorkspaceRow[] {
  return rows.filter((w) => inTab(w, tab));
}

export function tabCounts(
  rows: readonly WorkspaceRow[],
): Record<WorkspaceTab, number> {
  return {
    all: rows.length,
    owner: filterByTab(rows, "owner").length,
    attention: filterByTab(rows, "attention").length,
  };
}

/** The switcher's search: name or slug, case-insensitive. Empty matches all. */
export function filterByQuery(
  rows: readonly WorkspaceRow[],
  query: string,
): WorkspaceRow[] {
  const q = query.trim().toLowerCase();
  if (!q) return [...rows];
  return rows.filter(
    (w) => w.name.toLowerCase().includes(q) || w.slug.toLowerCase().includes(q),
  );
}

export interface WorkspaceTotals {
  workspaces: number;
  owned: number;
  openIncidents: number;
  overdueIncidents: number;
  devices: number;
  notReporting: number;
  nearCap: number;
}

/** The four tiles. */
export function totals(rows: readonly WorkspaceRow[]): WorkspaceTotals {
  const t: WorkspaceTotals = {
    workspaces: rows.length,
    owned: 0,
    openIncidents: 0,
    overdueIncidents: 0,
    devices: 0,
    notReporting: 0,
    nearCap: 0,
  };
  for (const w of rows) {
    if (w.role === "owner") t.owned += 1;
    t.openIncidents += w.open_incidents;
    t.overdueIncidents += w.overdue_incidents;
    t.devices += w.seats.used;
    t.notReporting += notReporting(w);
    if (nearCap(w)) t.nearCap += 1;
  }
  return t;
}

export type BadgeTone = "good" | "warning" | "critical" | "neutral" | "info";

/** The open-incidents badge: none, a count, or a count with the overdue part
 *  in red. */
export function incidentBadge(w: WorkspaceRow): {
  tone: BadgeTone;
  label: string;
} {
  if (w.open_incidents === 0) return { tone: "neutral", label: "None" };
  if (w.overdue_incidents > 0) {
    return {
      tone: "critical",
      label: `${w.open_incidents} · ${w.overdue_incidents} overdue`,
    };
  }
  return { tone: "info", label: String(w.open_incidents) };
}

export function enforcementBadge(w: WorkspaceRow): {
  tone: BadgeTone;
  label: string;
} {
  switch (w.enforcement) {
    case "enforce":
      return { tone: "good", label: "Enforce" };
    case "monitor":
      return { tone: "warning", label: "Monitor" };
    default:
      return { tone: "neutral", label: "Off" };
  }
}

/** The seat bar's fill. Null when there is no cap to fill towards. */
export function seatPercent(w: WorkspaceRow): number | null {
  if (w.seats.max === null || w.seats.max <= 0) return null;
  return Math.min(100, Math.round((100 * w.seats.used) / w.seats.max));
}

/** "142/150" under a cap, "142" without one. */
export function seatLabel(w: WorkspaceRow): string {
  return w.seats.max === null
    ? String(w.seats.used)
    : `${w.seats.used}/${w.seats.max}`;
}

export function capitalize(s: string): string {
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : s;
}

/** The switcher row's small print: "Team · ap-south-1 · you are owner". */
export function switcherMeta(w: WorkspaceRow): string {
  return `${capitalize(w.plan)} · ${w.region} · you are ${w.role}`;
}

/**
 * Which of four avatar hues a workspace gets. Stable for a slug so the mark
 * does not change between the switcher and the page, and spread across the
 * four so neighbours in a list usually differ.
 */
export function hueOf(slug: string): 1 | 2 | 3 | 4 {
  let h = 0;
  for (let i = 0; i < slug.length; i += 1) {
    h = (h * 31 + slug.charCodeAt(i)) >>> 0;
  }
  return ((h % 4) + 1) as 1 | 2 | 3 | 4;
}
