/**
 * The status page's and the "What changed" panel's rules, as plain functions.
 *
 * Kept out of the components so the three decisions that matter -- which
 * component is worst, which releases a filter shows, and which releases a
 * person has not read -- are tested without rendering anything.
 */

import type { ReleaseEntry, ReleaseKind, StatusLevel } from "./api";

/** The three levels in order; a higher index is worse. */
export const STATUS_LEVELS: readonly StatusLevel[] = [
  "ok",
  "degraded",
  "outage",
];

/** The worst of several statuses: what the banner at the top says. An empty
 *  list is "ok" -- nothing is wrong when there is nothing to report on. */
export function worstOf(levels: readonly StatusLevel[]): StatusLevel {
  let worst = 0;
  for (const level of levels) {
    worst = Math.max(worst, STATUS_LEVELS.indexOf(level));
  }
  return STATUS_LEVELS[worst] ?? "ok";
}

/** The words on a component's pill. "Partial outage" rather than "Outage":
 *  agents keep enforcing from a cached bundle, so no cloud failure listed
 *  here stops protection on endpoints -- the page's own footnote. */
export function statusLabel(level: StatusLevel): string {
  switch (level) {
    case "ok":
      return "Operational";
    case "degraded":
      return "Degraded";
    case "outage":
      return "Partial outage";
  }
}

/** The badge tone a status takes -- the same three the rest of the console
 *  uses for good, warning and critical, so a degraded component reads the
 *  way a degraded destination does on the SIEM page. */
export function statusTone(
  level: StatusLevel,
): "good" | "warning" | "critical" {
  switch (level) {
    case "ok":
      return "good";
    case "degraded":
      return "warning";
    case "outage":
      return "critical";
  }
}

/** The banner's sentence. The region is named only when something is wrong:
 *  "All systems operational" needs no geography. */
export function overallLabel(level: StatusLevel, region: string): string {
  const where = region ? ` in ${region}` : "";
  switch (level) {
    case "ok":
      return "All systems operational";
    case "degraded":
      return `Degraded performance${where}`;
    case "outage":
      return `Partial outage${where}`;
  }
}

export type HistoryCell = StatusLevel | "none";

/** A sentence for the 90-cell strip's aria-label, since ninety coloured bars
 *  say nothing to a screen reader. */
export function historySummary(history: readonly HistoryCell[]): string {
  const counts = { ok: 0, degraded: 0, outage: 0, none: 0 };
  for (const cell of history) counts[cell] += 1;
  const parts = [`${counts.ok} operational`];
  if (counts.degraded) parts.push(`${counts.degraded} degraded`);
  if (counts.outage) parts.push(`${counts.outage} with an outage`);
  if (counts.none) parts.push(`${counts.none} with no data`);
  return `Last ${history.length} days: ${parts.join(", ")}`;
}

/** Uptime for the footnote under a pill: two decimals, or an em dash before
 *  the first sample has been recorded. Never a made-up 100. */
export function uptimeLabel(uptime: number | null): string {
  return uptime === null ? "—" : `${uptime.toFixed(2)}%`;
}

/** The pill on an incident. Resolved is good; investigating is the warning
 *  state; identified and monitoring are informational -- someone knows what
 *  it is and is watching it. */
export function incidentTone(
  state: string,
): "good" | "warning" | "info" | "neutral" {
  switch (state) {
    case "resolved":
      return "good";
    case "investigating":
      return "warning";
    case "identified":
    case "monitoring":
      return "info";
    default:
      return "neutral";
  }
}

/* --- What changed ------------------------------------------------------- */

export type ReleaseFilter = "all" | ReleaseKind;

export const RELEASE_FILTERS: readonly {
  value: ReleaseFilter;
  label: string;
}[] = [
  { value: "all", label: "All" },
  { value: "feature", label: "New" },
  { value: "security", label: "Security" },
  { value: "deprecation", label: "Deprecations" },
];

/** The words on an entry's kind pill, and its tone. */
export function kindLabel(kind: ReleaseKind): string {
  switch (kind) {
    case "feature":
      return "New";
    case "fix":
      return "Fixed";
    case "security":
      return "Security";
    case "deprecation":
      return "Deprecation";
  }
}

export function kindTone(
  kind: ReleaseKind,
): "info" | "good" | "critical" | "warning" {
  switch (kind) {
    case "feature":
      return "info";
    case "fix":
      return "good";
    case "security":
      return "critical";
    case "deprecation":
      return "warning";
  }
}

export function filterReleases(
  releases: readonly ReleaseEntry[],
  filter: ReleaseFilter,
): ReleaseEntry[] {
  return filter === "all"
    ? [...releases]
    : releases.filter((r) => r.kind === filter);
}

/**
 * Whether a release is unread.
 *
 * The list is newest first. Everything above the version the person last
 * marked read is unread; that version and everything below it is read. A
 * person who never marked anything has read nothing. A last-seen version
 * that is no longer in the list -- the notes were trimmed -- is treated as
 * older than everything shown, so nothing is wrongly hidden as read.
 */
export function isUnread(
  releases: readonly ReleaseEntry[],
  version: string,
  lastSeen: string,
): boolean {
  if (!lastSeen) return true;
  const seenAt = releases.findIndex((r) => r.version === lastSeen);
  if (seenAt === -1) return true;
  const at = releases.findIndex((r) => r.version === version);
  return at !== -1 && at < seenAt;
}

/** How many unread releases there are: the dot on the sidebar's version link
 *  shows when this is above zero. */
export function unreadCount(
  releases: readonly ReleaseEntry[],
  lastSeen: string,
): number {
  return releases.filter((r) => isUnread(releases, r.version, lastSeen)).length;
}
