import type { FimDay, FimGroup } from "./itOps";
import { fimKindLabel, fullySuppressed, suppressedLabel } from "./itOps";
import { csvCell } from "./csv";

/**
 * File integrity's change table (fim.html): one continuous table, a row per
 * file per day, with search, Change type and Device filters and a CSV of
 * what is shown -- all from the summary the page already loads.
 */

/** fim.html's Change badge: Created ok / Modified info / Deleted danger. */
export function changeBadge(kind: string): {
  label: string;
  tone: "success" | "info" | "danger" | "warning" | "neutral";
} {
  switch (kind) {
    case "created":
      return { label: "Created", tone: "success" };
    case "changed":
    case "modified":
      return { label: "Modified", tone: "info" };
    case "deleted":
      return { label: "Deleted", tone: "danger" };
    case "permissions":
      // A mode change with the content unchanged (gaps-p7).
      return { label: "Permissions", tone: "warning" };
  }
  return { label: fimKindLabel(kind), tone: "neutral" };
}

export interface FimFilter {
  q: string;
  kinds: string[];
  devices: string[];
}

export function matchesFilter(g: FimGroup, f: FimFilter): boolean {
  const q = f.q.trim().toLowerCase();
  return (
    (!q ||
      g.path.toLowerCase().includes(q) ||
      (g.hostname ?? "").toLowerCase().includes(q) ||
      g.device_id.toLowerCase().includes(q)) &&
    (f.kinds.length === 0 || f.kinds.includes(g.kind)) &&
    (f.devices.length === 0 || f.devices.includes(g.device_id))
  );
}

/** "Today, 10:42", "Yesterday, 09:10" or "25 Nov, 16:31". */
export function whenWords(iso: string, now = new Date()): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  const time = d.toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
  });
  const day = new Date(now);
  if (d.toDateString() === day.toDateString()) return `Today, ${time}`;
  day.setDate(day.getDate() - 1);
  if (d.toDateString() === day.toDateString()) return `Yesterday, ${time}`;
  return `${d.toLocaleDateString("en-GB", { day: "numeric", month: "short" })}, ${time}`;
}

/** The rows a day shows: the visible ones, plus updates-only ones when asked. */
export function dayRows(
  day: FimDay,
  f: FimFilter,
  withUpdates: boolean,
): FimGroup[] {
  return day.groups
    .filter((g) => withUpdates || !fullySuppressed(g))
    .filter((g) => matchesFilter(g, f));
}

/** The CSV of the changes shown: one line per file per day. */
export function fimCsv(
  days: FimDay[],
  f: FimFilter,
  withUpdates: boolean,
): string {
  const head = [
    "day",
    "last_change",
    "device",
    "path",
    "change",
    "category",
    "count",
    "by_updates",
  ];
  const lines: string[] = [head.join(",")];
  for (const day of days)
    for (const g of dayRows(day, f, withUpdates))
      lines.push(
        [
          day.day,
          g.last_at,
          g.hostname || g.device_id,
          g.path,
          changeBadge(g.kind).label,
          g.category,
          g.count,
          g.suppressed_count > 0
            ? `${g.suppressed_count} by ${suppressedLabel(g.suppressed)}`
            : "",
        ]
          // Paths and hostnames come from devices: the shared guard.
          .map(csvCell)
          .join(","),
      );
  return lines.join("\n") + "\n";
}
