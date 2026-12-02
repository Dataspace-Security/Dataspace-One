import { cn } from "@/lib/utils";
import type { ActivityBucket, Range, SeriesKey } from "@/lib/activityChart";
import { SERIES_LABELS } from "@/lib/activityChart";

/** One series row of the tooltip card, in the order to draw. */
export interface TooltipRow {
  key: SeriesKey;
  /** A CSS variable only — the ChartContainer maps it to --chart-N. */
  color: string;
  label: string;
  value: number;
}

/** "vs previous N …" wording per range (mirrors activityChart.previousLabel). */
export function vsLabelFor(range: Range): string {
  return range === "24h"
    ? "previous 24 h"
    : range === "7d"
      ? "previous 7 days"
      : "previous 30 days";
}

interface TooltipCardProps {
  heading: string;
  total: number;
  /** total − prevTotal, signed; undefined when there is no previous
   *  period to compare with (the line is left out, never invented). */
  delta?: number;
  /** What the delta compares against: "previous 7 days". */
  vsLabel: string;
  /** Visible series, largest first. Omitted for the single-series fallback,
   *  where the total already is the whole story. */
  rows?: TooltipRow[];
  className?: string;
}

/**
 * The one shared tooltip card (CHARTS-AND-MOTION §1): a heading, the big
 * total with its delta against the previous period, a hairline, and the
 * series rows sorted largest-first. Card background, border, 10 px radius.
 * The hover and focus tooltips both render this, so they can't drift apart.
 */
export function ActivityTooltipCard({
  heading,
  total,
  delta,
  vsLabel,
  rows,
  className,
}: TooltipCardProps) {
  const flat = delta === 0;
  return (
    <div
      data-slot="activity-tooltip-card"
      className={cn(
        "grid min-w-[9.5rem] gap-1.5 rounded-[10px] border border-border bg-card p-3 shadow-md",
        className,
      )}
    >
      <div className="text-xs font-medium text-foreground">{heading}</div>
      <div className="flex items-baseline gap-2">
        <span className="text-lg font-semibold tabular-nums text-foreground">
          {total.toLocaleString("en-US")}
        </span>
        <span className="text-xs text-muted-foreground">events</span>
      </div>
      {delta === undefined ? null : (
        <div className="text-[11px] tabular-nums text-muted-foreground">
          {flat
            ? `no change vs ${vsLabel}`
            : `${delta > 0 ? "↑" : "↓"} ${Math.abs(delta)} vs ${vsLabel}`}
        </div>
      )}
      {rows && rows.length > 0 && (
        <>
          <div className="border-t border-border/60" aria-hidden />
          <div className="grid gap-1">
            {rows.map((r) => (
              <div key={r.key} className="flex items-center gap-2 text-xs">
                <span
                  className="h-2 w-2 shrink-0 rounded-[2px]"
                  style={{ backgroundColor: r.color }}
                  aria-hidden
                />
                <span className="flex-1 text-muted-foreground">{r.label}</span>
                <span className="font-medium tabular-nums text-foreground">
                  {r.value.toLocaleString("en-US")}
                </span>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

/** The two-line x label, human-formatted: "Mon, 23 Nov" / "14:00" / "Today". */
export function tooltipHeading(label: [string, string]): string {
  const [line1, line2] = label;
  return line2 === "" ? line1 : `${line1}, ${line2}`;
}

/**
 * Rows for the shared tooltip: a bucket's visible series, largest first.
 * Zero values drop out (a zero column of a channel says nothing in the
 * breakdown), except when a single series is on — it stays, even at 0.
 */
/** The --chart-N token a series key maps to (DESIGN-SYSTEM §2 order); the
 *  fallback total re-uses the teal --chart-1. */
export function seriesColor(key: SeriesKey): string {
  return key === "total"
    ? "var(--chart-1)"
    : `var(--chart-${1 + channelIndex(key)})`;
}

function channelIndex(key: SeriesKey): number {
  const all: SeriesKey[] = ["browser", "email", "usb", "cloud", "ai", "other"];
  return all.indexOf(key);
}

export function focusRows(
  bucket: ActivityBucket,
  visibleKeys: readonly SeriesKey[],
): TooltipRow[] {
  return visibleKeys
    .map((key) => ({
      key,
      color: seriesColor(key),
      label: SERIES_LABELS[key],
      value: key === "total" ? bucket.total : bucket[key],
    }))
    .filter((r) => r.value > 0 || visibleKeys.length === 1)
    .sort((a, b) => b.value - a.value);
}
