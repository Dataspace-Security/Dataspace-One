import type { UsageDay, UsageDays, UsageQuota } from "./api";

/**
 * The Usage & quotas page's arithmetic, kept out of the component so the
 * thresholds and the chart scaling are plain functions the tests can call.
 *
 * Three facts live here and nowhere else: when a meter turns amber and red,
 * how a day's bar is split into "would block" and "the rest" against a shared
 * axis, and what the exported file is called.
 */

export type MeterTone = "accent" | "warn" | "crit";

/** Percent of a limit used, 0 where there is no limit, never above 100. */
export function meterPct(used: number, limit: number | null): number {
  if (limit === null || !(limit > 0)) return 0;
  return Math.min(100, Math.round((100 * used) / limit));
}

/** Blue below 80 %, amber from 80, red from 95. */
export function meterTone(pct: number): MeterTone {
  if (pct >= 95) return "crit";
  if (pct >= 80) return "warn";
  return "accent";
}

/** The tile's data-attn value: the tone, except that "accent" is no attention. */
export function meterAttn(pct: number): "" | "warn" | "crit" {
  const tone = meterTone(pct);
  return tone === "accent" ? "" : tone;
}

/** Badge tone for a quota row's state. */
export function quotaTone(
  state: UsageQuota["state"],
): "good" | "warning" | "critical" {
  if (state === "over") return "critical";
  if (state === "near") return "warning";
  return "good";
}

/**
 * The top of the chart's axis: the smallest "round" number at or above the
 * busiest day, so the axis reads 500 / 1,000 / 2,500 rather than 1,317. A
 * window with no events still gets an axis, at 10, so the empty chart has
 * the same shape as a full one.
 */
export function chartTop(days: readonly UsageDay[]): number {
  const peak = days.reduce((m, d) => Math.max(m, d.total), 0);
  if (peak <= 0) return 10;
  const magnitude = 10 ** Math.floor(Math.log10(peak));
  for (const step of [1, 2, 2.5, 5, 10]) {
    const top = step * magnitude;
    if (top >= peak) return top;
  }
  return 10 * magnitude;
}

export interface Bar {
  day: string;
  total: number;
  wouldBlock: number;
  /** Height of the red "would block" segment, in percent of the axis. */
  blockPct: number;
  /** Height of the blue remainder, in percent of the axis. */
  restPct: number;
}

/** Split every day into its two stacked segments against one axis. */
export function scaleBars(days: readonly UsageDay[], top: number): Bar[] {
  const axis = top > 0 ? top : 1;
  return days.map((d) => {
    const block = Math.min(d.would_block, d.total);
    return {
      day: d.day,
      total: d.total,
      wouldBlock: block,
      blockPct: (100 * block) / axis,
      restPct: (100 * (d.total - block)) / axis,
    };
  });
}

/** Gap between bars: wide when there are few, hairline when there are ninety. */
export function barGap(days: number): number {
  if (days > 60) return 1;
  if (days > 14) return 2;
  return 6;
}

/**
 * Which step of the ordinal ramp a channel's bar takes, by its share of the
 * busiest channel. Four steps, darkest for the busiest: the ramp carries
 * rank, not a status, so a quiet channel is never "good" and a busy one is
 * never "critical".
 */
export function channelStep(events: number, max: number): 1 | 2 | 3 | 4 {
  if (!(max > 0) || events <= 0) return 1;
  const share = events / max;
  if (share >= 0.75) return 4;
  if (share >= 0.5) return 3;
  if (share >= 0.25) return 2;
  return 1;
}

/** "1.2k", "14k", "312": the chart's axis and the channel counts. */
export function compact(n: number): string {
  if (!Number.isFinite(n)) return "—";
  if (n >= 1_000_000)
    return `${(n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(n >= 10_000 ? 0 : 1)}k`;
  return String(n);
}

/**
 * A limit in bytes, in the units the server states it in: 16 KB for 16 << 10,
 * 5 MB for 5 << 20. Binary, unlike format.ts's formatBytes, because these
 * are the constants an operator will look up in the code and they are
 * written as powers of two there.
 */
export function formatLimitBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ["KB", "MB", "GB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  const shown =
    Number.isInteger(value) || value >= 10
      ? String(Math.round(value))
      : value.toFixed(1);
  return `${shown} ${units[unit]}`;
}

/** A quota's limit or peak as the table shows it. */
export function formatQuotaValue(
  value: number | null,
  unit: string,
  what: "limit" | "peak",
): string {
  if (value === null) return what === "limit" ? "no cap" : "—";
  if (unit === "bytes") return formatLimitBytes(value);
  return value.toLocaleString();
}

/** The export's filename, the same one the server sets: usage-30d.csv. */
export function csvFilename(days: UsageDays): string {
  return `usage-${days}d.csv`;
}

/** "1 Oct", for a YYYY-MM-DD day in UTC. */
export function dayLabel(day: string, locale?: string): string {
  const date = new Date(`${day}T00:00:00Z`);
  if (Number.isNaN(date.getTime())) return day;
  return date.toLocaleDateString(locale, {
    day: "numeric",
    month: "short",
    timeZone: "UTC",
  });
}
