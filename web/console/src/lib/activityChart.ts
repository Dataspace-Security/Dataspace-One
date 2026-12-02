/**
 * Pure data shaping for the Overview "Sensitive activity" chart (C1–C4).
 *
 * No DOM, no Recharts — just numbers in, numbers out, so the tick stepping,
 * label thinning, fallbacks and deltas are unit-testable. The chart component
 * (components/charts/ActivityChart.tsx) turns these into pixels.
 *
 * Channel order is fixed (DESIGN-SYSTEM §2): browser, email, usb, cloud,
 * other/ai — these are --chart-1…5, with --chart-6 reserved for "other".
 */

export type ChannelKey = "browser" | "email" | "usb" | "cloud" | "ai" | "other";

/** A drawable series: a channel, or `total` in single-series fallback mode. */
export type SeriesKey = ChannelKey | "total";

/** The six chart colors, in the order the channels use them (--chart-1…6). */
export const CHANNELS: readonly ChannelKey[] = [
  "browser",
  "email",
  "usb",
  "cloud",
  "ai",
  "other",
];

export type Range = "24h" | "7d" | "30d";

export type BucketLabel = [string, string];

/** One column/point of the chart (CHARTS-AND-MOTION §3). */
export interface ActivityBucket {
  /** Bucket start, ISO. */
  t: string;
  /** Two-line x label: ["Mon","23 Nov"], ["14:00",""] or ["Today",""]. */
  label: [string, string];
  /** Per-channel counts; all zero in the single-series fallback. */
  browser: number;
  email: number;
  usb: number;
  cloud: number;
  ai: number;
  /** Every channel the five do not name (clipboard, print, file writes…),
   *  so the channels always add up to the server's total (--chart-6). */
  other: number;
  /** Sum of the channels that exist for this bucket; `total` again in
   *  fallback mode, where it is the only series. */
  total: number;
  /** The matching bucket of the previous period, same position. */
  prevTotal: number;
}

/** The shape the component hands to recharts: the bucket's own fields
 *  (so each series is a plain dataKey) plus the client-computed visible
 *  total and the bucket itself for the tooltip. */
export type ActivityDatum = ActivityBucket & {
  /** Sum of the currently-visible series; the hover/label figure. */
  visibleTotal: number;
  /** The bucket, so the tooltip can read labels/prevTotal without
   *  re-deriving them. */
  bucket: ActivityBucket;
};

/** A total series with no per-channel split yet (the current backend state). */
export interface ActivityFallback {
  buckets: ActivityBucket[];
  hasChannelSplit: false;
}

export interface ActivitySplit {
  buckets: ActivityBucket[];
  hasChannelSplit: true;
}

const WEEKDAYS: readonly string[] = [
  "Sun",
  "Mon",
  "Tue",
  "Wed",
  "Thu",
  "Fri",
  "Sat",
];
const WEEKDAYS_FULL = [
  "Sunday",
  "Monday",
  "Tuesday",
  "Wednesday",
  "Thursday",
  "Friday",
  "Saturday",
];
const MONTHS = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
];
const MONTHS_FULL = [
  "January",
  "February",
  "March",
  "April",
  "May",
  "June",
  "July",
  "August",
  "September",
  "October",
  "November",
  "December",
];

const BUCKETS: Record<Range, number> = {
  "24h": 24,
  "7d": 7,
  "30d": 30,
};

const PREVIOUS_LABEL: Record<Range, string> = {
  "24h": "previous 24 h",
  "7d": "previous 7 days",
  "30d": "previous 30 days",
};

/** "vs previous N …" wording for the delta, per range. */
export function previousLabel(range: Range): string {
  return PREVIOUS_LABEL[range];
}

/** Human name for a drawable series (legend chips, tooltip rows, table). */
export const SERIES_LABELS: Readonly<Record<SeriesKey, string>> = {
  browser: "Browser",
  email: "Email",
  usb: "USB",
  cloud: "Cloud sync",
  ai: "AI prompts",
  other: "Other",
  total: "Events",
};

/**
 * When bucket `index` of a `count`-long series starts. The last bucket is the
 * current one (this hour, today), the one the chart labels "now" / "Today";
 * the Overview's peak line reads the same helper so the two never disagree.
 */
export function bucketStart(
  range: Range,
  index: number,
  count: number,
  now: Date,
): Date {
  const d = new Date(now);
  if (range === "24h") {
    // Rolling window of hour buckets ending at the current hour.
    d.setMinutes(0, 0, 0);
    d.setTime(d.getTime() - (count - 1 - index) * 3_600_000);
  } else {
    // Snap to local midnight so a "day" bucket is a wall-clock day, then step.
    d.setHours(0, 0, 0, 0);
    d.setDate(d.getDate() - (count - 1 - index));
  }
  return d;
}

function dayLabel(d: Date, isLast: boolean): BucketLabel {
  if (isLast) return ["Today", ""];
  return [
    WEEKDAYS[d.getDay()] ?? "?",
    `${d.getDate()} ${MONTHS[d.getMonth()] ?? ""}`,
  ];
}

function hourLabel(d: Date, isLast: boolean): BucketLabel {
  if (isLast) return ["now", ""];
  const h = String(d.getHours()).padStart(2, "0");
  return [`${h}:00`, ""];
}

/**
 * Build the buckets from a per-channel series for the given range. The current
 * period is `channels`; `prevChannels` lines up, same index, with the previous
 * period (used for the per-bucket delta). Missing values read as 0.
 */
export function makeBuckets(args: {
  range: Range;
  channels: Partial<Record<ChannelKey, number[]>>;
  prevChannels?: Partial<Record<ChannelKey, number[]>>;
  /** Explicit clock so tests pin the 2026 dates; defaults to now. */
  now?: Date;
}): ActivityBucket[] {
  const { range, channels, prevChannels } = args;
  const now = args.now ?? new Date();
  const count = BUCKETS[range];

  const read = (
    series: Partial<Record<ChannelKey, number[]>> | undefined,
    c: ChannelKey,
    i: number,
  ): number => {
    const v = series?.[c]?.[i];
    return typeof v === "number" && Number.isFinite(v) ? v : 0;
  };

  const out: ActivityBucket[] = [];
  for (let i = 0; i < count; i++) {
    const d = bucketStart(range, i, count, now);
    const isLast = i === count - 1;
    const label: BucketLabel =
      range === "24h" ? hourLabel(d, isLast) : dayLabel(d, isLast);

    const browser = read(channels, "browser", i);
    const email = read(channels, "email", i);
    const usb = read(channels, "usb", i);
    const cloud = read(channels, "cloud", i);
    const ai = read(channels, "ai", i);
    const other = read(channels, "other", i);
    const total = browser + email + usb + cloud + ai + other;

    let prevTotal = 0;
    for (const c of CHANNELS) prevTotal += read(prevChannels, c, i);

    out.push({
      t: d.toISOString(),
      label,
      browser,
      email,
      usb,
      cloud,
      ai,
      other,
      total,
      prevTotal,
    });
  }
  return out;
}

/**
 * Single-series fallback: the server only returns one total per bucket, so we
 * surface it as a single teal series and hide the channel legend (do NOT fake a
 * split). The per-channel fields stay 0; `total` carries the value.
 */
export function makeBucketsFromTotals(args: {
  range: Range;
  totals: number[];
  prevTotals?: number[];
  now?: Date;
}): ActivityFallback {
  const { range, totals, prevTotals, now } = args;
  // Empty per-channel series: makeBuckets computes dates/labels/counts for us.
  const buckets = makeBuckets({ range, channels: {}, now });
  buckets.forEach((b, i) => {
    const t = totals[i];
    b.total = typeof t === "number" && Number.isFinite(t) ? t : 0;
    // No previous series from the server (G1): NaN, so nothing downstream
    // can print a change against a period it never had.
    b.prevTotal = prevTotals ? (prevTotals[i] ?? 0) : Number.NaN;
  });
  return { buckets, hasChannelSplit: false };
}

/* --- Visible-series selection ------------------------------------------ */

export interface VisibleSeries {
  /** Series to draw (in channel order); at least one, always. */
  series: SeriesKey[];
  /** Max of the stacked sum of the visible series, per bucket. */
  stackedMax: number;
  /** Max of any single visible series value, across buckets. */
  perSeriesMax: number;
}

/** The value of one series key in a bucket: a channel field, or the total in
 *  fallback mode (where the channel fields are all zero). */
function seriesValue(b: ActivityBucket, key: SeriesKey): number {
  return key === "total" ? b.total : b[key];
}

/**
 * Drop hidden channels, force at least one to stay, and recompute the y-domain
 * candidates so the axis shrinks when a tall channel is hidden. Without a
 * channel split there is exactly one series — `total`, the teal one.
 */
export function visibleSeries(
  buckets: ActivityBucket[],
  hidden: ReadonlySet<ChannelKey>,
  hasChannelSplit: boolean,
): VisibleSeries {
  let series: SeriesKey[];
  if (hasChannelSplit) {
    // "Other" is drawn only when it carries events: otherwise the mockup's
    // five channels, exactly as before the server split them out.
    const hasOther = buckets.some((b) => b.other > 0);
    series = CHANNELS.filter(
      (c) => !hidden.has(c) && (c !== "other" || hasOther),
    );
    if (series.length === 0) series = ["browser"]; // at least one, always
  } else {
    series = ["total"];
  }

  let stackedMax = 0;
  let perSeriesMax = 0;
  for (const b of buckets) {
    let stack = 0;
    for (const k of series) {
      const v = seriesValue(b, k);
      stack += v;
      if (v > perSeriesMax) perSeriesMax = v;
    }
    if (stack > stackedMax) stackedMax = stack;
  }
  return { series, stackedMax, perSeriesMax };
}

/** The visible total for one bucket (what the hover band / labels report):
 *  the sum of the visible series, or the fallback total. */
export function visibleTotalOf(
  b: ActivityBucket,
  keys: readonly SeriesKey[],
): number {
  let s = 0;
  for (const k of keys) s += seriesValue(b, k);
  return s;
}

/**
 * Buckets → the row shape recharts wants: every series is a plain numeric
 * dataKey (the channel fields, or `total` in fallback mode), with
 * `visibleTotal` and the source bucket attached for labels and the tooltip.
 */
export function chartData(
  buckets: ActivityBucket[],
  visibleKeys: readonly SeriesKey[],
): ActivityDatum[] {
  return buckets.map((b) => ({
    ...b,
    visibleTotal: visibleTotalOf(b, visibleKeys),
    bucket: b,
  }));
}

/* --- Integer tick stepping ------------------------------------------- */

/**
 * Smallest 1/2/5×10ⁿ step that keeps the axis to at most six intervals.
 * `pickTickStep(47)` → 10 (0–50).
 */
export function pickTickStep(maxValue: number): number {
  const max = Math.max(0, Math.ceil(maxValue));
  if (max <= 1) return 1;
  for (let k = 0; k <= 9; k++) {
    const pow = Math.pow(10, k);
    for (const m of [1, 2, 5]) {
      const step = m * pow;
      if (Math.ceil(max / step) <= 6) return step;
    }
  }
  return maxValue;
}

/** The integer gridline values 0…top, in pickTickStep increments. */
export function yTicks(maxValue: number): number[] {
  if (maxValue <= 0) return [0, 1];
  const step = pickTickStep(maxValue);
  const top = step * Math.ceil(maxValue / step);
  const ticks: number[] = [];
  for (let v = 0; v <= top; v += step) ticks.push(v);
  return ticks;
}

/* --- Label thinning (RESPONSIVE §5) ------------------------------------ */

/** Which x labels to show: step between labelled buckets, 7d shows all. */
export function labelStep(range: Range, below640: boolean): number {
  switch (range) {
    case "7d":
      return 1;
    case "24h":
      return below640 ? 6 : 3;
    case "30d":
      return below640 ? 10 : 5;
  }
}

/** Bucket indexes to label: the first, every `step`-th, and always the last
 *  ("Today"/"now"). */
export function labeledIndexes(count: number, step: number): number[] {
  if (count <= 0) return [];
  const last = count - 1;
  if (step <= 1) {
    const out: number[] = [];
    for (let i = 0; i < count; i++) out.push(i);
    return out;
  }
  const out: number[] = [];
  for (let i = 0; i < count; i++) {
    if (i === 0 || i === last || i % step === 0) out.push(i);
  }
  return out;
}

/* --- Summary ----------------------------------------------------------- */

export interface ActivityDelta {
  percent: number;
  signedText: string;
  vsLabel: string;
  up: boolean;
}

export interface ActivitySummary {
  total: number;
  prevTotal: number;
  peak: { value: number; t: string; label: BucketLabel } | null;
  avgPerDay: number;
  delta: ActivityDelta | null;
}

function deltaArrow(percent: number): string {
  if (percent > 0) return `↑ ${Math.abs(Math.round(percent))}%`;
  if (percent < 0) return `↓ ${Math.abs(Math.round(percent))}%`;
  return "0%";
}

/**
 * The card's header figures: total, peak bucket, average/day, and the signed
 * delta against the previous period ("↑ 12% vs previous 7 days").
 */
export function summarize(
  buckets: ActivityBucket[],
  range: Range,
): ActivitySummary {
  let total = 0;
  let prevTotal = 0;
  let peak: { value: number; t: string; label: BucketLabel } | null = null;

  for (const b of buckets) {
    total += b.total;
    prevTotal += b.prevTotal;
    if (peak === null || b.total > peak.value) {
      peak = { value: b.total, t: b.t, label: b.label };
    }
  }

  const count = buckets.length || 1;
  const avgPerDay = Math.round(total / count);

  let delta: ActivityDelta | null = null;
  // Only against a previous period the data actually has.
  if (Number.isFinite(prevTotal) && (total > 0 || prevTotal > 0)) {
    const percent =
      prevTotal > 0
        ? Math.round(((total - prevTotal) / prevTotal) * 100)
        : total > 0
          ? 100
          : 0;
    delta = {
      percent,
      signedText: deltaArrow(percent),
      vsLabel: PREVIOUS_LABEL[range],
      up: percent > 0,
    };
  }

  return {
    total,
    prevTotal: Number.isFinite(prevTotal) ? prevTotal : 0,
    peak,
    avgPerDay,
    delta,
  };
}

/* --- Accessibility summary -------------------------------------------- */

/** "218 events over 7 days, peak Monday 23 November with 47, up 12 percent". */
export function ariaLabel(summary: ActivitySummary, range: Range): string {
  const span =
    range === "24h" ? "24 hours" : range === "7d" ? "7 days" : "30 days";
  let s = `${summary.total} event${summary.total === 1 ? "" : "s"} over ${span}`;
  if (summary.peak && summary.peak.value > 0) {
    const d = new Date(summary.peak.t);
    // Over 24 hours the peak is an hour, not a day.
    const peakLabel =
      range === "24h"
        ? `${String(d.getHours()).padStart(2, "0")}:00`
        : `${WEEKDAYS_FULL[d.getDay()] ?? ""} ${d.getDate()} ${
            MONTHS_FULL[d.getMonth()] ?? ""
          }`;
    s += `, peak ${peakLabel} with ${summary.peak.value}`;
    if (summary.delta) {
      if (summary.delta.percent > 0)
        s += `, up ${Math.abs(summary.delta.percent)} percent`;
      else if (summary.delta.percent < 0)
        s += `, down ${Math.abs(summary.delta.percent)} percent`;
      else s += ", no change";
    }
  } else {
    s += ", no sensitive events";
  }
  return s;
}

/** Thousands-separated integer; tabular figures come from CSS, not here. */
export function formatInt(n: number): string {
  return Math.round(n).toLocaleString("en-US");
}
