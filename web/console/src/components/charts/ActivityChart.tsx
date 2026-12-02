import * as React from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  LabelList,
  Line,
  LineChart,
  ReferenceLine,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { cn } from "@/lib/utils";
import { ChartContainer, type ChartConfig } from "@/components/ui/chart";
import { Skeleton } from "@/components/ui/skeleton";
import {
  ariaLabel,
  chartData,
  formatInt,
  labeledIndexes,
  labelStep,
  previousLabel,
  SERIES_LABELS,
  summarize,
  visibleSeries,
  yTicks,
  type ActivityBucket,
  type ActivityDatum,
  type ChannelKey,
  type Range,
  type SeriesKey,
} from "@/lib/activityChart";
import {
  ActivityTooltipCard,
  focusRows,
  tooltipHeading,
  type TooltipRow,
} from "./ActivityChartTooltip";
import { ActivityLegend } from "./ActivityLegend";
import { ActivityChartTable } from "./ActivityChartTable";

export type ActivityChartType = "stacked" | "grouped" | "area" | "lines";

export interface ActivityChartProps {
  /** Shaped buckets (activityChart.makeBuckets / makeBucketsFromTotals). */
  buckets: ActivityBucket[];
  range: Range;
  /** C1 stacked bars (default), C2 grouped, C3 stacked area, C4 lines. */
  type?: ActivityChartType;
  /** Hidden channels; at least one series always stays visible. */
  hidden?: ReadonlySet<ChannelKey>;
  /** Plot height; the skeleton and focus layer match it. */
  height?: number;
  /** Skeleton in place of the chart while the summary is loading. */
  loading?: boolean;
  /** Empty period: axes stay, the centred message replaces the data. */
  empty?: boolean;
  onToggleChannel?: (key: ChannelKey) => void;
  /** "View report →" slot: the target is a prop, the module never routes. */
  onOpenReport?: () => void;
  reportHref?: string;
  /** False → single-series fallback: teal total series, legend hidden, hint slot. */
  hasChannelSplit?: boolean;
  /** Shown in place of the chips in fallback mode. */
  hint?: React.ReactNode;
  /** Dashed "avg N/day" reference line; drawn for 7 days only. */
  avgLine?: number;
  /** Totals labels above the stacked columns; pass false below 640. */
  showTotalsLabels?: boolean;
  /** <640 label-thinning variant (30d every 10th, 24h every 6th). */
  below640?: boolean;
  className?: string;
}

/**
 * The Overview "Sensitive activity" chart, C1–C4 (CHARTS-AND-MOTION §1–3):
 * four shared types, legend toggles, integer 1/2/5 ticks, two-line x labels,
 * the shared hover-and-focus tooltip, the single-series fallback, and the
 * a11y trio (role="img" summary, hidden table, focusable buckets).
 *
 * Colours come from CSS variables only (--chart-1…6, mapped per channel in
 * DESIGN-SYSTEM §2); the source is hex-free and a test pins that.
 * Animation is Recharts' own (650 ms, ease-out), replayed only on a range or
 * type change — the plot is keyed by both, never by a data poll or a legend
 * toggle.
 */

/* Plot geometry, shared by the focus layer and the focus tooltip so the
   keyboard "focus ring on the column" lines up with the bars. */
const PLOT = { top: 8, right: 8, yAxisWidth: 44, xAxisHeight: 46 };
/**
 * Room kept free right of the last bucket so its centred x-axis label (up
 * to "Today" in 12 px semibold) shows in full. Lines and areas put the last
 * point on the plot's edge, so they need half a label's width; bars sit in
 * their bands, which are too narrow for that only when there are many of
 * them (24 hours, 30 days) on a narrow card.
 */
export function edgePad(type: ActivityChartType, buckets: number): number {
  if (type === "lines" || type === "area") return 24;
  return buckets > 14 ? 16 : 0;
}

/**
 * Series fill, straight off the DESIGN-SYSTEM tokens (--chart-1…5 are
 * browser/email/usb/cloud/AI, fallback total re-uses the teal --chart-1).
 * The component never hard-codes a hex — a test pins that.
 */
const SERIES_COLORS: Readonly<Record<SeriesKey, string>> = {
  browser: "var(--chart-1)",
  email: "var(--chart-2)",
  usb: "var(--chart-3)",
  cloud: "var(--chart-4)",
  ai: "var(--chart-5)",
  other: "var(--chart-6)",
  total: "var(--chart-1)",
};

/** ChartContainer's ChartConfig: label + colour per series. */
const CHART_CONFIG: ChartConfig = {
  browser: { label: SERIES_LABELS.browser, color: "var(--chart-1)" },
  email: { label: SERIES_LABELS.email, color: "var(--chart-2)" },
  usb: { label: SERIES_LABELS.usb, color: "var(--chart-3)" },
  cloud: { label: SERIES_LABELS.cloud, color: "var(--chart-4)" },
  ai: { label: SERIES_LABELS.ai, color: "var(--chart-5)" },
  other: { label: SERIES_LABELS.other, color: "var(--chart-6)" },
  total: { label: SERIES_LABELS.total, color: "var(--chart-1)" },
};

const ANIMATION = {
  isAnimationActive: true,
  animationDuration: 650,
  animationEasing: "ease-out" as const,
};

/* --- Axes --------------------------------------------------------------- */

/** Two-line x tick (weekday/hour over date); unlabeled indexes render
 *  nothing, so the thinning in labelStep/labeledIndexes owns the labels. */
function XTick({
  x,
  y,
  index,
  data,
  labeled,
  compact = false,
}: {
  x?: number;
  y?: number;
  index?: number;
  data: readonly ActivityDatum[];
  labeled: readonly number[];
  /** Phone: the date line keeps the day number only ("23", not "23 Nov"),
   *  so seven days fit side by side at 390 px (RESPONSIVE §5). */
  compact?: boolean;
}) {
  if (index === undefined || !labeled.includes(index)) return <g />;
  const datum = data[index];
  if (!datum) return <g />;
  const [l1, full2] = datum.label;
  const l2 = compact ? (full2.split(" ")[0] ?? "") : full2;
  const isLast = index === data.length - 1;
  // Inline style, not attributes: the shadcn chart classes pin the tick
  // <text> fill, and the "Today"/"now" emphasis has to win over them.
  return (
    <g>
      <text x={x} y={y} textAnchor="middle">
        <tspan
          x={x}
          dy={14}
          style={{
            fill: isLast
              ? "var(--color-foreground)"
              : "var(--color-foreground-secondary)",
            fontSize: 12,
            fontWeight: isLast ? 600 : 500,
          }}
        >
          {l1}
        </tspan>
        {l2 !== "" && (
          <tspan
            x={x}
            dy={13}
            style={{ fill: "var(--color-muted-foreground)", fontSize: 11 }}
          >
            {l2}
          </tspan>
        )}
      </text>
    </g>
  );
}

/** Totals label above a column, with the card-coloured halo (C1/C3). */
function TotalsLabel(props: unknown) {
  const p = props as {
    viewBox?: { x?: number; y?: number; width?: number };
    value?: unknown;
  };
  const vb = p.viewBox;
  if (vb == null || vb.x == null || vb.y == null) return <g />;
  const value = p.value;
  const text =
    typeof value === "number" || typeof value === "string"
      ? formatInt(Number(value))
      : "";
  if (text === "") return <g />;
  return (
    <text
      x={vb.x + (vb.width ?? 0) / 2}
      y={vb.y - 4}
      textAnchor="middle"
      fontSize={11}
      fontWeight={600}
      fill="var(--color-foreground-secondary)"
      stroke="var(--color-card)"
      strokeWidth={3}
      paintOrder="stroke"
    >
      {text}
    </text>
  );
}

/* --- Shared tooltip content ------------------------------------------- */

function rowsFor(
  datum: ActivityDatum,
  series: readonly SeriesKey[],
  split: boolean,
): TooltipRow[] {
  if (!split) return [];
  return focusRows(datum, series);
}

/** Recharts clones the content element and injects `active` + `payload`;
 *  `split`, `series` and `range` are ours. */
function HoverTip({
  active,
  payload,
  split,
  series,
  range,
}: {
  active?: boolean;
  payload?: ReadonlyArray<{ payload?: unknown }>;
  split: boolean;
  series: SeriesKey[];
  range: Range;
}) {
  if (!active || !payload || payload.length === 0) return null;
  const datum = payload[0]?.payload as ActivityDatum | undefined;
  if (!datum) return null;
  return (
    <ActivityTooltipCard
      heading={tooltipHeading(datum.label)}
      total={datum.visibleTotal}
      delta={
        Number.isFinite(datum.prevTotal)
          ? datum.visibleTotal - datum.prevTotal
          : undefined
      }
      vsLabel={previousLabel(range)}
      rows={rowsFor(datum, series, split)}
    />
  );
}

/* --- Plot, one branch per type ---------------------------------------- */

function Plot({
  type,
  data,
  plotData,
  series,
  ticks,
  top,
  avgLine,
  range,
  hasChannelSplit,
  showTotals,
  labeled,
  compact = false,
}: {
  type: ActivityChartType;
  data: ActivityDatum[];
  /** What the axes thin their labels against (all buckets); `plotData`
   *  is what gets drawn — empty in the empty state, so nothing is faked. */
  plotData: ActivityDatum[];
  series: SeriesKey[];
  ticks: number[];
  top: number;
  avgLine?: number;
  range: Range;
  hasChannelSplit: boolean;
  showTotals: boolean;
  compact?: boolean;
  labeled: number[];
}) {
  const id = React.useId().replace(/[^a-zA-Z0-9]/g, "");
  const last = series.length - 1;

  const axes = (
    <>
      <CartesianGrid
        vertical={false}
        stroke="var(--color-border)"
        strokeDasharray="2 4"
      />
      <XAxis
        dataKey="t"
        height={PLOT.xAxisHeight}
        // Keeps the last label ("Today", "now") inside the chart (edgePad).
        padding={{ left: 0, right: edgePad(type, data.length) }}
        interval={0}
        tickLine={false}
        axisLine={false}
        tick={(props: unknown) => (
          <XTick
            {...((props as { x?: number; y?: number; index?: number }) ?? {})}
            data={data}
            labeled={labeled}
            compact={compact}
          />
        )}
      />
      <YAxis
        allowDecimals={false}
        width={PLOT.yAxisWidth}
        domain={[0, top]}
        ticks={ticks}
        tickLine={false}
        axisLine={false}
        tick={{ fontSize: 11, fill: "var(--color-muted-foreground)" }}
        tickFormatter={(v: number) => formatInt(v)}
      />
      {/* The solid baseline under the dashed gridlines (index-home §4.3). */}
      <ReferenceLine y={0} stroke="var(--color-border)" />
    </>
  );

  const sharedTooltip = (
    <Tooltip
      cursor={
        type === "stacked" || type === "grouped"
          ? { rx: 6 }
          : { strokeDasharray: "4 4" }
      }
      content={
        <HoverTip split={hasChannelSplit} series={series} range={range} />
      }
    />
  );

  const margin = { top: PLOT.top, right: PLOT.right, bottom: 0, left: 0 };

  if (type === "stacked") {
    return (
      <BarChart data={plotData} margin={margin} maxBarSize={44}>
        {axes}
        {series.map((key, i) => (
          <Bar
            key={key}
            dataKey={key}
            stackId="a"
            fill={SERIES_COLORS[key]}
            stroke="var(--color-card)"
            strokeWidth={1.5}
            radius={i === last ? [7, 7, 0, 0] : [0, 0, 0, 0]}
            {...ANIMATION}
          >
            {i === last && showTotals && (
              <LabelList
                dataKey="visibleTotal"
                content={(p: unknown) => TotalsLabel(p)}
              />
            )}
          </Bar>
        ))}
        {avgLine != null && range === "7d" && (
          <ReferenceLine
            y={avgLine}
            stroke="var(--color-muted-foreground)"
            strokeDasharray="4 4"
            label={{
              value: `avg ${avgLine}/day`,
              position: "insideTopRight",
              fontSize: 11,
              fill: "var(--color-muted-foreground)",
            }}
          />
        )}
        {sharedTooltip}
      </BarChart>
    );
  }

  if (type === "grouped") {
    return (
      <BarChart
        data={plotData}
        margin={margin}
        barGap={2}
        barCategoryGap="20%"
        maxBarSize={44}
      >
        {axes}
        {series.map((key) => (
          <Bar
            key={key}
            dataKey={key}
            fill={SERIES_COLORS[key]}
            radius={[3, 3, 0, 0]}
            {...ANIMATION}
          />
        ))}
        {sharedTooltip}
      </BarChart>
    );
  }

  if (type === "area") {
    return (
      <AreaChart data={plotData} margin={margin}>
        <defs>
          {series.map((key) => (
            <linearGradient
              key={key}
              id={`activity-${id}-${key}`}
              x1="0"
              y1="0"
              x2="0"
              y2="1"
            >
              <stop
                offset="0%"
                stopColor={SERIES_COLORS[key]}
                stopOpacity={0.9}
              />
              <stop
                offset="100%"
                stopColor={SERIES_COLORS[key]}
                stopOpacity={0.6}
              />
            </linearGradient>
          ))}
        </defs>
        {axes}
        {series.map((key, i) => (
          <Area
            key={key}
            dataKey={key}
            stackId="a"
            type="monotone"
            stroke={SERIES_COLORS[key]}
            strokeWidth={1.5}
            fill={`url(#activity-${id}-${key})`}
            {...ANIMATION}
          >
            {i === last && range === "7d" && (
              <LabelList
                dataKey="visibleTotal"
                content={(p: unknown) => TotalsLabel(p)}
              />
            )}
          </Area>
        ))}
        {sharedTooltip}
      </AreaChart>
    );
  }

  return (
    <LineChart data={plotData} margin={margin}>
      {axes}
      {series.map((key) => (
        <Line
          key={key}
          dataKey={key}
          type="monotone"
          stroke={SERIES_COLORS[key]}
          strokeWidth={2.4}
          dot={
            data.length <= 10
              ? {
                  r: 3.5,
                  fill: "var(--color-card)",
                  stroke: SERIES_COLORS[key],
                  strokeWidth: 1.5,
                }
              : false
          }
          {...ANIMATION}
        />
      ))}
      {sharedTooltip}
    </LineChart>
  );
}

/* --- Focusable buckets + the focus tooltip ---------------------------- */

function FocusLayer({
  data,
  series,
  range,
  hasChannelSplit,
  pad,
}: {
  data: ActivityDatum[];
  series: SeriesKey[];
  range: Range;
  hasChannelSplit: boolean;
  /** The plot's edge padding (edgePad), so the buckets line up with it. */
  pad: number;
}) {
  const [active, setActive] = React.useState<number | null>(null);
  const refs = React.useRef<(HTMLButtonElement | null)[]>([]);
  if (data.length === 0) return null;

  const n = data.length;
  const move = (from: number, dir: -1 | 1) => {
    const next = Math.min(n - 1, Math.max(0, from + dir));
    refs.current[next]?.focus();
  };

  const datum = active != null ? data[active] : undefined;

  return (
    <>
      {/* Pointer-transparent: hover still reaches the chart's own cursor,
          but every bucket is reachable by keyboard and shows the tooltip. */}
      <div
        className="pointer-events-none absolute"
        style={{
          left: PLOT.yAxisWidth,
          right: PLOT.right + pad,
          top: PLOT.top,
          bottom: PLOT.xAxisHeight,
        }}
        aria-label="Event buckets"
      >
        <div
          className="grid h-full w-full"
          style={{ gridTemplateColumns: `repeat(${n}, minmax(0, 1fr))` }}
        >
          {data.map((d, i) => (
            <button
              key={d.t}
              ref={(el) => {
                refs.current[i] = el;
              }}
              type="button"
              tabIndex={i === 0 ? 0 : -1}
              aria-label={`${d.label[0]}${d.label[1] ? `, ${d.label[1]}` : ""}: ${d.visibleTotal} events`}
              data-slot="activity-bucket"
              className="h-full w-full cursor-default outline-none focus-visible:outline-2 focus-visible:outline-ring"
              onFocus={() => setActive(i)}
              onBlur={(e) => {
                if (!e.currentTarget.contains(e.relatedTarget as Node | null))
                  setActive(null);
              }}
              onKeyDown={(e) => {
                if (e.key === "ArrowRight") {
                  e.preventDefault();
                  move(i, 1);
                } else if (e.key === "ArrowLeft") {
                  e.preventDefault();
                  move(i, -1);
                } else if (e.key === "Home") {
                  e.preventDefault();
                  refs.current[0]?.focus();
                } else if (e.key === "End") {
                  e.preventDefault();
                  refs.current[n - 1]?.focus();
                }
              }}
            />
          ))}
        </div>
      </div>
      {datum && (
        <div
          className="pointer-events-none absolute z-10"
          style={{
            top: PLOT.top,
            left: `calc(${PLOT.yAxisWidth}px + (100% - ${PLOT.yAxisWidth + PLOT.right + pad}px) * ${
              ((active as number) + 0.5) / n
            })`,
            transform:
              active === 0
                ? "translateX(0)"
                : active === n - 1
                  ? "translateX(-100%)"
                  : "translateX(-50%)",
          }}
        >
          <ActivityTooltipCard
            heading={tooltipHeading(datum.label)}
            total={datum.visibleTotal}
            delta={
              Number.isFinite(datum.prevTotal)
                ? datum.visibleTotal - datum.prevTotal
                : undefined
            }
            vsLabel={previousLabel(range)}
            rows={rowsFor(datum, series, hasChannelSplit)}
          />
        </div>
      )}
    </>
  );
}

/* --- The chart --------------------------------------------------------- */

const EMPTY_HIDDEN: ReadonlySet<ChannelKey> = new Set();

export function ActivityChart({
  buckets,
  range,
  type = "stacked",
  hidden = EMPTY_HIDDEN,
  height = 280,
  loading = false,
  empty = false,
  onToggleChannel,
  onOpenReport,
  reportHref,
  hasChannelSplit = true,
  hint,
  avgLine,
  showTotalsLabels = true,
  below640 = false,
  className,
}: ActivityChartProps) {
  const { series, stackedMax, perSeriesMax } = React.useMemo(
    () => visibleSeries(buckets, hidden, hasChannelSplit),
    [buckets, hidden, hasChannelSplit],
  );
  const data = React.useMemo(
    () => chartData(buckets, series),
    [buckets, series],
  );
  const summary = React.useMemo(
    () => summarize(buckets, range),
    [buckets, range],
  );

  const labeled = labeledIndexes(buckets.length, labelStep(range, below640));
  const domainMax =
    type === "stacked" || type === "area" ? stackedMax : perSeriesMax;
  const ticks = yTicks(Math.max(domainMax, 1));
  const top = ticks[ticks.length - 1] ?? 1;

  if (loading) {
    return (
      <div className={cn("w-full", className)} style={{ height }}>
        <Skeleton className="w-full rounded-lg" style={{ height: "100%" }} />
      </div>
    );
  }

  const showTotals = type === "stacked" && showTotalsLabels && !below640;

  return (
    <div className={cn("relative w-full", className)}>
      <ActivityLegend
        buckets={buckets}
        hidden={hidden}
        hasChannelSplit={hasChannelSplit}
        hint={hint}
        onToggleChannel={onToggleChannel}
        onOpenReport={onOpenReport}
        reportHref={reportHref}
      />
      <div
        role="img"
        aria-label={ariaLabel(summary, range)}
        className="relative w-full"
      >
        <ChartContainer
          id="sensitive-activity"
          config={CHART_CONFIG}
          className="aspect-auto w-full"
          style={{ height }}
          initialDimension={{ width: 600, height }}
        >
          {/* Replayed on range/type change only; data-poll and legend
              toggles change props, not the key. */}
          <Plot
            key={`${range}-${type}`}
            type={type}
            data={data}
            plotData={empty ? [] : data}
            series={series}
            ticks={ticks}
            top={top}
            avgLine={avgLine}
            range={range}
            hasChannelSplit={hasChannelSplit}
            showTotals={showTotals}
            labeled={labeled}
            compact={below640}
          />
        </ChartContainer>
        <FocusLayer
          data={data}
          series={series}
          range={range}
          hasChannelSplit={hasChannelSplit}
          pad={edgePad(type, data.length)}
        />
        {empty && (
          <div className="pointer-events-none absolute inset-0 grid place-items-center">
            <p className="text-sm text-muted-foreground">
              No sensitive events in this period
            </p>
          </div>
        )}
      </div>
      <ActivityChartTable
        buckets={data}
        series={series}
        ariaLabel={ariaLabel(summary, range)}
      />
    </div>
  );
}

export { SERIES_COLORS, CHART_CONFIG };
