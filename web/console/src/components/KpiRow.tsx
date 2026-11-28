import * as React from "react";
import { cn } from "@/lib/utils";
import { useMediaQuery } from "@/lib/useMediaQuery";
import { useCountUp } from "@/lib/motion";
import { StatusChip } from "@/components/ui/status-chip";
import { BlockSkeleton } from "./BlockSkeleton";

/**
 * A 96 × 28 sparkline, pure SVG (CHARTS-AND-MOTION C5): no axes, grid or
 * tooltip; teal stroke 1.8 px over a 12 %-opacity fill, 7 points. The
 * stroke draws itself on first paint (a CSS keyframe, off under reduced
 * motion). Data is an array of numbers; an empty array renders nothing
 * (the caller hides the whole cell instead — GA5).
 */
export function Sparkline({
  points,
  width = 96,
  height = 28,
  ariaLabel,
}: {
  points: number[];
  width?: number;
  height?: number;
  ariaLabel?: string;
}) {
  const [path, area] = React.useMemo(() => {
    if (points.length < 2) return ["", ""] as const;
    const max = Math.max(...points);
    const min = Math.min(...points);
    const span = Math.max(1, max - min);
    const stepX = width / (points.length - 1);
    const xy = points.map(
      (v, i) =>
        [i * stepX, height - 3 - ((v - min) / span) * (height - 6)] as const,
    );
    const line = xy
      .map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`)
      .join(" ");
    return [line, `${line} L${width},${height} L0,${height} Z`] as const;
  }, [points, width, height]);

  if (points.length < 2) return null;
  return (
    <svg
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      role="img"
      aria-label={ariaLabel}
      aria-hidden={ariaLabel ? undefined : true}
      className="shrink-0 text-primary"
    >
      <path d={area} fill="currentColor" opacity={0.12} />
      <path
        d={path}
        fill="none"
        stroke="currentColor"
        strokeWidth={1.8}
        strokeLinecap="round"
        className="sparkline-draw"
        pathLength={1}
      />
    </svg>
  );
}

export interface KpiCell {
  key: string;
  /** Neutral grey icon (README §5 colour discipline). */
  icon: React.ReactNode;
  label: string;
  value?: number;
  /** Already-formatted ("9 / 14", "18 h"); preferred over `value`. */
  valueLabel?: string;
  unit?: string;
  /** A tinted value chip on the foot line ("+12%"). For risky counts, up
   *  is the danger tone, down is success — the caller picks. */
  delta?: { text: string; tone: "success" | "danger" | "neutral" };
  /** The note under/next to the delta ("vs last week"). */
  foot?: string;
  /** 7 points; undefined/empty hides the sparkline (GA5 honesty). */
  spark?: number[];
  hint?: string;
  /** Something behind the number wants a look: a "Needs attention" chip
   *  on the foot line (the old stat tile's flag). */
  attention?: boolean;
}

/**
 * The KPI row (DESIGN-SYSTEM §8.2, index-home §4.2): one card, 4 columns
 * with hairline dividers (2 × 2 below 1024; the sparkline hides below
 * 400 px), each cell a neutral icon + 13 px label, a 30 px/600 tabular
 * number, a tinted delta chip and a teal sparkline.
 *
 * `state` drives the block's loading and error rendering: "loading" shows
 * 4 skeleton cells; "error" shows "—" values (no fake numbers). The
 * caller keeps the real figures in `cells`.
 */
export function KpiRow({
  cells,
  state,
  loading = false,
  className,
}: {
  cells: KpiCell[];
  /** "loading" → 4 skeleton cells; "error" → "—" values. */
  state?: "loading" | "error";
  /** Backwards-compatible: `state === "loading"` / `state === "error"`
   *  both read this. Prefer `state`. */
  loading?: boolean;
  className?: string;
}) {
  const tiny = useMediaQuery("(max-width: 399.98px)");
  const isLoading = state === "loading" || loading;
  const isError = state === "error";
  return (
    <div
      data-slot="kpi-row"
      role="group"
      aria-label="Key numbers"
      className={cn(
        // The 1 px gaps show the border colour as dividers; the cells are
        // clipped to the card's 12 px corners (OV4).
        "grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-border bg-border shadow-sm lg:grid-cols-4",
        className,
      )}
    >
      {cells.map((cell) =>
        isLoading ? (
          <BlockSkeleton key={cell.key} className="h-[118px]" />
        ) : (
          <KpiCellView
            key={cell.key}
            cell={cell}
            tiny={tiny}
            error={isError}
          />
        ),
      )}
      {/* ARIA-STANDARD: skeletons are aria-hidden; one polite "Loading…" is
          announced once so a screen reader hears the state change. */}
      {isLoading ? (
        <div role="status" aria-label="Loading…" className="sr-only">
          Loading…
        </div>
      ) : null}
    </div>
  );
}

function KpiCellView({
  cell,
  tiny,
  error = false,
}: {
  cell: KpiCell;
  tiny: boolean;
  error?: boolean;
}) {
  // On error the number is "—" (never a fake value); while walking, the
  // count-up is held so it doesn't animate a number we don't have.
  const shown = useCountUp(cell.value ?? 0, {
    hold: error || cell.value === undefined,
  });
  return (
    <div className="relative flex items-center justify-between gap-2 bg-card px-5 py-[18px]">
      <div className="min-w-0">
        <div className="flex items-center gap-1.5 text-muted-foreground [&_svg]:size-4">
          <span aria-hidden="true">{cell.icon}</span>
          <span className="text-[13px] text-foreground-secondary">{cell.label}</span>
        </div>
        <div
          className="mt-1 text-[30px] font-semibold leading-none tracking-tight text-foreground tabular-nums sm:text-[30px]"
          aria-label={error ? `${cell.label}: unavailable` : undefined}
        >
          {error ? (
            "—"
          ) : cell.valueLabel !== undefined ? (
            cell.valueLabel
          ) : (
            <>
              {shown}
              {cell.unit ? (
                <span className="ml-0.5 text-base font-medium text-foreground-secondary">
                  {cell.unit}
                </span>
              ) : null}
            </>
          )}
        </div>
        <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[12.5px] text-foreground-secondary">
          {cell.attention && !error ? (
            <StatusChip
              tone="warning"
              title="Something behind this number wants someone to look at it."
            >
              Needs attention
            </StatusChip>
          ) : null}
          {cell.delta ? (
            <StatusChip tone={cell.delta.tone} variant="tint" dot={false}>
              {cell.delta.text}
            </StatusChip>
          ) : null}
          {cell.foot ? <span>{cell.foot}</span> : null}
        </div>
      </div>
      {cell.spark && cell.spark.length >= 2 && !tiny ? (
        <Sparkline points={cell.spark} ariaLabel={`${cell.label} trend`} />
      ) : null}
      {cell.hint ? (
        <span className="sr-only">{cell.hint}</span>
      ) : null}
    </div>
  );
}
