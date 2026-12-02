import * as React from "react";
import { Link } from "react-router-dom";
import { IconTile, type IconTileTone } from "@/components/ui/icon-tile";
import { cn } from "@/lib/utils";
import { useMediaQuery } from "@/lib/useMediaQuery";
import { useCountUp } from "@/lib/motion";
import { InfoTooltip } from "./InfoTooltip";

/**
 * The stat band (DESIGN-SYSTEM §8.1, §3): one bordered card, 4 equal
 * columns with hairline dividers and square inner segments — the card's
 * 12 px radius lives only on the outside. Each cell is the mockup's: 16 ×
 * 22 px padding, a 36 px icon tile 14 px from a 22 px / 650 tabular number
 * (line-height 1) over a 12.5 px label, 4 px apart — a 75 px band. 4 columns at ≥ 1024, 2 × 2 at 640–1023; a band
 * of one to three stats is that many columns at every width from 640, so
 * it sizes to its items and never shows an empty filled cell. A
 * horizontal scroll-snap row of 70 %-width cards below 640
 * (RESPONSIVE §2). Numbers count up on first paint (GSAP, off under
 * reduced motion).
 */
export interface StatCell {
  key: string;
  /** The 36 px icon tile's content (an <lucide> icon). */
  icon: React.ReactNode;
  tileTone?: IconTileTone;
  /** The big number; counts up on first paint when `countUp` (GSAP,
   *  off under reduced motion). `valueLabel` is already-formatted
   *  ("18 h", "9 / 14") and renders as-is. */
  value?: number;
  valueLabel?: string;
  unit?: string;
  /** Animate 0 → value on first paint. Default true for numeric values. */
  countUp?: boolean;
  label: string;
  /** An optional short line under the label ("2 since yesterday"); shown
   *  only when the cell provides it. It must be a fact the page has. */
  note?: React.ReactNode;
  /** A truthful one-sentence tooltip on the cell. */
  hint?: string;
  /** Make the whole cell a link to its filtered view. */
  to?: string;
  /** A cell whose body is not a number (a small chart, a list): drawn in
   *  the same frame and padding in place of the icon tile and number. */
  custom?: React.ReactNode;
}

/** The grid's columns for `n` cells (static class names, for Tailwind). */
function gridCols(n: number): string {
  if (n <= 1) return "grid-cols-1";
  if (n === 2) return "grid-cols-2";
  if (n === 3) return "grid-cols-3";
  if (n === 5) return "grid-cols-2 lg:grid-cols-5";
  return "grid-cols-2 lg:grid-cols-4";
}

/**
 * The last cell of a band of more than four stretches over what would
 * otherwise be empty, filled slots on its row (2 columns below 1024, 4
 * from 1024; a band of exactly five is one row of five from 1024).
 */
export function lastCellSpan(n: number): string {
  if (n <= 4) return "";
  // Five sit on one row from 1024; below it the fifth takes the whole row.
  if (n === 5) return "col-span-2 lg:col-span-1";
  const two = n % 2 === 1 ? "col-span-2" : "";
  const rest = n % 4;
  const four =
    rest === 0
      ? "lg:col-span-1"
      : rest === 1
        ? "lg:col-span-4"
        : rest === 2
          ? "lg:col-span-3"
          : "lg:col-span-2";
  return cn(two, four);
}

export function StatBand({
  cells,
  loading = false,
  className,
}: {
  cells: StatCell[];
  /** Skeletons the size of the band while data loads. */
  loading?: boolean;
  className?: string;
}) {
  const snap = useMediaQuery("(max-width: 639.98px)");
  // The phone's scroll row starts at its first cell: cells that mount one at
  // a time must not leave the row snapped to the last (proximity snapping,
  // and back to the start whenever the cell count changes).
  const rowRef = React.useRef<HTMLDivElement>(null);
  React.useLayoutEffect(() => {
    if (snap && rowRef.current) rowRef.current.scrollLeft = 0;
  }, [snap, cells.length]);
  return (
    <div
      ref={rowRef}
      data-slot="stat-band"
      className={cn(
        // The row of cards on a phone is not itself framed: each card has
        // its own border, so an outer frame would draw a second one. The
        // joined band clips its square cells to the 12 px outer radius.
        snap
          ? "-mx-1 flex snap-x snap-proximity scroll-px-1 gap-3 overflow-x-auto px-1 pt-px pb-2"
          : cn(
              "grid gap-px overflow-hidden rounded-lg border border-border bg-border shadow-sm",
              gridCols(cells.length),
            ),
        className,
      )}
      role="group"
      aria-label="Page summary"
    >
      {cells.map((cell, i) => (
        <StatCellView
          key={cell.key}
          cell={cell}
          loading={loading}
          snap={snap}
          span={
            !snap && i === cells.length - 1 ? lastCellSpan(cells.length) : ""
          }
        />
      ))}
    </div>
  );
}

function StatCellView({
  cell,
  loading,
  snap,
  span,
}: {
  cell: StatCell;
  loading: boolean;
  snap: boolean;
  /** Grid column span classes, for the last cell of a long band. */
  span: string;
}) {
  const linked = !!cell.to && !loading;
  // `countUp` defaults on for a numeric value; the GSAP walk is held
  // while loading and when the caller turns it off.
  const shown = useCountUp(cell.value ?? 0, {
    hold: loading || cell.countUp === false,
  });
  const body = (
    <div
      // A hint tooltip on a non-link cell needs a focusable control
      // (ARIA-STANDARD: keyboard path to every tooltip).
      tabIndex={cell.hint && !cell.to && !loading ? 0 : undefined}
      className={cn(
        "flex items-center gap-[14px] bg-card px-[22px] py-4",
        !linked && span,
        snap &&
          "w-[70%] min-w-[240px] shrink-0 snap-start rounded-lg border border-border shadow-sm",
        !loading && cell.to && "transition-colors hover:bg-muted/40",
      )}
    >
      {cell.custom !== undefined && !loading ? (
        cell.custom
      ) : (
        <>
          <IconTile tone={cell.tileTone ?? "indigo"}>
            {loading ? (
              <span className="block size-4 animate-pulse rounded bg-muted" />
            ) : (
              cell.icon
            )}
          </IconTile>
          <div className="flex min-w-0 flex-col gap-1">
            <div
              className="text-[22px] font-[650] leading-none tracking-[-0.025em] text-foreground tabular-nums"
              aria-label={cell.label}
            >
              {loading ? (
                <span className="inline-block h-5 w-10 animate-pulse rounded bg-muted align-middle" />
              ) : cell.valueLabel !== undefined ? (
                cell.valueLabel
              ) : (
                <>
                  {shown}
                  {cell.unit ? (
                    <span className="text-base text-foreground-secondary">
                      {" "}
                      {cell.unit}
                    </span>
                  ) : null}
                </>
              )}
            </div>
            <div className="truncate text-[12.5px] leading-[1.2] text-foreground-secondary">
              {cell.label}
            </div>
            {cell.note != null && !loading ? (
              <div
                data-slot="stat-note"
                className="text-xs leading-[1.2] text-muted-foreground"
              >
                {cell.note}
              </div>
            ) : null}
          </div>
        </>
      )}
    </div>
  );
  const inner =
    cell.hint && !loading ? (
      <InfoTooltip text={cell.hint}>{body}</InfoTooltip>
    ) : (
      body
    );
  if (linked && cell.to) {
    return (
      <Link
        to={cell.to}
        className={cn(
          "block focus-visible:outline-2 focus-visible:outline-ring",
          span,
        )}
      >
        {inner}
      </Link>
    );
  }
  return inner;
}
