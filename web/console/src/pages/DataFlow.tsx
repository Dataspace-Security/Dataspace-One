import { useState } from "react";
import { api, type DataFlowEdge } from "../lib/api";
import { absoluteTime, channelLabel, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { buttonVariants } from "@/components/ui/button";
import {
  EmptyState,
  Loading,
  Notice,
  PageHead,
  StatTile,
} from "../components/ui";

/** The windows an analyst actually asks for, rather than a date picker. */
const WINDOWS: { label: string; hours: number }[] = [
  { label: "Last 7 days", hours: 24 * 7 },
  { label: "Last 30 days", hours: 24 * 30 },
  { label: "Last 90 days", hours: 24 * 90 },
  { label: "All time", hours: 0 },
];

export function DataFlow({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const [windowHours, setWindowHours] = useState(24 * 30);

  // Anchored to the minute, as Events does: a `since` that moves on every
  // render changes the fetch key on every render, and the page refetches
  // until the server throttles it.
  const minute = Math.floor(Date.now() / 60_000) * 60_000;
  const since =
    windowHours > 0
      ? new Date(minute - windowHours * 3600_000).toISOString()
      : undefined;

  const flow = useAsync(() => api.dataFlow(since), [since], {
    onUnauthenticated,
  });

  const edges = flow.data ?? [];
  const totalEvents = edges.reduce((sum, e) => sum + e.events, 0);
  const totalBlocked = edges.reduce((sum, e) => sum + e.blocked, 0);
  const highestRisk = edges.reduce((max, e) => Math.max(max, e.max_risk), 0);

  return (
    <>
      <PageHead
        title="Data flow"
        subtitle="Where labelled data actually moved -- by label, channel, and destination -- not just what happened on any one incident."
        actions={
          <button className={buttonVariants({ variant: "outline", size: "sm" })} onClick={flow.reload}>
            Refresh
          </button>
        }
      />

      <div className="filters">
        <select
          className="select"
          value={windowHours}
          onChange={(e) => setWindowHours(Number(e.target.value))}
          aria-label="Time window"
        >
          {WINDOWS.map((w) => (
            <option key={w.hours} value={w.hours}>
              {w.label}
            </option>
          ))}
        </select>
      </div>

      {flow.loading && !flow.data ? (
        <Loading />
      ) : flow.error ? (
        <Notice>{flow.error}</Notice>
      ) : edges.length === 0 ? (
        <EmptyState>
          No labelled data moved in this window. Widen it, or nothing has
          matched a detector yet.
        </EmptyState>
      ) : (
        <>
          <div className="tile-row">
            <StatTile label="Events" value={totalEvents.toLocaleString()} />
            <StatTile
              label="Blocked"
              value={totalBlocked.toLocaleString()}
              note={`${Math.round((totalBlocked / totalEvents) * 100)}% of events on these paths`}
            />
            <StatTile label="Paths tracked" value={edges.length} />
            <StatTile
              label="Highest risk"
              value={highestRisk}
              note="out of 100"
              attention={highestRisk >= 80}
            />
          </div>

          <FlowChart edges={edges} />
        </>
      )}
    </>
  );
}

function edgeKey(e: DataFlowEdge): string {
  return `${e.label}\u0000${e.channel}\u0000${e.destination_kind}`;
}

/**
 * One bar per path, length proportional to its own event count against a
 * shared axis -- not the busiest row alone, so the reader can compare any two
 * rows against each other, not just against the top one.
 *
 * Each bar is itself a two-segment stack (blocked, in the same green
 * StatusBadge/resolved already uses; reached its destination, in the
 * product's own accent blue) -- part-to-whole riding on the same mark that
 * carries magnitude, per the stacked-bar-over-donut convention this console
 * already uses for risk-band distribution. Every value a segment encodes is
 * also printed as a number beside the bar, so nothing here is reachable only
 * by hovering.
 */
function FlowChart({ edges }: { edges: DataFlowEdge[] }) {
  const maxEvents = Math.max(...edges.map((e) => e.events));
  const axisMax = niceAxisMax(maxEvents);
  const ticks = axisTicks(axisMax);

  return (
    <div className="card flow-card">
      <div className="flow-chart-head">
        <h2 className="card-title">Events by path</h2>
        <div className="flow-legend">
          <span className="flow-legend-item">
            <span
              className="flow-swatch"
              data-seg="blocked"
              aria-hidden="true"
            />
            Blocked
          </span>
          <span className="flow-legend-item">
            <span className="flow-swatch" data-seg="open" aria-hidden="true" />
            Reached destination
          </span>
        </div>
      </div>

      <div className="flow-plot">
        {/* An overlay using the exact same grid template as each row below,
            so its column 2 lines up with every row's track column without
            needing to measure anything in JS. Absolutely positioned so it
            never takes part in row auto-placement -- the bug an earlier
            version of this hit when the gridlines shared one grid with the
            rows and blocked column 2 for every row after the first. */}
        <div className="flow-gridlines-layer flow-row-cols" aria-hidden="true">
          <div className="flow-gridlines">
            {ticks.map((t) => (
              <div
                key={t}
                className="flow-gridline"
                style={{ left: `${(t / axisMax) * 100}%` }}
              >
                <span className="flow-gridline-label">
                  {t.toLocaleString()}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="flow-rows">
          {edges.map((e) => (
            <FlowRow key={edgeKey(e)} edge={e} axisMax={axisMax} />
          ))}
        </div>
      </div>
    </div>
  );
}

function FlowRow({ edge, axisMax }: { edge: DataFlowEdge; axisMax: number }) {
  const escaped = edge.events - edge.blocked;
  const barPct = Math.min(100, (edge.events / axisMax) * 100);
  const blockedPct = edge.events > 0 ? (edge.blocked / edge.events) * 100 : 0;
  const openPct = 100 - blockedPct;

  return (
    <div className="flow-row flow-row-cols">
      <div className="flow-row-label">
        <span className="flow-row-title">{edge.label}</span>
        <span className="muted">
          {channelLabel(edge.channel)} · {edge.destination_kind || "—"}
        </span>
      </div>
      <div className="flow-row-track">
        <div
          className="flow-bar"
          style={{ width: `${barPct}%` }}
          title={
            escaped > 0
              ? `${edge.blocked.toLocaleString()} blocked, ${escaped.toLocaleString()} reached its destination`
              : `All ${edge.events.toLocaleString()} event(s) on this path were blocked`
          }
        >
          {edge.blocked > 0 ? (
            <div
              className="flow-seg"
              data-seg="blocked"
              style={{ width: `${blockedPct}%` }}
            />
          ) : null}
          {escaped > 0 ? (
            <div
              className="flow-seg"
              data-seg="open"
              style={{ width: `${openPct}%` }}
            />
          ) : null}
        </div>
      </div>
      <div className="flow-row-stats">
        <span className="flow-row-value">{edge.events.toLocaleString()}</span>
        <span className="muted">
          {edge.blocked.toLocaleString()} blocked · risk {edge.max_risk} ·{" "}
          <span title={absoluteTime(edge.last_seen)}>
            {relativeTime(edge.last_seen)}
          </span>
        </span>
      </div>
    </div>
  );
}

/** Rounds a raw maximum up to a clean axis ceiling: 1/2/5/10/20/50... times a
 *  power of ten, so tick labels read 0 / 25 / 50 / 75 / 100 rather than
 *  0 / 23 / 46 / 69 / 92. */
function niceAxisMax(max: number): number {
  if (max <= 0) return 4;
  const roughStep = max / 4;
  const magnitude = Math.pow(10, Math.floor(Math.log10(roughStep)));
  const residual = roughStep / magnitude;
  const niceResidual =
    residual > 5 ? 10 : residual > 2 ? 5 : residual > 1 ? 2 : 1;
  const step = niceResidual * magnitude;
  return step * 4;
}

function axisTicks(axisMax: number): number[] {
  const step = axisMax / 4;
  return [0, step, 2 * step, 3 * step, axisMax].map((t) => Math.round(t));
}
