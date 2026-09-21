import { useState } from "react";
import { api, type DataFlowEdge } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice, PageHead } from "../components/ui";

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

  const since =
    windowHours > 0
      ? new Date(Date.now() - windowHours * 3600_000).toISOString()
      : undefined;

  const flow = useAsync(() => api.dataFlow(since), [since], {
    onUnauthenticated,
  });

  const edges = flow.data ?? [];
  // The bars are relative to the busiest edge in view, not to some fixed
  // scale -- a fleet with ten events on its worst path and one with ten
  // thousand should both show their worst path filling the bar, because the
  // question this page answers is "which of my own paths carries the most",
  // not "how do I compare to some other tenant's volume".
  const maxEvents = Math.max(1, ...edges.map((e) => e.events));

  return (
    <>
      <PageHead
        title="Data flow"
        subtitle="Where labelled data actually moved -- by label, channel, and destination -- not just what happened on any one incident."
        actions={
          <button className="button button-small" onClick={flow.reload}>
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
      ) : (
        <div className="table-wrap">
          {edges.length === 0 ? (
            <EmptyState>
              No labelled data moved in this window. Widen it, or nothing has
              matched a detector yet.
            </EmptyState>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Label</th>
                  <th>Channel</th>
                  <th>Destination</th>
                  <th className="num">Events</th>
                  <th className="num">Blocked</th>
                  <th className="num">Max risk</th>
                  <th>Last seen</th>
                  <th>Volume</th>
                </tr>
              </thead>
              <tbody>
                {edges.map((e) => (
                  <FlowRow key={edgeKey(e)} edge={e} maxEvents={maxEvents} />
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </>
  );
}

function edgeKey(e: DataFlowEdge): string {
  return `${e.label}\u0000${e.channel}\u0000${e.destination_kind}`;
}

function FlowRow({
  edge,
  maxEvents,
}: {
  edge: DataFlowEdge;
  maxEvents: number;
}) {
  const escaped = edge.events - edge.blocked;
  const pct = Math.round((edge.events / maxEvents) * 100);
  return (
    <tr>
      <td>{edge.label}</td>
      <td className="muted">{edge.channel}</td>
      <td className="muted">{edge.destination_kind || "—"}</td>
      <td className="num">{edge.events.toLocaleString()}</td>
      <td className="num">
        {edge.blocked > 0 ? (
          edge.blocked.toLocaleString()
        ) : (
          <span className="muted">0</span>
        )}
      </td>
      <td className="num">{edge.max_risk}</td>
      <td className="muted" title={absoluteTime(edge.last_seen)}>
        {relativeTime(edge.last_seen)}
      </td>
      <td>
        <div
          className="flow-bar"
          title={
            escaped > 0
              ? `${escaped.toLocaleString()} of ${edge.events.toLocaleString()} were not stopped`
              : `All ${edge.events.toLocaleString()} event(s) on this path were stopped`
          }
        >
          <div className="flow-bar-fill" style={{ width: `${pct}%` }} />
        </div>
      </td>
    </tr>
  );
}
