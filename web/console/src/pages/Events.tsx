import { api } from "../lib/api";
import {
  absoluteTime,
  describeMatches,
  relativeTime,
  shortPath,
} from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  EmptyState,
  Loading,
  Notice,
  PageHead,
  RiskBadge,
} from "../components/ui";

export function Events({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const events = useAsync(() => api.events({ limit: 200 }), [], {
    refreshMs: 20_000,
    onUnauthenticated,
  });

  if (events.loading && !events.data) return <Loading />;
  if (events.error) return <Notice>{events.error}</Notice>;

  const rows = events.data ?? [];

  return (
    <>
      <PageHead
        title="Events"
        subtitle="Everything agents reported. File contents never leave the endpoint — only detector counts."
        actions={
          <button className="button button-small" onClick={events.reload}>
            Refresh
          </button>
        }
      />

      <div className="table-wrap">
        {rows.length === 0 ? (
          <EmptyState>
            No events yet. Enrol an agent and it will start reporting.
          </EmptyState>
        ) : (
          <table>
            <thead>
              <tr>
                <th>When</th>
                <th>Channel</th>
                <th>Object</th>
                <th>Label</th>
                <th>Detected</th>
                <th>Verdict</th>
                <th>Risk</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((event) => (
                <tr key={event.id}>
                  <td className="muted" title={absoluteTime(event.occurred_at)}>
                    {relativeTime(event.occurred_at)}
                  </td>
                  <td className="muted">{event.channel}</td>
                  <td>
                    <span className="path" title={event.object_path}>
                      {shortPath(event.object_path) || "—"}
                    </span>
                  </td>
                  <td>{event.label || "—"}</td>
                  <td className="muted">
                    {describeMatches(event.matches) || "—"}
                  </td>
                  <td>
                    {event.verdict}
                    {event.enforced ? "" : " (monitored)"}
                  </td>
                  <td>
                    {event.risk_score > 0 ? (
                      <RiskBadge score={event.risk_score} />
                    ) : (
                      "—"
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}
