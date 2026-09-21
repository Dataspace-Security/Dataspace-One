import { useState } from "react";
import { api, type EventRow, type SessionInfo } from "../lib/api";
import {
  absoluteTime,
  describeMatches,
  relativeTime,
  shortPath,
} from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice, PageHead } from "../components/ui";

/** Plain-language outcome, not the raw verdict vocabulary an analyst reads
 *  elsewhere on this console. The person reading this page did not choose
 *  to learn what "quarantine" means as a policy term. */
const OUTCOME_COPY: Record<string, string> = {
  allow: "Allowed",
  log: "Recorded, nothing else happened",
  warn: "You were shown a warning",
  justify: "You were asked for a reason",
  approve: "Approved by someone else before it went through",
  block: "Blocked",
  quarantine: "Quarantined",
  encrypt: "Encrypted before it left",
};

function outcomeFor(event: EventRow): string {
  const copy = OUTCOME_COPY[event.verdict] ?? event.verdict;
  if (
    !event.enforced &&
    ["block", "quarantine", "encrypt"].includes(event.verdict)
  ) {
    return `${copy} (monitor mode -- not actually stopped)`;
  }
  return copy;
}

export function MyActivity({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [extraPages, setExtraPages] = useState<EventRow[]>([]);
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState<string | undefined>();
  const [exhausted, setExhausted] = useState(false);

  const activity = useAsync(() => api.myEvents(), [], { onUnauthenticated });

  const rows = [...(activity.data?.events ?? []), ...extraPages];
  const cursor = extraPages.at(-1)?.occurred_at ?? activity.data?.nextBefore;
  const canLoadMore = !exhausted && Boolean(cursor);

  const loadMore = async () => {
    if (!cursor) return;
    setLoadingMore(true);
    setMoreError(undefined);
    try {
      const next = await api.myEvents(cursor);
      setExtraPages((pages) => [...pages, ...next.events]);
      if (!next.nextBefore) setExhausted(true);
    } catch (err) {
      setMoreError(err instanceof Error ? err.message : "Could not load more");
    } finally {
      setLoadingMore(false);
    }
  };

  if (activity.loading && !activity.data) return <Loading />;
  if (activity.error) return <Notice>{activity.error}</Notice>;

  return (
    <>
      <PageHead
        title="My activity"
        subtitle={`Everything this console has recorded about ${session.email}'s own actions, and why -- nothing about anyone else.`}
        actions={
          <button className="button button-small" onClick={activity.reload}>
            Refresh
          </button>
        }
      />

      {moreError ? <Notice>{moreError}</Notice> : null}

      <div className="table-wrap">
        {rows.length === 0 ? (
          <EmptyState>
            Nothing recorded for your own account yet. This page only ever shows
            your own activity, not the whole fleet.
          </EmptyState>
        ) : (
          <table>
            <thead>
              <tr>
                <th>When</th>
                <th>What happened</th>
                <th>Detected</th>
                <th>Outcome</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((event) => (
                <tr key={event.id}>
                  <td className="muted" title={absoluteTime(event.occurred_at)}>
                    {relativeTime(event.occurred_at)}
                  </td>
                  <td>
                    {event.operation}
                    {event.object_path ? (
                      <>
                        {" "}
                        <span className="path" title={event.object_path}>
                          {shortPath(event.object_path)}
                        </span>
                      </>
                    ) : null}
                  </td>
                  <td className="muted">
                    {describeMatches(event.matches) || "nothing specific"}
                    {event.label ? ` · ${event.label}` : ""}
                  </td>
                  <td>{outcomeFor(event)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {canLoadMore ? (
        <div style={{ marginTop: 12 }}>
          <button
            className="button button-small"
            onClick={loadMore}
            disabled={loadingMore}
          >
            {loadingMore ? "Loading…" : "Load more"}
          </button>
        </div>
      ) : null}
    </>
  );
}
