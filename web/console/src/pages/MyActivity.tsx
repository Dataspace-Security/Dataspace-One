import { useState } from "react";
import {
  api,
  type AuditEntry,
  type EventRow,
  type SessionInfo,
} from "../lib/api";
import {
  absoluteTime,
  describeMatches,
  relativeTime,
  shortPath,
} from "../lib/format";
import { describeDetail } from "./Audit";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice, PageHead } from "../components/ui";
import { buttonVariants } from "@/components/ui/button";
import { UnverifiedMailbox } from "../components/UnverifiedMailbox";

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

/**
 * The person's own DLP verdicts and their console actions, side by side.
 *
 * Two different logs, labelled so they stay different: the events table is
 * agent telemetry about this account's own devices (what the DLP engine did
 * on files this user touched), and the audit table is what this user did in
 * this console (policy changes, evidence reads, device actions) -- the rows
 * the fleet-wide audit log already records, scoped to the caller. An analyst,
 * who has no access to the fleet log, has no self-history surface anywhere
 * else in the console.
 */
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

  // The console-actions section: the caller's own audit rows, paged on seq.
  const [extraAuditPages, setExtraAuditPages] = useState<AuditEntry[]>([]);
  const [auditLoadingMore, setAuditLoadingMore] = useState(false);
  const [auditMoreError, setAuditMoreError] = useState<string | undefined>();
  const [auditExhausted, setAuditExhausted] = useState(false);

  const audit = useAsync(() => api.myAudit(), [], { onUnauthenticated });

  const auditRows = [...(audit.data?.entries ?? []), ...extraAuditPages];
  const auditCursor = extraAuditPages.at(-1)?.seq ?? audit.data?.nextBefore;
  const canLoadMoreAudit = !auditExhausted && Boolean(auditCursor);

  const loadMoreAudit = async () => {
    if (!auditCursor) return;
    setAuditLoadingMore(true);
    setAuditMoreError(undefined);
    try {
      const next = await api.myAudit({ before: auditCursor });
      setExtraAuditPages((pages) => [...pages, ...next.entries]);
      if (!next.nextBefore) setAuditExhausted(true);
    } catch (err) {
      setAuditMoreError(
        err instanceof Error ? err.message : "Could not load more",
      );
    } finally {
      setAuditLoadingMore(false);
    }
  };

  if ((activity.loading || audit.loading) && !(activity.data && audit.data))
    return <Loading />;

  return (
    <>
      <PageHead
        title="My activity"
        subtitle={`Everything this console has recorded about ${session.email}'s own actions, and why -- nothing about anyone else.`}
        actions={
          <button
            className={buttonVariants({ variant: "outline", size: "sm" })}
            onClick={() => {
              activity.reload();
              audit.reload();
            }}
          >
            Refresh
          </button>
        }
      />

      {activity.error ? <Notice>{activity.error}</Notice> : null}
      {moreError ? <Notice>{moreError}</Notice> : null}

      {/* The events table: DLP telemetry about this user's own devices. */}
      <div className="table-wrap">
        <h3
          className="card-title"
          style={{ margin: 0, padding: "16px 16px 8px" }}
        >
          What the DLP engine recorded
        </h3>
        {activity.data && rows.length === 0 ? (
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
                  <td
                    className="muted"
                    style={{ whiteSpace: "nowrap" }}
                    title={absoluteTime(event.occurred_at)}
                  >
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
                    {/* An add-in check recorded under your own address but
                        never verified shows here labelled unverified, the
                        way the fleet event list does -- not as if you were
                        the confirmed user of the event. */}
                    <UnverifiedMailbox mailbox={event.unverified_mailbox} />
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
            className={buttonVariants({ variant: "outline", size: "sm" })}
            onClick={loadMore}
            disabled={loadingMore}
          >
            {loadingMore ? "Loading…" : "Load more"}
          </button>
        </div>
      ) : null}

      {audit.error ? <Notice>{audit.error}</Notice> : null}
      {auditMoreError ? <Notice>{auditMoreError}</Notice> : null}

      <div className="table-wrap" style={{ marginTop: 24 }}>
        <h3
          className="card-title"
          style={{ margin: 0, padding: "16px 16px 8px" }}
        >
          Your console actions
        </h3>
        {audit.data && auditRows.length === 0 ? (
          <EmptyState>
            No console actions recorded for your account yet. This section shows
            what you did in this console -- policy changes, evidence reads,
            device actions -- not agent activity on your devices.
          </EmptyState>
        ) : (
          <table>
            <thead>
              <tr>
                <th>When</th>
                <th>Action</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {auditRows.map((entry) => (
                <tr key={entry.seq}>
                  <td
                    className="muted"
                    style={{ whiteSpace: "nowrap" }}
                    title={absoluteTime(entry.occurred_at)}
                  >
                    {relativeTime(entry.occurred_at)}
                  </td>
                  <td>{entry.action}</td>
                  <td className="muted cell-text">
                    {describeDetail(entry.detail) || "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {canLoadMoreAudit ? (
        <div style={{ marginTop: 12 }}>
          <button
            className={buttonVariants({ variant: "outline", size: "sm" })}
            onClick={loadMoreAudit}
            disabled={auditLoadingMore}
          >
            {auditLoadingMore ? "Loading…" : "Load more"}
          </button>
        </div>
      ) : null}
    </>
  );
}
