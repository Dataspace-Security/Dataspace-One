import { useEffect, useState } from "react";
import {
  api,
  type AuditEntry,
  type AuditQuery,
  type SessionInfo,
} from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice, PageHead } from "../components/ui";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";

const PAGE = 100;

/** The windows somebody reviewing a change actually asks for. */
const WINDOWS: { label: string; hours: number }[] = [
  { label: "Last 24 hours", hours: 24 },
  { label: "Last 7 days", hours: 24 * 7 },
  { label: "Last 30 days", hours: 24 * 30 },
  { label: "Last 90 days", hours: 24 * 90 },
  { label: "All time", hours: 0 },
];

/**
 * The audit log, which until now the product wrote and nobody could read.
 *
 * Entries have gone into `audit_log` since the first migration, from
 * twenty-seven distinct actions — who viewed match evidence and who was refused
 * it, who retired a device, who turned a policy off, who changed how long this
 * tenant's data is kept. The only question that could be asked of them was
 * whether the hash chain was intact. So the product could prove its audit trail
 * had not been tampered with and could not show it to the person asking.
 *
 * Under the RBI's cyber-security direction and the DPDP Act that trail is the
 * thing an auditor asks to see, and "our DBA can run a query" is not an answer:
 * the people who need it are exactly the people without database credentials.
 *
 * Defaults to the last seven days rather than everything. An auditor arriving
 * at a log of a year's activity with no starting point is being handed the same
 * problem they came here to solve.
 */
export function Audit({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [filters, setFilters] = useState<AuditQuery>({});
  const [windowHours, setWindowHours] = useState(24 * 7);
  const [extraPages, setExtraPages] = useState<AuditEntry[]>([]);
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState<string | undefined>();

  const mayRead = session.role !== "analyst";

  // Anchored to the minute, as Events does: a `since` that moves on every
  // render changes the fetch key on every render, and the page refetches
  // until the server throttles it.
  const minute = Math.floor(Date.now() / 60_000) * 60_000;
  const since =
    windowHours > 0
      ? new Date(minute - windowHours * 3600_000).toISOString()
      : undefined;

  const query: AuditQuery = { ...filters, since, limit: PAGE };
  const key = JSON.stringify(query);

  const log = useAsync(() => api.auditLog(query), [key], { onUnauthenticated });
  const actions = useAsync(() => api.auditActions(), [], {});
  // The same endpoint the Compliance Center's audit_chain_intact probe uses,
  // not a second implementation of the check. Shown here because an auditor
  // reading entries needs to know they are intact *on this page* — a log you
  // can read and cannot trust is half of one.
  const chain = useAsync(() => api.verifyAudit(), [], {});

  useEffect(() => {
    setExtraPages([]);
    setMoreError(undefined);
  }, [key]);

  if (!mayRead) {
    return (
      <>
        <PageHead title="Audit log" />
        <Notice tone="warning">
          Reading the audit log requires an admin or auditor role. It records
          who viewed match evidence and who was refused it, which is a
          governance question rather than part of triaging an incident.
        </Notice>
      </>
    );
  }

  const rows = [...(log.data?.entries ?? []), ...extraPages];
  const cursor =
    extraPages.length > 0
      ? extraPages[extraPages.length - 1]!.seq
      : log.data?.nextBefore;
  const more = Boolean(cursor) && rows.length > 0 && rows.length % PAGE === 0;

  const loadMore = async () => {
    if (!cursor) return;
    setLoadingMore(true);
    setMoreError(undefined);
    try {
      const next = await api.auditLog({ ...query, before: cursor });
      setExtraPages((pages) => [...pages, ...next.entries]);
    } catch (err) {
      setMoreError(err instanceof Error ? err.message : "Could not load more");
    } finally {
      setLoadingMore(false);
    }
  };

  const filtered = Object.values(filters).some(Boolean) || windowHours > 0;

  if (log.loading && !log.data) return <Loading />;
  if (log.error)
    return (
      <>
        <PageHead title="Audit log" />
        <Notice>{log.error}</Notice>
      </>
    );

  return (
    <>
      <PageHead
        title="Audit log"
        subtitle="Every administrative action, hash-chained in the order it happened. Append-only: the application role cannot update or delete a row."
        actions={
          <button
            className={buttonVariants({ variant: "outline", size: "sm" })}
            onClick={() => {
              // Both, not just the list: the chain statement names how many
              // entries it verified, and one left behind the list reads as
              // "20 verified" beside 23 rows.
              log.reload();
              chain.reload();
            }}
          >
            Refresh
          </button>
        }
      />

      <ChainState state={chain.data} error={chain.error} />

      <div className="card" style={{ marginBottom: 16 }}>
        <div className="filter-row">
          <label>
            <span className="tile-note">When</span>
            <select
              className="select"
              value={windowHours}
              onChange={(e) => setWindowHours(Number(e.target.value))}
            >
              {WINDOWS.map((w) => (
                <option key={w.label} value={w.hours}>
                  {w.label}
                </option>
              ))}
            </select>
          </label>

          <label>
            <span className="tile-note">Action</span>
            <select
              className="select"
              value={filters.action ?? ""}
              onChange={(e) =>
                setFilters((f) => ({
                  ...f,
                  action: e.target.value || undefined,
                }))
              }
            >
              <option value="">Any</option>
              {(actions.data ?? []).map((a) => (
                <option key={a} value={a}>
                  {a}
                </option>
              ))}
            </select>
          </label>

          <label>
            <span className="tile-note">Who</span>
            <Input
              placeholder="exact email"
              value={filters.actor ?? ""}
              onChange={(e) =>
                setFilters((f) => ({
                  ...f,
                  actor: e.target.value || undefined,
                }))
              }
            />
          </label>

          <span className="muted">
            Showing {rows.length}
            {more ? "+" : ""}
          </span>
          {filtered || filters.actor ? (
            <button
              className="link"
              onClick={() => {
                setFilters({});
                setWindowHours(0);
              }}
            >
              clear
            </button>
          ) : null}
        </div>
      </div>

      {moreError ? <Notice>{moreError}</Notice> : null}

      <div className="table-wrap">
        {rows.length === 0 ? (
          <EmptyState>
            {filtered
              ? "Nothing matches these filters. Widen the window or clear a filter."
              : "Nothing has been recorded yet."}
          </EmptyState>
        ) : (
          <table>
            <thead>
              <tr>
                <th className="num">#</th>
                <th>When</th>
                <th>Who</th>
                <th>Action</th>
                <th>Target</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((e) => (
                <tr key={e.seq}>
                  <td className="num muted" title={`row hash ${e.row_hash}`}>
                    {e.seq}
                  </td>
                  <td
                    className="muted"
                    style={{ whiteSpace: "nowrap" }}
                    title={absoluteTime(e.occurred_at)}
                  >
                    {relativeTime(e.occurred_at)}
                  </td>
                  {/* An entry with no actor is the scheduled retention sweep.
                      Said in words rather than left blank: an empty cell reads
                      as missing data about a deletion. */}
                  <td>{e.actor || <span className="muted">system</span>}</td>
                  <td>{e.action}</td>
                  <td className="muted">
                    {e.target_type ? (
                      <>
                        {e.target_type}
                        {e.target_id ? (
                          <div className="path" title={e.target_id}>
                            {e.target_id}
                          </div>
                        ) : null}
                      </>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td className="muted cell-text">
                    {describeDetail(e.detail)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {more ? (
        <button
          className={buttonVariants({ variant: "outline" })}
          style={{ marginTop: 12 }}
          onClick={loadMore}
          disabled={loadingMore}
        >
          {loadingMore ? "Loading…" : "Load older"}
        </button>
      ) : null}
    </>
  );
}

/**
 * Whether the chain verifies, stated before any entry is read.
 *
 * Said out loud even when it is intact, quietly. The first instinct is to show
 * nothing until something is wrong — but an auditor cannot tell a silent page
 * from one where the check never ran, and "verified, 1,284 entries" is a
 * sentence they came here to be able to repeat. A failure is loud instead.
 *
 * A chain of zero entries is neither: nothing has been verified, and claiming
 * otherwise would be the page's first false statement.
 */
function ChainState({
  state,
  error,
}: {
  state?: { verified: boolean; rows_checked: number; detail?: string };
  error?: string;
}) {
  if (error) return <Notice tone="warning">Could not verify: {error}</Notice>;
  if (!state) return null;

  if (!state.verified) {
    return (
      <Notice>
        The hash chain does not verify after{" "}
        {state.rows_checked.toLocaleString()}{" "}
        {state.rows_checked === 1 ? "entry" : "entries"}
        {state.detail ? `: ${state.detail}` : ""}. Entries below that point
        cannot be relied on. This is append-only storage, so the likely causes
        are a restore from an inconsistent backup or direct database access.
      </Notice>
    );
  }
  if (state.rows_checked === 0) {
    return (
      <p className="tile-note">
        Nothing has been recorded yet, so there is no chain to verify.
      </p>
    );
  }
  return (
    <p className="tile-note">
      Hash chain verified — {state.rows_checked.toLocaleString()}{" "}
      {state.rows_checked === 1 ? "entry" : "entries"}, each one covering the
      hash of the one before it.
    </p>
  );
}

/**
 * The detail object as a short phrase: `enabled=false, version=3`.
 *
 * Rendered rather than dumped as JSON because this column sits in a table an
 * auditor scans, and the payloads are two or three scalars. Nested values fall
 * back to JSON rather than being flattened into something that looks like a
 * scalar and is not.
 */
export function describeDetail(detail?: Record<string, unknown>): string {
  if (!detail) return "";
  const parts = Object.entries(detail).map(([k, v]) => {
    if (v === null || typeof v === "object") return `${k}=${JSON.stringify(v)}`;
    return `${k}=${String(v)}`;
  });
  return parts.join(", ");
}
