import { useState } from "react";
import { api, type ApprovalRequest, type SessionInfo } from "../lib/api";
import { absoluteTime, relativeTime, shortPath } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice, PageHead } from "../components/ui";

/**
 * The browser/AI-prompt channel's `approve` verdict, and the whole of it: a
 * device denies an operation, asks here once, and a device's later retry of
 * the identical content either sails through or is denied again, once this
 * queue has answered.
 *
 * Nothing else in the product is gated this way. USB, print, email,
 * cloud_sync and the kernel-mediated file channel all have to answer inside
 * a fixed latency budget with nobody synchronous to ask, so they stay on
 * block/quarantine/justify -- see docs/POLICY_MODEL.md.
 */
export function Approvals({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [error, setError] = useState<string | undefined>();
  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({});

  // Ten seconds: this is a queue a person is expected to act on, not a
  // dashboard left open on a wall. A device waiting on a decision retries on
  // its own schedule, so the console does not need to be much faster than
  // that to feel live.
  const approvals = useAsync(() => api.approvals(), [], {
    refreshMs: 10_000,
    onUnauthenticated,
  });

  // An auditor reads everything and decides nothing, the same boundary
  // every other triage action in this console draws. GET
  // /api/v1/approvals/decided is gated the same way the pending queue
  // already is (investigatorOr403), so an auditor's own fetch would 403 --
  // skip it rather than surface that as a page error.
  const canDecide = session.role !== "auditor";
  const decided = useAsync(
    () => (canDecide ? api.decidedApprovals() : Promise.resolve([])),
    [canDecide],
    { onUnauthenticated },
  );

  const decide = async (id: string, approve: boolean) => {
    setError(undefined);
    try {
      await api.decideApproval(id, approve, noteDrafts[id]);
      setNoteDrafts((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      approvals.reload();
      decided.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not record the decision",
      );
    }
  };

  const rows = approvals.data ?? [];

  return (
    <>
      <PageHead
        title="Approvals"
        subtitle="Browser and AI-prompt operations waiting on a remote decision."
      />

      {error ? <Notice>{error}</Notice> : null}

      {approvals.loading && !approvals.data ? (
        <Loading />
      ) : approvals.error ? (
        <Notice>{approvals.error}</Notice>
      ) : (
        <div className="table-wrap">
          {rows.length === 0 ? (
            <EmptyState>Nothing is waiting on a decision.</EmptyState>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Requested</th>
                  <th>Channel</th>
                  <th>User</th>
                  <th>Message</th>
                  {canDecide ? <th /> : null}
                </tr>
              </thead>
              <tbody>
                {rows.map((request) => (
                  <ApprovalRow
                    key={request.id}
                    request={request}
                    canDecide={canDecide}
                    note={noteDrafts[request.id] ?? ""}
                    onNoteChange={(note) =>
                      setNoteDrafts((prev) => ({ ...prev, [request.id]: note }))
                    }
                    onDecide={decide}
                  />
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {canDecide ? (
        <div className="card" style={{ marginTop: 20 }}>
          <h2 className="card-title">Recently decided</h2>
          <p className="tile-note" style={{ marginTop: -6 }}>
            What happened to a request once it left the queue above, and who
            decided it.
          </p>
          {decided.loading && !decided.data ? (
            <Loading />
          ) : decided.error ? (
            <Notice>{decided.error}</Notice>
          ) : (decided.data ?? []).length === 0 ? (
            <EmptyState>Nothing has been decided yet.</EmptyState>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Decided</th>
                    <th>Outcome</th>
                    <th>Channel</th>
                    <th>User</th>
                    <th>Message</th>
                    <th>By</th>
                    <th>Note</th>
                  </tr>
                </thead>
                <tbody>
                  {(decided.data ?? []).map((request) => (
                    <tr key={request.id}>
                      <td
                        className="muted"
                        title={
                          request.decided_at
                            ? absoluteTime(request.decided_at)
                            : ""
                        }
                      >
                        {request.decided_at
                          ? relativeTime(request.decided_at)
                          : "—"}
                      </td>
                      <td>{request.status}</td>
                      <td className="muted">{request.channel}</td>
                      <td>
                        <span className="path">
                          {shortPath(request.actor_user ?? "—", 28)}
                        </span>
                      </td>
                      <td title={request.message}>
                        {shortPath(request.message, 60)}
                      </td>
                      <td className="muted">
                        {request.decided_by_email || "—"}
                      </td>
                      <td title={request.note}>
                        {request.note ? shortPath(request.note, 48) : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}
    </>
  );
}

function ApprovalRow({
  request,
  canDecide,
  note,
  onNoteChange,
  onDecide,
}: {
  request: ApprovalRequest;
  canDecide: boolean;
  note: string;
  onNoteChange: (note: string) => void;
  onDecide: (id: string, approve: boolean) => void;
}) {
  return (
    <tr>
      <td className="muted" title={absoluteTime(request.requested_at)}>
        {relativeTime(request.requested_at)}
      </td>
      <td className="muted">{request.channel}</td>
      <td>
        <span className="path">{shortPath(request.actor_user ?? "—", 28)}</span>
      </td>
      <td title={request.message}>{shortPath(request.message, 72)}</td>
      {canDecide ? (
        <td>
          <div className="filters" style={{ flexWrap: "nowrap" }}>
            <input
              className="input"
              type="text"
              placeholder="Note (optional)"
              value={note}
              onChange={(e) => onNoteChange(e.target.value)}
              style={{ width: 180 }}
            />
            <button
              className="button button-small"
              onClick={() => onDecide(request.id, true)}
            >
              Approve
            </button>
            <button
              className="button button-small"
              onClick={() => onDecide(request.id, false)}
            >
              Deny
            </button>
          </div>
        </td>
      ) : null}
    </tr>
  );
}
