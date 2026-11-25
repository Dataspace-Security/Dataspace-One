import { useState } from "react";
import { api, type ApprovalRequest, type SessionInfo } from "../lib/api";
import {
  absoluteTime,
  channelLabel,
  relativeTime,
  shortText,
} from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { UserName } from "../components/UserName";
import {
  durationWords,
  durationsUpTo,
  exceptionsApi,
  grantScope,
  isException,
  kindLabel,
  timeLeft,
  type ExceptionGrant,
} from "../lib/exceptions";
import { useLayout } from "../lib/useMediaQuery";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  ConfirmButton,
  EmptyState,
  Loading,
  Notice,
  PageHead,
} from "../components/ui";

/**
 * Exception requests: two kinds of request in one queue.
 *
 * An exception request is a person stopped by a policy in the browser
 * asking, from the prompt itself, for an exception: a reason and an hour, a
 * day or a week. Approving one grants it -- for as long as asked or shorter,
 * on that device, for that person, and (unless the approver widens it) only
 * to the destination asked about. The device receives it signed, enforces
 * the expiry on its own clock, and tells the person; "Exceptions in force"
 * below lists what is running, with time left and Revoke. USB and file
 * operations have no prompt on the device, so they cannot ask.
 *
 * The other kind is the browser/AI-prompt channel's `approve` verdict, and the whole of it: a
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
  // What an approver chose for an exception request before deciding: the
  // time box to grant and whether to keep it to the destination asked about.
  const [grantDrafts, setGrantDrafts] = useState<
    Record<string, { duration?: string; narrow?: boolean }>
  >({});
  // A phone card has room for the whole message; a table cell does not, and
  // the leading ellipsis that keeps the destination readable in a cell hides
  // what was asked for when the card is all there is.
  const phone = useLayout() === "phone";

  // Ten seconds: this is a queue a person is expected to act on, not a
  // dashboard left open on a wall. A device waiting on a decision retries on
  // its own schedule, so the console does not need to be much faster than
  // that to feel live.
  // An auditor decides nothing and the server refuses them the pending queue,
  // so it is not asked for: asking made the page open on a raw "insufficient
  // permissions" and re-ask every ten seconds, each one a refusal written to
  // the audit log.
  const canDecide = session.role !== "auditor";
  const approvals = useAsync(
    () => (canDecide ? api.approvals() : Promise.resolve([])),
    [canDecide],
    { refreshMs: canDecide ? 10_000 : undefined, onUnauthenticated },
  );

  // An auditor reads everything and decides nothing, the same boundary
  // every other triage action in this console draws -- but GET
  // /api/v1/approvals/decided is history, not an action, the same
  // distinction handleListIncidentNotes already draws for an incident's
  // own notes ("an auditor's whole job is reading these"), so it is open
  // to every authenticated role, unlike the pending queue above.
  const decided = useAsync(() => api.decidedApprovals(), [], {
    onUnauthenticated,
  });

  // Every role reads what is in force, like the decided history below.
  const active = useAsync(() => exceptionsApi.active(), [], {
    refreshMs: 60_000,
    onUnauthenticated,
  });

  const revoke = async (grant: ExceptionGrant) => {
    setError(undefined);
    try {
      await exceptionsApi.revoke(grant.id);
      active.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not revoke the exception",
      );
    }
  };

  const decide = async (id: string, approve: boolean) => {
    setError(undefined);
    try {
      const request = (approvals.data ?? []).find((r) => r.id === id);
      const grant =
        approve && request && isException(request)
          ? grantDrafts[id]
          : undefined;
      await api.decideApproval(id, approve, noteDrafts[id], grant);
      setNoteDrafts((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      approvals.reload();
      decided.reload();
      active.reload();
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
        title="Exception requests"
        subtitle="People asking for an exception to a policy that stopped them, and browser or AI-prompt operations waiting on a decision."
      />

      {error ? <Notice>{error}</Notice> : null}

      {rows.some(isException) ? (
        <p className="tile-note" data-testid="exception-scope">
          Approving an exception request lifts that policy for that person on
          their device, for the time you choose (as long as they asked or
          shorter) and, unless you untick it, only to the destination they asked
          about. Their device is told, and so are they. Declining tells them
          too, with your note.
        </p>
      ) : null}

      {approvals.loading && !approvals.data ? (
        <Loading />
      ) : approvals.error ? (
        <Notice>{approvals.error}</Notice>
      ) : (
        <div className="table-wrap">
          {rows.length === 0 ? (
            <EmptyState>
              {canDecide
                ? "Nothing is waiting on a decision."
                : "The queue of requests waiting on a decision is for the people who decide them. The decided history is below."}
            </EmptyState>
          ) : (
            <table className="table-cards">
              <thead>
                <tr>
                  <th>Requested</th>
                  <th>Kind</th>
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
                    full={phone}
                    note={noteDrafts[request.id] ?? ""}
                    onNoteChange={(note) =>
                      setNoteDrafts((prev) => ({ ...prev, [request.id]: note }))
                    }
                    grant={grantDrafts[request.id] ?? {}}
                    onGrantChange={(grant) =>
                      setGrantDrafts((prev) => ({
                        ...prev,
                        [request.id]: { ...prev[request.id], ...grant },
                      }))
                    }
                    onDecide={decide}
                  />
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      <ActiveExceptions
        grants={active.data}
        loading={active.loading}
        error={active.error}
        canRevoke={canDecide}
        onRevoke={revoke}
      />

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
            <table className="table-cards">
              <thead>
                <tr>
                  <th>Decided</th>
                  <th>Outcome</th>
                  <th>Kind</th>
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
                      data-label="Decided"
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
                    <td data-label="Outcome">
                      {request.status}
                      {request.granted_duration &&
                      request.granted_duration !== request.duration
                        ? ` · for ${durationWords(request.granted_duration)}`
                        : ""}
                    </td>
                    <td data-label="Kind">{kindLabel(request)}</td>
                    <td data-label="Channel" className="muted">
                      {channelLabel(request.channel)}
                    </td>
                    <td data-label="User">
                      <UserName
                        className="path"
                        user={request.actor_user}
                        pseudonymous={request.user_pseudonymous}
                        max={28}
                      />
                    </td>
                    <td data-label="Message" data-wide title={request.message}>
                      {phone ? request.message : shortText(request.message, 60)}
                      <ExceptionDetail request={request} full={phone} />
                    </td>
                    <td data-label="By" className="muted">
                      {request.decided_by_email || "—"}
                    </td>
                    <td data-label="Note" title={request.note}>
                      {request.note ? shortText(request.note, 48) : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}

function ApprovalRow({
  request,
  canDecide,
  full,
  note,
  onNoteChange,
  grant,
  onGrantChange,
  onDecide,
}: {
  request: ApprovalRequest;
  canDecide: boolean;
  /** Show the whole message rather than its tail (phone cards). */
  full?: boolean;
  note: string;
  onNoteChange: (note: string) => void;
  grant: { duration?: string; narrow?: boolean };
  onGrantChange: (grant: { duration?: string; narrow?: boolean }) => void;
  onDecide: (id: string, approve: boolean) => void;
}) {
  const exception = isException(request);
  const choices = durationsUpTo(request.duration);
  const duration = grant.duration ?? choices[choices.length - 1];
  return (
    <tr>
      <td
        data-label="Requested"
        className="muted"
        title={absoluteTime(request.requested_at)}
      >
        {relativeTime(request.requested_at)}
      </td>
      <td data-label="Kind">{kindLabel(request)}</td>
      <td data-label="Channel" className="muted">
        {channelLabel(request.channel)}
      </td>
      <td data-label="User">
        <UserName
          className="path"
          user={request.actor_user}
          pseudonymous={request.user_pseudonymous}
          max={28}
        />
      </td>
      <td data-label="Message" data-wide title={request.message}>
        {full ? request.message : shortText(request.message, 72)}
        <ExceptionDetail request={request} full={full} />
      </td>
      {canDecide ? (
        <td data-wide>
          <div className="approval-actions">
            {exception ? (
              <>
                <select
                  className="input"
                  aria-label="Grant for"
                  value={duration}
                  onChange={(e) => onGrantChange({ duration: e.target.value })}
                >
                  {choices.map((d) => (
                    <option key={d} value={d}>
                      {durationWords(d)}
                    </option>
                  ))}
                </select>
                {request.destination ? (
                  <label className="tile-note" style={{ margin: 0 }}>
                    <input
                      type="checkbox"
                      checked={grant.narrow ?? true}
                      onChange={(e) =>
                        onGrantChange({ narrow: e.target.checked })
                      }
                    />{" "}
                    Only to {request.destination}
                  </label>
                ) : null}
              </>
            ) : null}
            <Input
              type="text"
              aria-label="Note for this decision (optional)"
              placeholder="Note (optional)"
              value={note}
              onChange={(e) => onNoteChange(e.target.value)}
            />
            <button
              className={buttonVariants({ variant: "outline", size: "sm" })}
              data-decision="approve"
              onClick={() => onDecide(request.id, true)}
            >
              Approve
            </button>
            <button
              className={buttonVariants({ variant: "outline", size: "sm" })}
              data-decision="deny"
              onClick={() => onDecide(request.id, false)}
            >
              {exception ? "Decline" : "Deny"}
            </button>
          </div>
        </td>
      ) : null}
    </tr>
  );
}

/**
 * What an exception request adds to its message: the policy, how long the
 * person asked for, and their reason in their own words.
 */
function ExceptionDetail({
  request,
  full,
}: {
  request: ApprovalRequest;
  full?: boolean;
}) {
  if (!isException(request)) return null;
  const parts = [
    request.policy_name ? `Policy: ${request.policy_name}` : "",
    request.duration ? `For ${durationWords(request.duration)}` : "",
  ].filter(Boolean);
  return (
    <div className="tile-note" data-testid="exception-detail">
      {parts.length ? <div>{parts.join(" · ")}</div> : null}
      {request.reason ? (
        <div title={request.reason}>
          Reason: {full ? request.reason : shortText(request.reason, 120)}
        </div>
      ) : null}
    </div>
  );
}

/**
 * The exceptions in force now: whose, for which policy, where, and how long
 * is left, with Revoke for those who decide. Revoking reaches an online
 * device within a couple of minutes; an offline one keeps the exception
 * until it is back or until it ends, whichever is first.
 */
function ActiveExceptions({
  grants,
  loading,
  error,
  canRevoke,
  onRevoke,
}: {
  grants?: ExceptionGrant[];
  loading: boolean;
  error?: string;
  canRevoke: boolean;
  onRevoke: (grant: ExceptionGrant) => void;
}) {
  return (
    <div
      className="card"
      style={{ marginTop: 20 }}
      data-testid="active-exceptions"
    >
      <h2 className="card-title">Exceptions in force</h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        Each ends on its own at the time shown, on the device's clock, even if
        the device is offline.
      </p>
      {loading && !grants ? (
        <Loading />
      ) : error ? (
        <Notice>{error}</Notice>
      ) : (grants ?? []).length === 0 ? (
        <EmptyState>No exception is in force.</EmptyState>
      ) : (
        <div className="table-wrap">
          <table className="table-cards">
            <thead>
              <tr>
                <th>Policy</th>
                <th>Who and where</th>
                <th>Ends</th>
                <th>Granted by</th>
                {canRevoke ? <th /> : null}
              </tr>
            </thead>
            <tbody>
              {(grants ?? []).map((g) => (
                <tr key={g.id}>
                  <td data-label="Policy">{g.policy_name || "—"}</td>
                  <td data-label="Who and where">{grantScope(g)}</td>
                  <td data-label="Ends" title={absoluteTime(g.expires_at)}>
                    {timeLeft(g.expires_at)}
                  </td>
                  <td data-label="Granted by" className="muted">
                    {g.created_by_email || "—"}
                  </td>
                  {canRevoke ? (
                    <td>
                      <ConfirmButton
                        label="Revoke"
                        armedLabel="Confirm revoke"
                        className={buttonVariants({ variant: "outline", size: "sm" })}
                        onConfirm={() => onRevoke(g)}
                      />
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
