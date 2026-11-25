import { useState } from "react";
import { api, type ChangeApproval, type SessionInfo } from "../lib/api";
import { absoluteTime, relativeTime, shortText } from "../lib/format";
import {
  ACTION_LABEL,
  CHANGE_ACTIONS,
  DECIDED_STATUSES,
  isDecidable,
  mayApproveAction,
  paramsLine,
  statusLabel,
  statusTone,
} from "../lib/changeApprovals";
import { useAsync } from "../lib/useAsync";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  EmptyState,
  Loading,
  Notice,
  PageHead,
  Segmented,
  Switch,
} from "../components/ui";

type Tab = "pending" | "decided";

const TABS: readonly { value: Tab; label: string }[] = [
  { value: "pending", label: "Pending" },
  { value: "decided", label: "Decided" },
];

/**
 * Two-person change approval: a tenant can require a second, different
 * person to confirm four sensitive actions -- turning enforcement off,
 * changing retention, changing the billing plan, publishing policies (an
 * emergency publish always needs one). In the default mode
 * ("direct") nothing lands here; the covered handlers behave as before.
 *
 * The queue a decider works: pending rows, the two-distinct-approvers
 * rule (the requester cannot decide their own row), a decision with a
 * reason, and the settings that put an action behind two people in the
 * first place -- with the server's own warning that two-person approval on
 * the panic button delays the panic button.
 */
export function ChangeApprovals({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [tab, setTab] = useState<Tab>("pending");
  const [error, setError] = useState<string | undefined>();
  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({});

  // One request for every status, like the incident tabs: pending and
  // decided are split client-side, so a decision moves a row between the two
  // without the tabs drifting apart. Ten seconds, like the approval queue:
  // a pending row expires on the server's own clock, and the queue a
  // decider is working must feel live.
  const all = useAsync(() => api.changeApprovals(), [], {
    refreshMs: 10_000,
    onUnauthenticated,
  });

  const pendingRows = (all.data ?? []).filter((a) => a.status === "pending");
  const decidedRows = (all.data ?? [])
    .filter((a) => DECIDED_STATUSES.includes(a.status))
    .sort((a, b) => (b.decided_at ?? "").localeCompare(a.decided_at ?? ""));

  const canDecide = session.role !== "auditor";

  const decide = async (a: ChangeApproval, approve: boolean) => {
    setError(undefined);
    try {
      const note = noteDrafts[a.id]?.trim();
      if (approve) await api.changeApprove(a.id, note);
      else await api.changeDeny(a.id, note);
      setNoteDrafts((prev) => {
        const next = { ...prev };
        delete next[a.id];
        return next;
      });
      all.reload();
    } catch (err) {
      // Self-approval is a 403 the server refuses again ("you cannot
      // decide your own request"); an expired row is a 409 ("ask again").
      // Both are worth reading, so the message is the response's own.
      setError(
        err instanceof Error ? err.message : "Could not record the decision",
      );
    }
  };

  const cancel = async (a: ChangeApproval) => {
    setError(undefined);
    try {
      await api.changeCancel(a.id);
      all.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not cancel the request",
      );
    }
  };

  const counts = {
    pending: pendingRows.length,
    decided: decidedRows.length,
  };

  return (
    <>
      <PageHead
        title="Change approvals"
        subtitle="The changes that need a second person: enforcement off, retention, the billing plan, and publishing policies. An emergency publish always comes here."
      />

      {error ? <Notice>{error}</Notice> : null}

      <div className="filters">
        <Segmented
          kind="tabs"
          label="Filter by status"
          value={tab}
          onChange={setTab}
          options={TABS.map((t) => ({ ...t, count: counts[t.value] }))}
        />
        <span className="filters-divider" aria-hidden="true" />
        <span className="muted filters-status">
          A pending change expires after 24 hours; nobody has to act on it past
          that.
        </span>
      </div>

      {all.loading && !all.data ? (
        <Loading />
      ) : all.error ? (
        <Notice>{all.error}</Notice>
      ) : tab === "pending" ? (
        <div className="table-wrap">
          {pendingRows.length === 0 ? (
            <EmptyState>Nothing is waiting on a second person.</EmptyState>
          ) : (
            <table className="table-cards">
              <thead>
                <tr>
                  <th>Action</th>
                  <th>Change</th>
                  <th>Requested</th>
                  <th>By</th>
                  <th>Expires</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {pendingRows.map((a) => (
                  <PendingRow
                    key={a.id}
                    a={a}
                    session={session}
                    canDecide={canDecide}
                    note={noteDrafts[a.id] ?? ""}
                    onNoteChange={(note) =>
                      setNoteDrafts((prev) => ({ ...prev, [a.id]: note }))
                    }
                    onDecide={decide}
                    onCancel={() => void cancel(a)}
                  />
                ))}
              </tbody>
            </table>
          )}
        </div>
      ) : (
        <div className="table-wrap">
          {decidedRows.length === 0 ? (
            <EmptyState>Nothing has been decided yet.</EmptyState>
          ) : (
            <table className="table-cards">
              <thead>
                <tr>
                  <th>Decided</th>
                  <th>Outcome</th>
                  <th>Action</th>
                  <th>Change</th>
                  <th>Requested by</th>
                  <th>Decided by</th>
                  <th>Note</th>
                </tr>
              </thead>
              <tbody>
                {decidedRows.map((a) => (
                  <tr key={a.id}>
                    <td
                      className="muted"
                      title={a.decided_at ? absoluteTime(a.decided_at) : ""}
                    >
                      {a.decided_at ? relativeTime(a.decided_at) : "—"}
                    </td>
                    <td>
                      <OutcomeBadge a={a} />
                    </td>
                    <td>{ACTION_LABEL[a.action] ?? a.action}</td>
                    <td className="muted" title={paramsLine(a)}>
                      {shortText(paramsLine(a), 60)}
                      <Why reason={a.reason} />
                    </td>
                    <td className="muted">{a.requested_by_email || "—"}</td>
                    <td className="muted">{a.decided_by_email || "—"}</td>
                    <td title={a.decision_note}>
                      {a.decision_note ? shortText(a.decision_note, 48) : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      <SettingsCard session={session} onUnauthenticated={onUnauthenticated} />
    </>
  );
}

function OutcomeBadge({ a }: { a: ChangeApproval }) {
  const tone = statusTone(a.status);
  const label =
    a.status === "approved_apply_failed"
      ? "approved, apply failed"
      : statusLabel(a.status);
  return (
    <Badge className="badge" data-tone={tone}>
      <span className="badge-dot" aria-hidden="true" />
      {label}
    </Badge>
  );
}

function PendingRow({
  a,
  session,
  canDecide,
  note,
  onNoteChange,
  onDecide,
  onCancel,
}: {
  a: ChangeApproval;
  session: SessionInfo;
  canDecide: boolean;
  note: string;
  onNoteChange: (note: string) => void;
  onDecide: (a: ChangeApproval, approve: boolean) => void;
  onCancel: () => void;
}) {
  const mine = a.requested_by === session.user_id;
  const actionable = canDecide && !mine;
  const mayApprove = mayApproveAction(session.role, a.action);

  return (
    <tr>
      <td data-label="Action" title={a.action}>
        {ACTION_LABEL[a.action] ?? a.action}
      </td>
      <td data-label="Change" className="muted" title={paramsLine(a)}>
        {shortText(paramsLine(a), 60) || "—"}
        <Why reason={a.reason} />
      </td>
      <td
        data-label="Requested"
        className="muted"
        title={absoluteTime(a.requested_at)}
      >
        {relativeTime(a.requested_at)}
      </td>
      <td data-label="By" className="muted">
        {a.requested_by_email || "—"}
        {mine ? <span> · you</span> : null}
      </td>
      <td
        data-label="Expires"
        className="muted"
        title={absoluteTime(a.expires_at)}
      >
        {relativeTime(a.expires_at)}
        {isDecidable(a) ? null : (
          <div className="tile-note attention" style={{ marginTop: 2 }}>
            expired
          </div>
        )}
      </td>
      <td data-wide>
        {mine ? (
          <span className="muted" style={{ fontSize: 12.5 }}>
            Your own request -- a second, different person must decide it.
          </span>
        ) : actionable ? (
          <div className="approval-actions">
            <Input
              type="text"
              placeholder="Note (optional)"
              value={note}
              onChange={(e) => onNoteChange(e.target.value)}
            />
            <button
              className={buttonVariants({ variant: "outline", size: "sm" })}
              data-decision="approve"
              disabled={!mayApprove}
              title={
                mayApprove
                  ? undefined
                  : "Approving applies the change, so it needs the permission to make it. You can deny it."
              }
              onClick={() => onDecide(a, true)}
            >
              Approve
            </button>
            <button
              className={buttonVariants({ variant: "outline", size: "sm" })}
              data-decision="deny"
              onClick={() => onDecide(a, false)}
            >
              Deny
            </button>
          </div>
        ) : (
          <span className="muted" style={{ fontSize: 12.5 }}>
            Only a decider who is not the requester can act.
          </span>
        )}
        {mine ? (
          <button
            type="button"
            className={buttonVariants({ variant: "outline", size: "sm" })}
            style={{ marginTop: 6 }}
            onClick={onCancel}
          >
            Cancel request
          </button>
        ) : null}
      </td>
    </tr>
  );
}

/** The mode of every covered action, and the warning that putting the
 *  panic button behind two people delays the panic button. Only
 *  approval.configure (the owner) may change them; everyone else reads. */
function SettingsCard({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  // approval.configure: owners and admins in the built-in matrix; a custom
  // role could carry it too, and the server's 403 is the answer then.
  const isOwner = session.role === "owner";
  const canConfigure = session.role === "owner" || session.role === "admin";
  const [message, setMessage] = useState<
    { tone: "success" | "error"; text: string } | undefined
  >();

  const settings = useAsync(() => api.changeSettings(), [], {
    onUnauthenticated,
  });

  const setMode = async (
    action: (typeof CHANGE_ACTIONS)[number],
    mode: "direct" | "two_person",
  ) => {
    setMessage(undefined);
    try {
      await api.changeSetSetting(action, mode);
      settings.reload();
      setMessage({
        tone: "success",
        text: `${ACTION_LABEL[action]} now ${mode === "two_person" ? "needs a second person" : "applies directly"}.`,
      });
    } catch (err) {
      setMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not change the mode",
      });
    }
  };

  if (settings.loading && !settings.data) return <Loading />;
  if (settings.error) return <Notice>{settings.error}</Notice>;

  const s = settings.data;

  return (
    <div className="card" style={{ marginTop: 20 }}>
      <h2 className="card-title">Which actions need a second person</h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        The default is direct: nothing here waits. Turn one on and its requests
        land in the queue above until a different person decides it or it
        expires.
      </p>
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}

      {s?.warnings["enforcement.disable"] ? (
        <div className="notice notice-warning">
          {s.warnings["enforcement.disable"]}
        </div>
      ) : null}

      <div
        style={{
          display: "flex",
          flexDirection: "column",
          gap: 10,
          marginTop: 12,
        }}
      >
        {CHANGE_ACTIONS.map((action) => {
          const mode = s?.settings[action] ?? "direct";
          const warning = s?.warnings[action];
          return (
            <div
              key={action}
              style={{ display: "flex", alignItems: "center", gap: 10 }}
            >
              <div style={{ flexGrow: 1, minWidth: 0 }}>
                <strong>{ACTION_LABEL[action]}</strong>
                <div
                  className="muted"
                  style={{ fontSize: 12.5 }}
                  title={action}
                >
                  {mode === "two_person"
                    ? (warning ??
                      (action === "bundle.publish"
                        ? "Every publish and restore waits for a second person. Rolling back a rollout never does."
                        : "Waits for a second person to decide it."))
                    : action === "bundle.publish"
                      ? "Applies directly, except an emergency publish, which always waits for a second person."
                      : "Applies directly; no approval."}
                </div>
              </div>
              <Switch
                checked={mode === "two_person"}
                onChange={(v) =>
                  void setMode(action, v ? "two_person" : "direct")
                }
                label="Two-person approval"
                disabled={!canConfigure || (mode === "two_person" && !isOwner)}
                title={
                  mode === "two_person" && !isOwner
                    ? "Only an owner can switch a two-person approval off."
                    : undefined
                }
                name={`two-person-${action}`}
              />
            </div>
          );
        })}
      </div>

      {!canConfigure ? (
        <p className="tile-note" style={{ marginTop: 10 }}>
          Changing the modes needs{" "}
          <span className="mono">approval.configure</span>; the mode applies to
          every request from that moment.
        </p>
      ) : null}
    </div>
  );
}

/** The requester's stated reason, which the person deciding has to weigh. */
function Why({ reason }: { reason: string }) {
  if (!reason) return null;
  return (
    <div className="tile-note" title={reason}>
      Why: {shortText(reason, 120)}
    </div>
  );
}
