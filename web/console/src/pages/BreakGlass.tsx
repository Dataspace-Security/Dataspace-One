import { useState } from "react";
import { api, type BreakGlassGrant, type SessionInfo } from "../lib/api";
import { absoluteTime, relativeTime, shortText } from "../lib/format";
import {
  DURATION_CHOICES,
  DEFAULT_MINUTES,
  expiryLine,
  grantState,
  isQueuedBreakGlass,
  mayRevoke,
  reasonProblem,
} from "../lib/breakGlass";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice, PageHead } from "../components/ui";
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import { Hint } from "@/components/ui/hint";

export const REQUEST_ELEVATION_HINT =
  "Gives you the elevated permissions at once, with no approver, until the time you pick runs out, and every owner is notified. If the owner has turned on the two-person rule, the request is queued instead: a different, step-up-proven owner or admin approves it, and they are told the moment you ask.";
export const END_GRANT_HINT =
  "Asks why, then takes the elevated permissions away from this holder at once, and every owner is notified that it ended.";

/**
 * Break-glass elevation: a time-boxed, reason-required grant of the admin
 * permission set, for the role that holds the least standing power (the
 * analyst). It is the last thing a person on the night shift does, and the
 * first thing the morning shift looks at.
 *
 * The rules the form follows -- a reason of at least 15 characters, at most
 * 120 minutes, one live grant per person, no extension -- live in
 * lib/breakGlass.ts and are enforced again by the server; the page only
 * refuses to offer what the server would refuse. Every activation and every
 * ending (the expiry sweep writes it, this page's revoke writes it) is a
 * `break_glass.*` audit row and an alert to the owners; nothing here is
 * silent.
 *
 * The read is itself gated: without breakglass.view a caller sees their own
 * grants and no one else's, and the auditor -- who holds the view but never
 * the request or the revoke -- is the read-only version of this page: the
 * whole list, no actions.
 */
export function BreakGlass({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [reason, setReason] = useState("");
  // The reason is required, but an untouched field is not yet wrong: the
  // message waits until the person has been in the field and left it empty.
  const [reasonTouched, setReasonTouched] = useState(false);
  const [minutes, setMinutes] = useState(DEFAULT_MINUTES);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<
    { tone: "success" | "error" | "warning"; text: string } | undefined
  >();
  const [revoking, setRevoking] = useState<BreakGlassGrant | undefined>();
  const [revokeWhy, setRevokeWhy] = useState("");

  // Ten seconds, like the approvals queue: a live grant counts down, and
  // "expires in a minute" going stale is the one thing this page must not
  // get wrong.
  const grants = useAsync(() => api.breakGlass(), [], {
    refreshMs: 10_000,
    onUnauthenticated,
  });

  const isAuditor = session.role === "auditor";
  const isOwner = session.role === "owner";
  // The built-in matrix gives breakglass.request to the analyst alone:
  // owners and admins already hold the set an elevation would add, and an
  // auditor is refused by the server. The form therefore stays open to every
  // role except the auditor, and the note below says so for the built-in
  // roles that cannot hold the permission; a custom role could grant it to
  // anyone, and the server's 403 is the answer until one does.

  const request = async () => {
    setBusy(true);
    setMessage(undefined);
    try {
      const r = await api.breakGlassRequest(reason.trim(), minutes);
      if (isQueuedBreakGlass(r)) {
        setMessage({
          tone: "success",
          text:
            `Queued: your elevation takes effect only when a different, ` +
            `step-up-proven owner or admin approves it in Change approvals; ` +
            `they were told, and the request stays approvable until ` +
            `${absoluteTime(r.change_approval.expires_at)}.`,
        });
      } else {
        setMessage({
          tone: "success",
          text: `Elevated until ${absoluteTime(r.expires_at)}. The owners were told, and the audit log says so; the grant ends on its own.`,
        });
      }
      setReason("");
      setMinutes(DEFAULT_MINUTES);
      grants.reload();
    } catch (err) {
      // 409: already holds a live grant, and it cannot be extended -- the
      // second window needs a second request. 403: the role does not hold
      // the permission (an auditor never will).
      setMessage({
        tone: "error",
        text:
          err instanceof Error ? err.message : "Could not request elevation",
      });
    } finally {
      setBusy(false);
    }
  };

  const revoke = async () => {
    if (!revoking) return;
    setBusy(true);
    setMessage(undefined);
    try {
      await api.breakGlassRevoke(revoking.id, revokeWhy.trim() || undefined);
      setMessage({
        tone: "warning",
        text: `Ended the grant for ${revoking.user_email}. The audit row says who did it and why.`,
      });
      setRevoking(undefined);
      setRevokeWhy("");
      grants.reload();
    } catch (err) {
      setMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not end the grant",
      });
    } finally {
      setBusy(false);
    }
  };

  const problem = reasonProblem(reason);
  const live = (grants.data ?? []).filter((g) => grantState(g).live);
  // One live grant per user, not per tenant: the 409 the server answers
  // when this person already holds one, which the button refuses up front.
  const myLive = live.find((g) => g.user_id === session.user_id);

  return (
    <>
      <PageHead
        title="Break-glass"
        subtitle="Time-boxed elevated access for the roles that hold least standing power. Every grant is audited and announced to the owners; it ends on its own."
      />

      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}

      <div className="grid-2">
        <section className="card">
          <h2 className="card-title">Request elevation</h2>
          {isAuditor ? (
            <p className="tile-note" style={{ marginTop: -6 }}>
              An auditor can read every grant and change nothing, including this
              form: the server refuses an auditor's elevation outright.
            </p>
          ) : (
            <>
              <p className="tile-note" style={{ marginTop: -6 }}>
                The admin permission set for up to two hours, minus the acts
                that widen the grant (custom roles, approval settings,
                break-glass administration). It cannot extend itself; a new
                window is a new request.
              </p>
              <div className="field" style={{ margin: "10px 0" }}>
                <label htmlFor="bg-reason">Why</label>
                <Textarea
                  id="bg-reason"
                  rows={2}
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  onBlur={() => setReasonTouched(true)}
                  placeholder="What is broken, and what the elevation unlocks"
                  aria-invalid={reasonTouched && problem !== undefined}
                />
                {reasonTouched && problem ? (
                  <span
                    className="tile-note attention"
                    style={{ display: "block", marginTop: 4 }}
                  >
                    {problem}
                  </span>
                ) : null}
              </div>
              <div className="field" style={{ margin: "0 0 10px" }}>
                <label htmlFor="bg-minutes">For</label>
                <select
                  id="bg-minutes"
                  className="select"
                  value={minutes}
                  onChange={(e) => setMinutes(Number(e.target.value))}
                >
                  {DURATION_CHOICES.map((c) => (
                    <option key={c.minutes} value={c.minutes}>
                      {c.label}
                    </option>
                  ))}
                </select>
              </div>
              <Hint text={REQUEST_ELEVATION_HINT}>
                <span
                  className="inline-flex"
                  tabIndex={busy || !!problem || !!myLive ? 0 : undefined}
                >
                  <button
                    className={buttonVariants({ variant: "default" })}
                    disabled={busy || !!problem || !!myLive}
                    onClick={() => void request()}
                  >
                    {busy ? "Requesting…" : "Request elevation"}
                  </button>
                </span>
              </Hint>
              {myLive ? (
                <span
                  className="tile-note attention"
                  style={{ marginLeft: 10 }}
                >
                  You already hold a live grant until{" "}
                  {absoluteTime(myLive.expires_at)}; it cannot be extended.
                </span>
              ) : null}
            </>
          )}
          {!isAuditor && (isOwner || session.role === "admin") ? (
            <p className="tile-note" style={{ marginTop: 8 }}>
              You already hold the powers an elevation would add: the built-in
              owner and admin roles do not carry{" "}
              <span className="mono">breakglass.request</span>, so the server
              refuses the request unless a custom role grants it. The form stays
              for that case; the 403 is the answer until then.
            </p>
          ) : null}
        </section>

        <section className="card">
          <h2 className="card-title">Active grants</h2>
          <p className="tile-note" style={{ marginTop: -6 }}>
            {isOwner
              ? "Every grant in the workspace. You may end any of them; the holder may end their own."
              : isAuditor
                ? "Every grant in the workspace, read-only: the auditor's view of it."
                : "Your own grants."}
          </p>
          {grants.loading && !grants.data ? (
            <Loading />
          ) : grants.error ? (
            <Notice>{grants.error}</Notice>
          ) : live.length === 0 ? (
            <EmptyState>No one is elevated right now.</EmptyState>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Holder</th>
                    <th>Reason</th>
                    <th>Expires</th>
                    {isAuditor ? null : <th />}
                  </tr>
                </thead>
                <tbody>
                  {live.map((g) => (
                    <tr key={g.id}>
                      <td>
                        <span
                          className="muted"
                          style={{ display: "block", fontSize: 12.5 }}
                        >
                          {relativeTime(g.requested_at)}
                        </span>
                        {g.user_email}
                        {g.user_id === session.user_id ? (
                          <span className="muted"> · you</span>
                        ) : null}
                      </td>
                      <td className="muted" title={g.reason}>
                        {shortText(g.reason, 48)}
                      </td>
                      <td title={absoluteTime(g.expires_at)}>
                        <span
                          style={{
                            color:
                              new Date(g.expires_at).getTime() - Date.now() <
                              15 * 60_000
                                ? "var(--serious, #b45309)"
                                : undefined,
                            fontWeight: 600,
                          }}
                        >
                          {expiryLine(g)}
                        </span>
                        <div className="tile-note" style={{ marginTop: 2 }}>
                          until {absoluteTime(g.expires_at)}
                        </div>
                      </td>
                      {isAuditor ? null : (
                        <td style={{ textAlign: "right" }}>
                          {mayRevoke(g, session.user_id, isOwner) ? (
                            <Hint text={END_GRANT_HINT}>
                              <button
                                type="button"
                                className={buttonVariants({ variant: "destructive", size: "sm" })}
                                onClick={() => {
                                  setRevoking(g);
                                  setRevokeWhy("");
                                }}
                              >
                                End
                              </button>
                            </Hint>
                          ) : null}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {revoking ? (
        <ConfirmEnd
          grant={revoking}
          why={revokeWhy}
          busy={busy}
          onWhy={setRevokeWhy}
          onEnd={() => void revoke()}
          onCancel={() => setRevoking(undefined)}
        />
      ) : null}

      <EndedCard
        grants={(grants.data ?? []).filter((g) => !grantState(g).live)}
      />
    </>
  );
}

/** The inline reason, the way every destructive act in this console confirms. */
function ConfirmEnd({
  grant,
  why,
  busy,
  onWhy,
  onEnd,
  onCancel,
}: {
  grant: BreakGlassGrant;
  why: string;
  busy: boolean;
  onWhy: (why: string) => void;
  onEnd: () => void;
  onCancel: () => void;
}) {
  return (
    <form
      className="notice notice-error confirm-inline"
      style={{ marginTop: 14 }}
      onSubmit={(e) => {
        e.preventDefault();
        if (!busy) onEnd();
      }}
    >
      <strong>End the grant for {grant.user_email}?</strong>
      <span>
        They lose the elevated permissions at once, mid-task. The audit row
        records why.
      </span>
      <div className="confirm-inline-row">
        <Input
          value={why}
          onChange={(e) => onWhy(e.target.value)}
          placeholder="Why ending it now?"
          aria-label="Reason"
        />
        <button
          type="submit"
          className={buttonVariants({ variant: "destructive", size: "sm" })}
          disabled={busy}
        >
          {busy ? "Working…" : "End grant"}
        </button>
        <button
          type="button"
          className={buttonVariants({ variant: "outline", size: "sm" })}
          onClick={onCancel}
          disabled={busy}
        >
          Keep
        </button>
      </div>
    </form>
  );
}

/** The ended ones, most recent first: how it stopped, and when. */
function EndedCard({ grants }: { grants: BreakGlassGrant[] }) {
  if (grants.length === 0) return null;
  return (
    <div className="card" style={{ marginTop: 20 }}>
      <h2 className="card-title">Recently ended</h2>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Holder</th>
              <th>Reason</th>
              <th>Ended</th>
            </tr>
          </thead>
          <tbody>
            {grants.slice(0, 10).map((g) => {
              const state = grantState(g);
              return (
                <tr key={g.id}>
                  <td>{g.user_email}</td>
                  <td className="muted" title={g.reason}>
                    {shortText(g.reason, 48)}
                  </td>
                  <td className="muted">
                    <span>
                      {state.label}
                      {state.label === "expired" ? " by the sweep" : ""}
                    </span>
                    <div className="tile-note" style={{ marginTop: 2 }}>
                      {expiryLine(g)}
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
