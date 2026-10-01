import { useState } from "react";
import { Link } from "react-router-dom";
import { MoreHorizontal, UserPlus } from "lucide-react";
import { ApiError, api, type SessionInfo } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  ConfirmReason,
  Loading,
  Notice,
  PageHead,
  Segmented,
} from "../components/ui";
import {
  ROLE_MATRIX,
  TABS,
  assignableRoles,
  canEditRole,
  canInviteAs,
  canRemove,
  canSuspend,
  filterRows,
  initialsOf,
  outsideDomain,
  parseEmails,
  sendLabel,
  statusOf,
  tabCounts,
  toRows,
  type MemberRow,
  type MemberStatus,
  type MemberTab,
} from "../lib/members";

type Message = { tone: "success" | "warning" | "error"; text: string };

const ROLE_LABEL: Record<string, string> = {
  owner: "Owner",
  admin: "Admin",
  analyst: "Analyst",
  auditor: "Auditor",
};

/**
 * Members and roles: who can open this workspace and what each may change.
 *
 * The rules the controls follow -- who may grant owner, who may be
 * suspended, which tab a row is in -- live in lib/members.ts and are
 * enforced again by the server; the page only refuses to offer what the
 * server would refuse. Every destructive action takes an inline reason
 * (ConfirmReason), never a modal, and every message names what was written
 * to the audit log.
 */
export function Members({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const isAdmin = session.role === "owner" || session.role === "admin";
  const members = useAsync(() => api.members(), [], { onUnauthenticated });
  // Invitations and the SSO state are administrator-only reads; everyone
  // else sees the member list alone, the same as GET /api/v1/users allows.
  const invitations = useAsync(
    () => (isAdmin ? api.invitations() : Promise.resolve([])),
    [isAdmin],
    { onUnauthenticated },
  );
  const sso = useAsync(
    () => (isAdmin ? api.oidcConfig() : Promise.resolve(undefined)),
    [isAdmin],
    { onUnauthenticated },
  );

  const [tab, setTab] = useState<MemberTab>("all");
  const [query, setQuery] = useState("");
  const [inviting, setInviting] = useState(false);
  const [message, setMessage] = useState<Message | undefined>();
  const [menu, setMenu] = useState<string | undefined>();
  const [pending, setPending] = useState<
    { kind: "remove" | "suspend"; row: MemberRow } | undefined
  >();
  const [busy, setBusy] = useState<string | undefined>();

  const rows = toRows(
    members.data ?? [],
    invitations.data ?? [],
    session.user_id,
  );
  const counts = tabCounts(rows);
  const visible = filterRows(rows, tab, query);
  const actor = { id: session.user_id, role: session.role };

  const reload = () => {
    members.reload();
    invitations.reload();
  };

  /** Runs one action against one row, reporting the outcome in the notice. */
  const run = async (
    row: MemberRow,
    tone: Message["tone"],
    action: () => Promise<string>,
  ) => {
    setBusy(row.id);
    setMenu(undefined);
    try {
      const text = await action();
      setMessage({ tone, text });
      setPending(undefined);
      reload();
    } catch (err) {
      if (err instanceof ApiError && err.isUnauthenticated) {
        onUnauthenticated();
        return;
      }
      setMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Something went wrong",
      });
    } finally {
      setBusy(undefined);
    }
  };

  const changeRole = (row: MemberRow, role: string) =>
    run(row, "success", async () => {
      await api.changeRole(row.id, role);
      return `${row.email} is now ${ROLE_LABEL[role] ?? role}. Takes effect at their next request.`;
    });

  const resend = (row: MemberRow) =>
    run(row, "success", async () => {
      const r = await api.resendInvitation(row.id);
      return r.mail === "sent"
        ? `Invite re-sent to ${row.email}. It now expires in 7 days.`
        : `Invitation for ${row.email} extended by 7 days. Email is not configured on this deployment, so tell them yourself: sign in with their email address and the code it receives.`;
    });

  const revokeInvite = (row: MemberRow) =>
    run(row, "warning", async () => {
      await api.revokeInvitation(row.id);
      return `Revoked the invitation for ${row.email}. Written to the audit log.`;
    });

  const endSessions = (row: MemberRow) =>
    run(row, "success", async () => {
      const r = await api.revokeUserSessions(row.id);
      return `Ended ${r.sessions_ended} session${r.sessions_ended === 1 ? "" : "s"} for ${row.email}. Written to the audit log.`;
    });

  const reinstate = (row: MemberRow) =>
    run(row, "success", async () => {
      await api.reinstateUser(row.id);
      return `Reinstated ${row.email}. They can sign in again.`;
    });

  const suspend = (row: MemberRow, reason: string) =>
    run(row, "warning", async () => {
      const r = await api.suspendUser(row.id, reason);
      return `Suspended ${row.email}; ${r.sessions_ended ?? 0} session${r.sessions_ended === 1 ? "" : "s"} ended. Written to the audit log.`;
    });

  const remove = (row: MemberRow, reason: string) =>
    run(row, "warning", async () => {
      await api.removeUser(row.id, reason);
      return `Removed ${row.email} (${reason}). Audit rows kept.`;
    });

  return (
    <>
      <PageHead
        title="Members"
        subtitle="Who can open this workspace and what each of them may change. Roles are coarse on purpose: four of them, no custom permissions."
        actions={
          isAdmin ? (
            <button
              type="button"
              className="button button-primary"
              aria-expanded={inviting}
              onClick={() => {
                setInviting((v) => !v);
                setMessage(undefined);
              }}
            >
              <UserPlus size={14} strokeWidth={2.25} aria-hidden="true" />
              Invite people
            </button>
          ) : null
        }
      />

      {!isAdmin ? (
        <Notice tone="warning">Only an administrator can change this.</Notice>
      ) : null}

      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}

      {inviting && isAdmin ? (
        <InviteCard
          session={session}
          onClose={() => setInviting(false)}
          onSent={(text, tone) => {
            setInviting(false);
            setMessage({ tone, text });
            reload();
          }}
          onUnauthenticated={onUnauthenticated}
        />
      ) : null}

      <div className="split-layout">
        <section className="card members-card">
          <div className="members-toolbar">
            <Segmented
              kind="tabs"
              label="Members"
              value={tab}
              onChange={(t) => {
                setTab(t);
                setMenu(undefined);
              }}
              options={TABS.map((t) => ({
                value: t.value,
                label: t.label,
                count: counts[t.value],
              }))}
            />
            <input
              className="input members-search"
              type="search"
              placeholder="Filter by name or email"
              aria-label="Filter members"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>

          {members.loading && !members.data ? (
            <Loading />
          ) : members.error ? (
            <Notice>{members.error}</Notice>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Member</th>
                    <th>Role</th>
                    <th>Sign-in</th>
                    <th>Last active</th>
                    <th>Status</th>
                    <th>
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((row) => {
                    const roleEdit = canEditRole(actor, row);
                    const suspendable = canSuspend(actor, row);
                    const removable = canRemove(actor, row);
                    const status = statusOf(row);
                    return (
                      <tr key={row.id}>
                        <td>
                          <div className="member-cell">
                            <span className="avatar" aria-hidden="true">
                              {initialsOf(row.email, row.display_name)}
                            </span>
                            <span>
                              <span className="member-name">
                                {row.display_name || row.email}
                                {row.isYou ? (
                                  <span className="muted"> · you</span>
                                ) : null}
                              </span>
                              {row.display_name ? (
                                <span className="mono muted member-email">
                                  {row.email}
                                </span>
                              ) : null}
                            </span>
                          </div>
                        </td>
                        <td>
                          <select
                            className="select member-role"
                            aria-label="Role"
                            value={row.role}
                            disabled={!roleEdit.ok || busy === row.id}
                            title={roleEdit.reason}
                            onChange={(e) => changeRole(row, e.target.value)}
                          >
                            {/* The current role is always an option so the
                                select can show it, even when the actor could
                                not assign it. */}
                            {Array.from(
                              new Set([
                                row.role,
                                ...assignableRoles(actor.role),
                              ]),
                            ).map((r) => (
                              <option key={r} value={r}>
                                {ROLE_LABEL[r] ?? r}
                              </option>
                            ))}
                          </select>
                        </td>
                        <td className="muted">
                          {row.auth === "sso" ? "SSO" : "Email code"}
                        </td>
                        <td
                          className="muted"
                          title={
                            row.last_seen_at
                              ? absoluteTime(row.last_seen_at)
                              : undefined
                          }
                        >
                          {row.last_seen_at
                            ? relativeTime(row.last_seen_at)
                            : "never"}
                        </td>
                        <td>
                          <StatusPill status={status} />
                        </td>
                        <td className="row-actions">
                          {isAdmin ? (
                            <>
                              <button
                                type="button"
                                className="button button-small"
                                aria-label={`Actions for ${row.email}`}
                                aria-expanded={menu === row.id}
                                disabled={busy === row.id}
                                onClick={() =>
                                  setMenu(menu === row.id ? undefined : row.id)
                                }
                              >
                                <MoreHorizontal size={14} aria-hidden="true" />
                              </button>
                              {menu === row.id ? (
                                <div className="row-menu" role="menu">
                                  {row.kind === "invited" ? (
                                    <>
                                      <button
                                        type="button"
                                        role="menuitem"
                                        onClick={() => resend(row)}
                                      >
                                        Resend invite
                                      </button>
                                      <hr />
                                      <button
                                        type="button"
                                        role="menuitem"
                                        data-danger="true"
                                        onClick={() => revokeInvite(row)}
                                      >
                                        Revoke invitation
                                      </button>
                                    </>
                                  ) : (
                                    <>
                                      <button
                                        type="button"
                                        role="menuitem"
                                        onClick={() => endSessions(row)}
                                      >
                                        End all sessions
                                      </button>
                                      <hr />
                                      {row.disabled ? (
                                        <button
                                          type="button"
                                          role="menuitem"
                                          disabled={!suspendable.ok}
                                          title={suspendable.reason}
                                          onClick={() => reinstate(row)}
                                        >
                                          Reinstate
                                        </button>
                                      ) : (
                                        <button
                                          type="button"
                                          role="menuitem"
                                          data-danger="true"
                                          disabled={!suspendable.ok}
                                          title={suspendable.reason}
                                          onClick={() => {
                                            setMenu(undefined);
                                            setPending({
                                              kind: "suspend",
                                              row,
                                            });
                                          }}
                                        >
                                          Suspend…
                                        </button>
                                      )}
                                      <button
                                        type="button"
                                        role="menuitem"
                                        data-danger="true"
                                        disabled={!removable.ok}
                                        title={removable.reason}
                                        onClick={() => {
                                          setMenu(undefined);
                                          setPending({ kind: "remove", row });
                                        }}
                                      >
                                        Remove from workspace…
                                      </button>
                                    </>
                                  )}
                                </div>
                              ) : null}
                            </>
                          ) : null}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {visible.length === 0 ? (
                <div className="members-empty">No members match.</div>
              ) : null}
            </div>
          )}

          {pending ? (
            <ConfirmReason
              title={
                pending.kind === "remove"
                  ? `Remove ${pending.row.email}?`
                  : `Suspend ${pending.row.email}?`
              }
              body={
                pending.kind === "remove"
                  ? "Their sessions end now. Their audit rows stay. They can only come back by being invited again."
                  : "Their sessions end now and they cannot sign in until reinstated. Role and grants are kept."
              }
              confirmLabel={pending.kind === "remove" ? "Remove" : "Suspend"}
              busy={busy === pending.row.id}
              onCancel={() => setPending(undefined)}
              onConfirm={(reason) =>
                pending.kind === "remove"
                  ? remove(pending.row, reason)
                  : suspend(pending.row, reason)
              }
            />
          ) : null}
        </section>

        <aside className="members-aside">
          <section className="card">
            <h2 className="card-title">What each role can do</h2>
            <table className="role-matrix">
              <thead>
                <tr>
                  <th>Action</th>
                  <th title="Owner">Own</th>
                  <th title="Admin">Adm</th>
                  <th title="Analyst">Ana</th>
                  <th title="Auditor">Aud</th>
                </tr>
              </thead>
              <tbody>
                {ROLE_MATRIX.map((r) => (
                  <tr key={r.action}>
                    <td style={{ whiteSpace: "normal" }}>{r.action}</td>
                    <Mark on={r.owner} />
                    <Mark on={r.admin} />
                    <Mark on={r.analyst} />
                    <Mark on={r.auditor} />
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="tile-note" style={{ margin: "10px 0 0" }}>
              Auditors see everything and can change nothing. Owners are the
              only role that can grant or remove the owner role.
            </p>
          </section>

          {isAdmin && sso.data ? (
            <section className="card">
              <div className="invite-head" style={{ marginBottom: 10 }}>
                <h2 className="card-title" style={{ margin: 0 }}>
                  Sign-in
                </h2>
                {sso.data.issuer ? (
                  <span className="badge" data-tone="good">
                    <span className="badge-dot" aria-hidden="true" />
                    SSO on
                  </span>
                ) : (
                  <span className="badge" data-tone="neutral">
                    <span className="badge-dot" aria-hidden="true" />
                    Email code
                  </span>
                )}
              </div>
              <dl className="members-kv">
                <div>
                  <dt>Identity provider</dt>
                  <dd className="mono">
                    {sso.data.issuer
                      ? sso.data.issuer.replace(/^https?:\/\//, "")
                      : "none configured"}
                  </dd>
                </div>
                <div>
                  <dt>Allowed domains</dt>
                  <dd>
                    {sso.data.allowed_domains.length
                      ? sso.data.allowed_domains.join(", ")
                      : "any"}
                  </dd>
                </div>
                <div>
                  <dt>New accounts</dt>
                  <dd>
                    {sso.data.issuer && sso.data.provision_users
                      ? `created at first sign-in as ${sso.data.default_role}`
                      : "by invitation only"}
                  </dd>
                </div>
              </dl>
              <p className="tile-note" style={{ margin: "0 0 10px" }}>
                {sso.data.issuer
                  ? "Members sign in through the identity provider; an invitee with no account yet signs in with an emailed code the first time."
                  : "Every member signs in with a one-time code emailed to their address. Nothing syncs from a directory; removals here are the only removals."}
              </p>
              <Link to="/settings" style={{ fontSize: 12.5, fontWeight: 600 }}>
                Sign-in settings →
              </Link>
            </section>
          ) : null}
        </aside>
      </div>
    </>
  );
}

function Mark({ on }: { on: boolean }) {
  return (
    <td className={on ? "yes" : "no"} aria-label={on ? "yes" : "no"}>
      {on ? "●" : "—"}
    </td>
  );
}

function StatusPill({ status }: { status: MemberStatus }) {
  const tone =
    status === "active"
      ? "good"
      : status === "invited"
        ? "info"
        : status === "expired"
          ? "warning"
          : "neutral";
  const label =
    status === "expired"
      ? "Invite expired"
      : status.charAt(0).toUpperCase() + status.slice(1);
  return (
    <span className="badge" data-tone={tone}>
      <span className="badge-dot" aria-hidden="true" />
      {label}
    </span>
  );
}

/**
 * The invite card. A pasted list -- commas, semicolons, newlines -- and one
 * role for all of it. The send button counts what parsed, and an address
 * outside the inviting person's own domain gets a warning before anything
 * is sent: the server has no notion of an organisation domain unless SSO
 * restricts one, so the inviter's is the best proxy.
 */
function InviteCard({
  session,
  onClose,
  onSent,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onClose: () => void;
  onSent: (text: string, tone: Message["tone"]) => void;
  onUnauthenticated: () => void;
}) {
  const [text, setText] = useState("");
  const [role, setRole] = useState("analyst");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const emails = parseEmails(text);
  const outside = outsideDomain(emails, session.email);
  const allowed = canInviteAs(session.role, role);
  const homeDomain = session.email.split("@")[1] ?? "";

  const send = async () => {
    setSending(true);
    setError(undefined);
    try {
      const r = await api.createInvitations(emails, role);
      const n = r.invitations.length;
      const parts = [
        n > 0
          ? `Sent ${n} invite${n === 1 ? "" : "s"} as ${ROLE_LABEL[role] ?? role}. They expire in 7 days.`
          : "Nothing to send.",
      ];
      if (r.skipped.length) {
        parts.push(`Already members: ${r.skipped.join(", ")}.`);
      }
      if (n > 0 && r.mail === "not configured") {
        parts.push(
          "Email is not configured on this deployment, so tell them yourself: open this console, enter their address, and sign in with the code it sends.",
        );
      }
      onSent(
        parts.join(" "),
        n > 0 && r.mail === "sent" ? "success" : "warning",
      );
    } catch (err) {
      if (err instanceof ApiError && err.isUnauthenticated) {
        onUnauthenticated();
        return;
      }
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="card invite-card">
      <div className="invite-head">
        <h2 className="card-title" style={{ margin: 0 }}>
          Invite people
        </h2>
        <span className="muted" style={{ fontSize: 12 }}>
          Invites expire after 7 days
        </span>
      </div>
      <form
        className="invite-grid"
        onSubmit={(e) => {
          e.preventDefault();
          if (emails.length && allowed.ok && !sending) void send();
        }}
      >
        <label className="field">
          <span>Email addresses</span>
          <textarea
            className="input"
            rows={1}
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder={`name@${homeDomain || "example.com"}, name@${homeDomain || "example.com"}`}
          />
        </label>
        <label className="field">
          <span>Role</span>
          <select
            className="select"
            value={role}
            onChange={(e) => setRole(e.target.value)}
          >
            {assignableRoles(session.role).map((r) => (
              <option key={r} value={r}>
                {ROLE_LABEL[r]}
              </option>
            ))}
          </select>
        </label>
        <button
          type="submit"
          className="button button-primary"
          disabled={emails.length === 0 || !allowed.ok || sending}
          title={allowed.reason}
        >
          {sending ? "Sending…" : sendLabel(emails.length)}
        </button>
        <button type="button" className="button" onClick={onClose}>
          Cancel
        </button>
      </form>
      {outside.length ? (
        <div className="notice notice-warning" style={{ marginTop: 12 }}>
          {outside.length === 1
            ? `One address is outside ${homeDomain}: ${outside[0]}.`
            : `${outside.length} addresses are outside ${homeDomain}: ${outside.join(", ")}.`}{" "}
          Anyone who can read that mailbox can accept the invitation and sign in
          as {ROLE_LABEL[role] ?? role}.
        </div>
      ) : null}
      {error ? (
        <div style={{ marginTop: 12 }}>
          <Notice>{error}</Notice>
        </div>
      ) : null}
    </div>
  );
}
