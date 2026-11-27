import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import {
  Check,
  KeyRound,
  Mail,
  Minus,
  UserPlus,
  UserX,
  Users,
  ShieldCheck,
} from "lucide-react";
import { ApiError, api, type SessionInfo } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { directorySync } from "../lib/apiKeys";
import { ConfirmReason, Notice, Segmented } from "../components/ui";
import { RowMenu } from "../components/RowMenu";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import { StatusChip, type StatusTone } from "@/components/ui/status-chip";
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import {
  ROLE_MATRIX,
  TABS,
  assignableRoles,
  canEditRole,
  canInviteAs,
  filterRows,
  initialsOf,
  memberActions,
  outsideDomain,
  parseEmails,
  sendLabel,
  statusOf,
  tabCounts,
  toRows,
  type MemberActionId,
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

  // A key scoped "scim" means an identity provider creates and suspends
  // accounts; the sign-in panel says so rather than claiming nothing syncs.
  const keys = useAsync(
    () => (isAdmin ? api.apiKeys() : Promise.resolve(undefined)),
    [isAdmin],
    { onUnauthenticated },
  );
  const syncedBy = directorySync(keys.data?.keys ?? []);

  const [tab, setTab] = useState<MemberTab>("all");
  const [query, setQuery] = useState("");
  const [inviting, setInviting] = useState(false);
  const [message, setMessage] = useState<Message | undefined>();
  const [pending, setPending] = useState<
    { kind: "remove" | "suspend" | "evidence"; row: MemberRow } | undefined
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

  const changeEvidence = (row: MemberRow, reason: string) =>
    run(row, "success", async () => {
      const allow = !row.mayViewEvidence;
      await api.setEvidenceAccess(row.id, allow, reason);
      return allow
        ? `${row.email} can now read evidence. Written to the audit log with your reason.`
        : `${row.email} can no longer read evidence. Written to the audit log.`;
    });

  const remove = (row: MemberRow, reason: string) =>
    run(row, "warning", async () => {
      await api.removeUser(row.id, reason);
      return `Removed ${row.email} (${reason}). Audit rows kept.`;
    });

  // One place that turns a menu item into a call. The two destructive ones
  // open the inline confirmation instead of acting; it asks for the reason.
  const act = (row: MemberRow, id: MemberActionId) => {
    switch (id) {
      case "resend":
        return resend(row);
      case "revoke":
        return revokeInvite(row);
      case "sessions":
        return endSessions(row);
      case "evidence":
        return setPending({ kind: "evidence", row });
      case "reinstate":
        return reinstate(row);
      case "suspend":
        return setPending({ kind: "suspend", row });
      case "remove":
        return setPending({ kind: "remove", row });
    }
  };

  // The band counts what the table's own tabs count, from the same rows:
  // no figure the API does not send. Invitations are an administrator-only
  // read, so their cell is not offered to anyone else.
  const activeMembers = rows.filter(
    (r) => r.kind === "member" && !r.disabled,
  ).length;
  const cells: StatCell[] = [
    {
      key: "active",
      icon: <Users aria-hidden="true" />,
      tileTone: "indigo",
      value: activeMembers,
      label: "active members",
      hint: "Members who can sign in now; invitations and suspended members are not counted here.",
    },
    {
      key: "admins",
      icon: <ShieldCheck aria-hidden="true" />,
      tileTone: "emerald",
      value: counts.admins,
      label: "owners and admins",
      hint: "Everyone with the Owner or Admin role, the same rows as the Admins tab.",
    },
    ...(isAdmin
      ? [
          {
            key: "invited",
            icon: <Mail aria-hidden="true" />,
            tileTone: "sky" as const,
            value: counts.invited,
            label: "invitations",
            hint: "Invitations not yet accepted, expired ones included; the row menu resends or revokes them.",
          },
        ]
      : []),
    {
      key: "suspended",
      icon: <UserX aria-hidden="true" />,
      tileTone: "orange",
      value: counts.suspended,
      label: "suspended",
      hint: "Members who cannot sign in until reinstated; their role and grants are kept.",
    },
  ];

  return (
    <div className="flex flex-col gap-5">
      <PageHeader
        title="Members"
        description="Who can open this workspace and what each of them may change. Four built-in roles cover most teams; custom roles under Organization › Roles add permissions to them."
        actions={
          isAdmin ? (
            <InfoTooltip text="Opens the invite form; each invitation is emailed and expires after 7 days.">
              <Button
                type="button"
                size="sm"
                aria-expanded={inviting}
                onClick={() => {
                  setInviting((v) => !v);
                  setMessage(undefined);
                }}
              >
                <UserPlus aria-hidden="true" />
                Invite people
              </Button>
            </InfoTooltip>
          ) : null
        }
      />

      <StatBand cells={cells} loading={members.loading && !members.data} />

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

      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
        <section className="min-w-0 overflow-hidden rounded-lg border border-border bg-card shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
            <Segmented
              kind="tabs"
              label="Members"
              value={tab}
              onChange={setTab}
              options={TABS.map((t) => ({
                value: t.value,
                label: t.label,
                count: counts[t.value],
              }))}
            />
            <Input
              className="h-9 w-full sm:w-[280px]"
              type="search"
              placeholder="Filter by name or email"
              aria-label="Filter members"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>

          {members.loading && !members.data ? (
            <BlockSkeleton
              label="Loading members"
              rows={6}
              className="rounded-none border-0 shadow-none"
            />
          ) : members.error ? (
            <ErrorState
              what="members"
              hint={members.error}
              onRetry={members.reload}
              retrying={members.loading}
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-sm">
                <thead>
                  <tr className="bg-head">
                    <Th>Member</Th>
                    <Th>Role</Th>
                    <Th>Sign-in</Th>
                    <Th>Last active</Th>
                    <Th>Status</Th>
                    <th scope="col" className="h-[42px] w-12 px-3">
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((row) => {
                    const roleEdit = canEditRole(actor, row);
                    const status = statusOf(row);
                    return (
                      <tr
                        key={row.id}
                        className={cn(
                          "h-[54px] border-t border-border",
                          status === "suspended" && "text-foreground-secondary",
                        )}
                      >
                        <td className="px-3 py-2">
                          <div className="flex min-w-0 items-center gap-2.5">
                            <span
                              aria-hidden="true"
                              className={cn(
                                "inline-flex size-8 shrink-0 items-center justify-center rounded-full text-xs font-semibold",
                                row.kind === "invited"
                                  ? "border border-dashed border-input text-foreground-secondary"
                                  : "bg-(--tile-indigo-bg) text-(--tile-indigo-fg)",
                              )}
                            >
                              {initialsOf(row.email, row.display_name)}
                            </span>
                            <span className="min-w-0">
                              <span className="flex items-center gap-1.5 font-semibold text-foreground">
                                <span className="truncate">
                                  {row.display_name || row.email}
                                </span>
                                {row.isYou ? (
                                  <span className="rounded-[6px] bg-muted px-1.5 py-px text-[11px] font-medium text-foreground-secondary">
                                    you
                                  </span>
                                ) : null}
                              </span>
                              {row.display_name ? (
                                <span className="block truncate font-mono text-[12.5px] text-foreground-secondary">
                                  {row.email}
                                </span>
                              ) : null}
                            </span>
                          </div>
                        </td>
                        <td className="px-3 py-2">
                          <select
                            className="h-8 rounded-md border border-input bg-card px-2 text-sm text-foreground disabled:opacity-60"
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
                        <td className="px-3 py-2 text-foreground-secondary">
                          <span className="inline-flex items-center gap-1.5">
                            {row.auth === "sso" ? (
                              <KeyRound
                                className="size-3.5"
                                aria-hidden="true"
                              />
                            ) : (
                              <Mail className="size-3.5" aria-hidden="true" />
                            )}
                            {row.auth === "sso" ? "SSO" : "Email code"}
                          </span>
                        </td>
                        <td
                          className="px-3 py-2 text-[13px] text-foreground-secondary tabular-nums"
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
                        <td className="px-3 py-2">
                          <StatusPill status={status} />
                        </td>
                        {isAdmin ? (
                          <RowMenu
                            subject={row.email}
                            items={memberActions(actor, row)}
                            busy={busy === row.id}
                            onAction={(id) => act(row, id)}
                          />
                        ) : (
                          <td className="row-actions" />
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {visible.length === 0 ? (
                <div className="border-t border-border px-4 py-8 text-center text-sm text-foreground-secondary">
                  No members match.
                </div>
              ) : null}
            </div>
          )}

          {pending ? (
            <div className="border-t border-border p-4">
              <ConfirmReason
                title={
                  pending.kind === "remove"
                    ? `Remove ${pending.row.email}?`
                    : pending.kind === "evidence"
                      ? pending.row.mayViewEvidence
                        ? `Remove ${pending.row.email}'s evidence access?`
                        : `Let ${pending.row.email} read evidence?`
                      : `Suspend ${pending.row.email}?`
                }
                body={
                  pending.kind === "remove"
                    ? "Their sessions end now. Their audit rows stay. They can only come back by being invited again."
                    : pending.kind === "evidence"
                      ? pending.row.mayViewEvidence
                        ? "They stop being able to open the masked fragments behind an event. Their other access is unchanged."
                        : "Evidence is the masked fragments of the data that triggered an event. It is separate from their role, every read is audited, and you can withdraw it later."
                      : "Their sessions end now and they cannot sign in until reinstated. Role and grants are kept."
                }
                confirmLabel={
                  pending.kind === "remove"
                    ? "Remove"
                    : pending.kind === "evidence"
                      ? pending.row.mayViewEvidence
                        ? "Remove access"
                        : "Allow access"
                      : "Suspend"
                }
                busy={busy === pending.row.id}
                onCancel={() => setPending(undefined)}
                onConfirm={(reason) =>
                  pending.kind === "remove"
                    ? remove(pending.row, reason)
                    : pending.kind === "evidence"
                      ? changeEvidence(pending.row, reason)
                      : suspend(pending.row, reason)
                }
              />
            </div>
          ) : null}
        </section>

        <aside className="flex min-w-0 flex-col gap-5">
          <section className="rounded-lg border border-border bg-card p-4 shadow-sm">
            <h2 className="text-[15px] font-semibold tracking-tight text-foreground">
              What each role can do
            </h2>
            <table className="mt-3 w-full border-collapse text-[13px]">
              <thead>
                <tr className="text-xs text-foreground-secondary">
                  <th
                    scope="col"
                    className="py-1.5 pr-2 text-left font-semibold"
                  >
                    Action
                  </th>
                  <MatrixHead title="Owner">Own</MatrixHead>
                  <MatrixHead title="Admin">Adm</MatrixHead>
                  <MatrixHead title="Analyst">Ana</MatrixHead>
                  <MatrixHead title="Auditor">Aud</MatrixHead>
                </tr>
              </thead>
              <tbody>
                {ROLE_MATRIX.map((r) => (
                  <tr key={r.action} className="border-t border-border">
                    <td className="py-1.5 pr-2 text-foreground">{r.action}</td>
                    <Mark on={r.owner} />
                    <Mark on={r.admin} />
                    <Mark on={r.analyst} />
                    <Mark on={r.auditor} />
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="mt-3 text-[12.5px] text-foreground-secondary">
              Auditors see everything and can change nothing. Owners are the
              only role that can grant or remove the owner role.
            </p>
          </section>

          {isAdmin && sso.data ? (
            <section className="rounded-lg border border-border bg-card p-4 shadow-sm">
              <div className="mb-3 flex items-center justify-between gap-2">
                <h2 className="text-[15px] font-semibold tracking-tight text-foreground">
                  Sign-in
                </h2>
                {sso.data.issuer ? (
                  <StatusChip tone="success">SSO on</StatusChip>
                ) : (
                  <StatusChip tone="neutral">Email code</StatusChip>
                )}
              </div>
              <dl className="flex flex-col gap-2 text-[13px]">
                <KV term="Identity provider">
                  <span className="font-mono break-all">
                    {sso.data.issuer
                      ? sso.data.issuer.replace(/^https?:\/\//, "")
                      : "none configured"}
                  </span>
                </KV>
                <KV term="Allowed domains">
                  {sso.data.allowed_domains.length
                    ? sso.data.allowed_domains.join(", ")
                    : "any"}
                </KV>
                <KV term="New accounts">
                  {syncedBy.length
                    ? "provisioned by your identity provider (SCIM)"
                    : sso.data.issuer && sso.data.provision_users
                      ? `created at first sign-in as ${sso.data.default_role}`
                      : "by invitation only"}
                </KV>
                <KV term="Directory sync">
                  {syncedBy.length ? (
                    <>
                      SCIM, key{" "}
                      <span className="font-mono">{syncedBy.join(", ")}</span>
                    </>
                  ) : (
                    "off"
                  )}
                </KV>
              </dl>
              <p className="mt-3 text-[12.5px] text-foreground-secondary">
                {sso.data.issuer
                  ? "Members sign in through the identity provider; an invitee with no account yet signs in with an emailed code the first time."
                  : "Every member signs in with a one-time code emailed to their address."}
                {syncedBy.length
                  ? " Your identity provider creates and suspends accounts; a change made here to a synced person may be undone at its next sync, so make it there."
                  : " Nothing syncs from a directory; removals here are the only removals."}
              </p>
              <Link
                to="/settings/sign-in"
                className="mt-2 inline-block text-[12.5px] font-semibold text-link hover:underline"
              >
                Sign-in settings →
              </Link>
            </section>
          ) : null}
        </aside>
      </div>
    </div>
  );
}

function Th({ children }: { children: ReactNode }) {
  return (
    <th
      scope="col"
      className="h-[42px] px-3 text-left text-xs font-semibold whitespace-nowrap text-foreground-secondary"
    >
      {children}
    </th>
  );
}

function MatrixHead({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <th
      scope="col"
      title={title}
      className="w-9 py-1.5 text-center font-semibold"
    >
      {children}
    </th>
  );
}

function KV({ term, children }: { term: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[120px_minmax(0,1fr)] gap-2">
      <dt className="text-foreground-secondary">{term}</dt>
      <dd className="m-0 min-w-0 text-foreground">{children}</dd>
    </div>
  );
}

function Mark({ on }: { on: boolean }) {
  return (
    <td className="py-1.5 text-center" aria-label={on ? "yes" : "no"}>
      {on ? (
        <Check
          className="mx-auto size-4 text-tone-success-dot"
          aria-hidden="true"
        />
      ) : (
        <Minus
          className="mx-auto size-4 text-foreground-secondary/60"
          aria-hidden="true"
        />
      )}
    </td>
  );
}

function StatusPill({ status }: { status: MemberStatus }) {
  const tone: StatusTone =
    status === "active"
      ? "success"
      : status === "invited"
        ? "info"
        : status === "expired"
          ? "warning"
          : "neutral";
  const label =
    status === "expired"
      ? "Invite expired"
      : status.charAt(0).toUpperCase() + status.slice(1);
  return <StatusChip tone={tone}>{label}</StatusChip>;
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
    <section className="rounded-lg border border-border bg-card p-4 shadow-sm">
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-[15px] font-semibold tracking-tight text-foreground">
          Invite people
        </h2>
        <span className="text-xs text-foreground-secondary">
          Invites expire after 7 days
        </span>
      </div>
      <form
        className="grid items-end gap-3 md:grid-cols-[minmax(0,1fr)_180px_auto_auto]"
        onSubmit={(e) => {
          e.preventDefault();
          if (emails.length && allowed.ok && !sending) void send();
        }}
      >
        <label className="flex min-w-0 flex-col gap-1">
          <span className="text-[12.5px] font-medium text-foreground-secondary">
            Email addresses
          </span>
          <Textarea
            rows={1}
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder={`name@${homeDomain || "example.com"}, name@${homeDomain || "example.com"}`}
          />
        </label>
        <label className="flex flex-col gap-1">
          <span className="text-[12.5px] font-medium text-foreground-secondary">
            Role
          </span>
          <select
            className="h-9 rounded-md border border-input bg-card px-3 text-sm text-foreground"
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
        <Button
          type="submit"
          disabled={emails.length === 0 || !allowed.ok || sending}
          title={allowed.reason}
        >
          {sending ? "Sending…" : sendLabel(emails.length)}
        </Button>
        <Button
          type="button"
          intent="neutral"
          variant="outline"
          onClick={onClose}
        >
          Cancel
        </Button>
      </form>
      {outside.length ? (
        <div className="mt-3">
          <Notice tone="warning">
            {outside.length === 1
              ? `One address is outside ${homeDomain}: ${outside[0]}.`
              : `${outside.length} addresses are outside ${homeDomain}: ${outside.join(", ")}.`}{" "}
            Anyone who can read that mailbox can accept the invitation and sign
            in as {ROLE_LABEL[role] ?? role}.
          </Notice>
        </div>
      ) : null}
      {error ? (
        <div className="mt-3">
          <Notice>{error}</Notice>
        </div>
      ) : null}
    </section>
  );
}
