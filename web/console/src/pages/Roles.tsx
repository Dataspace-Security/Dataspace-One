import { useEffect, useState, type ReactNode } from "react";
import { Check, ChevronDown, Pencil, Plus } from "lucide-react";
import { Link } from "react-router-dom";
import {
  api,
  type RbacPendingGrant,
  type RbacRole,
  type SessionInfo,
} from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import {
  BUILTIN_RANK,
  groupPermissions,
  permissionCount,
  roleNameProblem,
} from "../lib/rbac";
import { waitingForApproval } from "../lib/api-p8";
import { useAsync } from "../lib/useAsync";
import { Input } from "@/components/ui/input";
import { Button, buttonVariants } from "@/components/ui/button";
import { StatusChip } from "@/components/ui/status-chip";
import { Chip, ConfirmButton, Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";

const CARD = "rounded-lg border border-border bg-card shadow-sm";
const LABEL = "mb-1 block text-[12.5px] font-medium text-foreground-secondary";

function CardTitle({ children }: { children: ReactNode }) {
  return (
    <h2 className="text-[15px] font-semibold tracking-tight text-foreground">
      {children}
    </h2>
  );
}

/** A group heading inside a card (the old "eyebrow"). */
function Eyebrow({ children }: { children: ReactNode }) {
  return (
    <h3 className="mb-1.5 text-[11px] font-semibold tracking-wide text-foreground-secondary uppercase">
      {children}
    </h3>
  );
}

type Message = { tone: "success" | "warning" | "error"; text: string };

/**
 * Custom roles and who holds them.
 *
 * A custom role only ADDS permissions to the member's built-in role: it can
 * never remove access, so separation of duties is an analyst plus a role
 * that grants one permission and not its neighbour. Everything the page may
 * offer, the server refuses again, and the refusal is the point of this
 * page as much as the list: a caller may grant only what it holds itself,
 * so the 403 of "you cannot grant role X: it includes Y, which you do not
 * hold yourself" is shown, not swallowed into "forbidden".
 */
export function Roles({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  // Reads admit an owner, an admin, or rbac.manage through a custom role;
  // every mutation needs rbac.manage. The server re-answers each of them --
  // this only decides which controls are worth showing.
  // Only an owner holds rbac.manage by default: an admin may read the roles
  // and their assignments and the server refuses every change, so the
  // controls are not offered to them. (A custom role that carries rbac.manage
  // is not visible to the browser, and the server still answers for it.)
  const canEdit = session.role === "owner";
  // The roles and assignments are readable by owners and admins; everyone
  // else is refused them, and asking would only show a raw refusal.
  const canRead = session.role === "owner" || session.role === "admin";

  const [message, setMessage] = useState<Message | undefined>();
  const [busy, setBusy] = useState<string | undefined>();
  // Bumped whenever the set of roles changes, so the assignment card's role
  // list is re-read too. Each card kept its own copy, and a role created in
  // one was missing from the other until the page was reloaded.
  const [rolesVersion, setRolesVersion] = useState(0);

  return (
    <div className="flex flex-col gap-5">
      <PageHeader
        title="Roles"
        description="Custom roles add permissions to the four built-in roles; they can never take them away."
      />

      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}

      {!canEdit ? (
        <Notice tone="warning">
          Only a role holding <span className="font-mono">rbac.manage</span>{" "}
          (owners) changes roles and assignments.{" "}
          {canRead
            ? "You can read them."
            : "Custom roles are visible to owners and admins."}
        </Notice>
      ) : null}

      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_420px]">
        <div className="flex min-w-0 flex-col gap-5">
          <RolesCard
            canEdit={canEdit}
            canRead={canRead}
            version={rolesVersion}
            onRolesChanged={() => setRolesVersion((v) => v + 1)}
            busy={busy}
            setBusy={setBusy}
            onMessage={setMessage}
            onUnauthenticated={onUnauthenticated}
          />
          {canRead ? (
            <AssignmentCard
              canEdit={canEdit}
              version={rolesVersion}
              busy={busy}
              setBusy={setBusy}
              onMessage={setMessage}
              onUnauthenticated={onUnauthenticated}
            />
          ) : null}
        </div>

        <MatrixCard onUnauthenticated={onUnauthenticated} />
      </div>
    </div>
  );
}

/** The catalogue's built-in matrix, straight from the server: no second
 *  copy of the role table in the console. */
function MatrixCard({ onUnauthenticated }: { onUnauthenticated: () => void }) {
  const perms = useAsync(() => api.rbacPermissions(), [], {
    onUnauthenticated,
  });

  if (perms.loading && !perms.data)
    return <BlockSkeleton label="Loading the built-in roles" rows={6} />;
  if (perms.error)
    return (
      <section className={CARD}>
        <ErrorState
          what="the built-in roles"
          hint={perms.error}
          onRetry={perms.reload}
          retrying={perms.loading}
        />
      </section>
    );

  const builtIn = perms.data?.built_in ?? {};

  return (
    <aside className="min-w-0">
      <section className={`${CARD} p-4`}>
        <CardTitle>What each built-in role holds</CardTitle>
        <p className="mt-1 text-[12.5px] text-foreground-secondary">
          Straight from the catalogue; a custom role only adds to one of these,
          never subtracts.
        </p>
        <table className="mt-3 w-full table-fixed border-collapse text-[13px] [&_td]:px-2 [&_td]:py-2 [&_th]:px-2 [&_th]:font-sans [&_th]:text-xs [&_th]:font-semibold">
          <thead>
            <tr className="bg-head text-xs text-foreground-secondary">
              <th scope="col" className="h-9 text-left font-semibold">
                Permission
              </th>
              {/* The four columns under 400px: the Members matrix's own
                  shortened heads, so the table fits its column. */}
              {BUILTIN_RANK.map((r) => (
                <th
                  key={r}
                  scope="col"
                  title={r}
                  className="h-9 w-11 text-center font-semibold"
                >
                  {r === "owner"
                    ? "Own"
                    : r === "admin"
                      ? "Adm"
                      : r === "analyst"
                        ? "Ana"
                        : "Aud"}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {(perms.data?.permissions ?? []).map((p) => (
              <tr key={p.name}>
                <td className="min-w-0">
                  <span className="block font-mono break-words text-foreground">
                    {p.name}
                  </span>
                  <div className="text-[12px] text-foreground-secondary">
                    {p.description}
                  </div>
                </td>
                {BUILTIN_RANK.map((r) => (
                  <td
                    key={r}
                    className="text-center"
                    aria-label={
                      (builtIn[r] ?? []).includes(p.name) ? "yes" : "no"
                    }
                  >
                    {(builtIn[r] ?? []).includes(p.name) ? (
                      <Check
                        className="mx-auto size-4 text-tone-success-dot"
                        aria-hidden="true"
                      />
                    ) : (
                      <span
                        aria-hidden="true"
                        className="text-foreground-secondary/60"
                      >
                        —
                      </span>
                    )}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </aside>
  );
}

function RolesCard({
  canEdit,
  canRead,
  version,
  onRolesChanged,
  busy,
  setBusy,
  onMessage,
  onUnauthenticated,
}: {
  canEdit: boolean;
  canRead: boolean;
  version: number;
  onRolesChanged: () => void;
  busy: string | undefined;
  setBusy: (b: string | undefined) => void;
  onMessage: (m: Message | undefined) => void;
  onUnauthenticated: () => void;
}) {
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<RbacRole | undefined>();

  const roles = useAsync(
    () => (canRead ? api.rbacRoles() : Promise.resolve([] as RbacRole[])),
    [canRead, version],
    { onUnauthenticated },
  );
  // M-5: held edits stay marked after a reload, as Members' "Admin pending".
  const pending = useAsync(
    () =>
      canRead
        ? api.rbacPending().catch(() => [] as RbacPendingGrant[])
        : Promise.resolve([] as RbacPendingGrant[]),
    [canRead, version],
    { onUnauthenticated },
  );
  const pendingEdit = (name: string) =>
    (pending.data ?? []).find(
      (g) => g.route === "rbac.role_update" && g.role_name === name,
    );

  // Bumping the version re-reads this list and the assignment card's.
  const reload = () => {
    onRolesChanged();
  };

  const remove = async (role: RbacRole) => {
    setBusy("delete:" + role.name);
    onMessage(undefined);
    try {
      await api.rbacDeleteRole(role.name);
      onMessage({
        tone: "success",
        text: `Deleted ${role.name}. Its assignments were removed; written to the audit log.`,
      });
      setEditing(undefined);
      reload();
    } catch (err) {
      report(err);
    } finally {
      setBusy(undefined);
    }
  };

  /** The 403 of a grant the caller cannot make is the message, not a
   *  generic "forbidden": the server names the permission that stops it. */
  const report = (err: unknown) => {
    onMessage({
      tone: "error",
      text:
        err instanceof Error ? `${err.message}` : "Could not change the role",
    });
  };

  const rows = roles.data ?? [];

  return (
    <section className={CARD}>
      <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
        <CardTitle>Custom roles</CardTitle>
        {canEdit ? (
          <InfoTooltip text="Opens the form for a new custom role; nothing is saved until you create it.">
            <Button
              type="button"
              intent="approve"
              size="sm"
              aria-expanded={creating}
              onClick={() => setCreating((v) => !v)}
            >
              <Plus aria-hidden="true" /> New role
            </Button>
          </InfoTooltip>
        ) : null}
      </div>

      {creating ? (
        <RoleForm
          className="border-b border-border"
          existing={rows}
          busy={busy}
          setBusy={setBusy}
          onSaved={(text, tone) => {
            setCreating(false);
            onMessage({ tone, text });
            reload();
          }}
          onCancel={() => setCreating(false)}
          onUnauthenticated={onUnauthenticated}
        />
      ) : null}

      {!canRead ? (
        <EmptyState
          title="Custom roles are visible to owners and admins."
          hint="The permissions each built-in role holds are listed alongside."
        />
      ) : roles.loading && !roles.data ? (
        <BlockSkeleton
          label="Loading custom roles"
          className="rounded-none border-0 shadow-none"
        />
      ) : roles.error ? (
        <ErrorState
          what="custom roles"
          hint={roles.error}
          onRetry={roles.reload}
          retrying={roles.loading}
        />
      ) : rows.length === 0 ? (
        <EmptyState
          title="No custom roles yet."
          hint="The four built-in roles carry the whole console; a custom role is how one grants exactly one more permission."
        />
      ) : (
        <ul>
          {rows.map((role) => (
            <li
              className="flex flex-wrap items-center gap-3 border-t border-border px-4 py-3 first:border-t-0"
              key={role.name}
            >
              <div className="min-w-0 flex-1">
                <span className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-sm font-semibold text-foreground">
                    {role.name}
                  </span>
                  {pendingEdit(role.name) ? (
                    <PendingMarker
                      grant={pendingEdit(role.name)!}
                      label="Edit pending approval"
                      what={`Adding admin-level permissions to ${role.name} waits for another member of this workspace to approve it in Change approvals; until then the role keeps the permissions listed here.`}
                    />
                  ) : null}
                </span>
                <span className="block text-[12.5px] text-foreground-secondary">
                  {role.description || "no description"} ·{" "}
                  {permissionCount(role)}
                  {role.holders !== undefined
                    ? ` · held by ${role.holders} ${role.holders === 1 ? "person" : "people"}`
                    : ""}{" "}
                  · changed{" "}
                  <span title={absoluteTime(role.updated_at)}>
                    {relativeTime(role.updated_at)}
                  </span>
                </span>
              </div>
              {canEdit ? (
                <div className="flex items-center gap-2">
                  <Button
                    type="button"
                    intent="configure"
                    size="sm"
                    disabled={busy !== undefined}
                    onClick={() => setEditing(role)}
                  >
                    <Pencil aria-hidden="true" /> Edit
                  </Button>
                  <ConfirmButton
                    className={buttonVariants({
                      variant: "outline",
                      size: "sm",
                      intent: "danger",
                    })}
                    disabled={busy !== undefined}
                    label="Delete"
                    armedLabel={
                      role.holders
                        ? `Delete, ${role.holders} ${role.holders === 1 ? "person loses" : "people lose"} it`
                        : "Confirm delete"
                    }
                    onConfirm={() => void remove(role)}
                  />
                </div>
              ) : null}
            </li>
          ))}
        </ul>
      )}

      {editing ? (
        <RoleForm
          className="border-t border-border"
          role={editing}
          busy={busy}
          setBusy={setBusy}
          onSaved={(text, tone) => {
            setEditing(undefined);
            onMessage({ tone, text });
            reload();
          }}
          onCancel={() => setEditing(undefined)}
          onUnauthenticated={onUnauthenticated}
        />
      ) : null}
    </section>
  );
}

/**
 * The role's permissions, as the catalogue's own groups. A chip is the
 * whole of the grant: pick what the role holds, and the server keeps it.
 */
function RoleForm({
  className,
  role,
  existing = [],
  busy,
  setBusy,
  onSaved,
  onCancel,
  onUnauthenticated,
}: {
  className?: string;
  role?: RbacRole;
  /** The roles that exist, so a taken name is said before the request. */
  existing?: readonly RbacRole[];
  busy: string | undefined;
  setBusy: (b: string | undefined) => void;
  /** Called on success only; a refusal stays in the form, below. */
  onSaved: (text: string, tone: Message["tone"]) => void;
  onCancel: () => void;
  onUnauthenticated: () => void;
}) {
  const [name, setName] = useState(role?.name ?? "");
  const [description, setDescription] = useState(role?.description ?? "");
  const [selected, setSelected] = useState<Set<string>>(
    new Set(role?.permissions ?? []),
  );
  // The server's refusal, kept beside the form. It used to close the form
  // and discard what had been typed -- a name, a description and a pick of
  // permissions -- to say "a role with this name already exists".
  const [refusal, setRefusal] = useState<string | undefined>();

  const perms = useAsync(() => api.rbacPermissions(), [], {
    onUnauthenticated,
  });
  const groups = groupPermissions(perms.data?.permissions ?? []);

  const problem = roleNameProblem(name, existing);
  const canSave = !problem && selected.size > 0 && busy === undefined;

  const toggle = (p: string) =>
    setSelected((cur) => {
      const next = new Set(cur);
      if (next.has(p)) next.delete(p);
      else next.add(p);
      return next;
    });

  const save = async () => {
    setBusy(role ? "update:" + role.name : "create");
    setRefusal(undefined);
    try {
      if (role) {
        // Adding an Owner/Admin-level permission to a role someone below
        // Admin holds is held (202) for a second person; nothing changed.
        const waiting = waitingForApproval(
          await api.rbacUpdateRole(role.name, {
            description,
            permissions: [...selected],
          }),
        );
        if (waiting) onSaved(waiting, "warning");
        else
          onSaved(
            `Updated ${role.name}. It applies to its holders at their next request.`,
            "success",
          );
      } else {
        await api.rbacCreateRole({
          name: name.trim(),
          description,
          permissions: [...selected],
        });
        onSaved(
          `Created ${name.trim()}. Assign it below to make it do something.`,
          "success",
        );
      }
    } catch (err) {
      // The create/update path answers 400 when the role names a permission
      // the caller does not hold; the assignment path answers 403 the same.
      setRefusal(
        err instanceof Error ? err.message : "Could not save the role",
      );
    } finally {
      setBusy(undefined);
    }
  };

  return (
    <form
      className={`flex flex-col gap-3 bg-head/50 px-4 py-4 ${className ?? ""}`}
      onSubmit={(e) => {
        e.preventDefault();
        if (canSave) void save();
      }}
    >
      {role ? (
        <h3 className="text-sm font-semibold text-foreground">
          Edit <span className="font-mono">{role.name}</span>
        </h3>
      ) : (
        <div>
          <label htmlFor="role-name" className={LABEL}>
            Name
          </label>
          <Input
            id="role-name"
            className="font-mono"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="patch-reviewer"
          />
          {problem ? (
            <span className="mt-1 block text-[12.5px] text-tone-warning-fg">
              {problem}
            </span>
          ) : null}
        </div>
      )}

      <div>
        <label htmlFor="role-description" className={LABEL}>
          Description
        </label>
        <Input
          id="role-description"
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          placeholder="What this role is for"
        />
      </div>

      {groups.map((g) => (
        <div key={g.group}>
          <Eyebrow>{g.group}</Eyebrow>
          <div className="flex flex-wrap gap-1.5">
            {g.permissions.map((p) => (
              <Chip
                key={p.name}
                on={selected.has(p.name)}
                onClick={() => toggle(p.name)}
                title={p.description}
              >
                {p.name}
              </Chip>
            ))}
          </div>
        </div>
      ))}

      {refusal ? <Notice>{refusal}</Notice> : null}

      <div className="flex flex-wrap gap-2">
        <Button type="submit" size="sm" disabled={!canSave}>
          {busy ? "Saving…" : role ? "Save" : "Create role"}
        </Button>
        <Button
          type="button"
          size="sm"
          intent="neutral"
          variant="outline"
          onClick={onCancel}
          disabled={busy !== undefined}
        >
          Cancel
        </Button>
      </div>

      <p className="text-[12.5px] text-foreground-secondary">
        A role needs at least one permission, and you may only grant permissions
        you hold yourself — the server names the one that stops you.
      </p>
    </form>
  );
}

/** One member's custom roles: the direct assignment, what a SCIM group
 *  adds on top, and the effective set that results. */
function AssignmentCard({
  canEdit,
  version,
  busy,
  setBusy,
  onMessage,
  onUnauthenticated,
}: {
  canEdit: boolean;
  /** Changes whenever the set of roles does; see Roles. */
  version: number;
  busy: string | undefined;
  setBusy: (b: string | undefined) => void;
  onMessage: (m: Message | undefined) => void;
  onUnauthenticated: () => void;
}) {
  const users = useAsync(() => api.users(), [], { onUnauthenticated });
  const [userId, setUserId] = useState("");
  // Undefined until the server's current assignment has arrived; the chips
  // then show what the member really holds, not what the last visit left.
  const [draft, setDraft] = useState<Set<string> | undefined>();
  const [error, setError] = useState<string | undefined>();

  const roles = useAsync(() => api.rbacRoles(), [version], {
    onUnauthenticated,
  });
  // M-5: an assignment held for a second person, marked after a reload.
  const [savedAt, setSavedAt] = useState(0);
  const pending = useAsync(
    () => api.rbacPending().catch(() => [] as RbacPendingGrant[]),
    [version, savedAt],
    { onUnauthenticated },
  );
  const pendingFor = (id: string) =>
    (pending.data ?? []).filter(
      (g) => g.route === "rbac.user_roles" && g.user_id === id,
    );

  const user = (users.data ?? []).find((u) => u.id === userId);

  const detail = useAsync(
    () => (userId ? api.rbacUserRoles(userId) : Promise.resolve(undefined)),
    [userId],
    { onUnauthenticated },
  );

  const reloadDetail = () => detail.reload();

  useEffect(() => {
    setDraft(detail.data ? new Set(detail.data.roles) : undefined);
  }, [detail.data]);

  const picked = draft ?? new Set();

  const toggle = (r: string) =>
    setDraft((cur) => {
      const next = new Set(cur ?? []);
      if (next.has(r)) next.delete(r);
      else next.add(r);
      return next;
    });

  const save = async () => {
    if (!user) return;
    setBusy("assign:" + user.id);
    setError(undefined);
    try {
      // A custom role with Owner/Admin-level permissions is held (202) for
      // a second person while that gate is on; nothing changed yet.
      const waiting = waitingForApproval(
        await api.rbacSetUserRoles(user.id, [...picked]),
      );
      onMessage(
        waiting
          ? { tone: "warning", text: waiting }
          : {
              tone: "success",
              text: `${user.email} now holds the selected custom roles. Effective at their next request.`,
            },
      );
      reloadDetail();
      setSavedAt((n) => n + 1);
    } catch (err) {
      // The 403 the task names: a role that includes a permission the
      // caller does not hold cannot be handed out by this page or any other.
      setError(
        err instanceof Error ? err.message : "Could not save the assignment",
      );
      onMessage(undefined);
    } finally {
      setBusy(undefined);
    }
  };

  const rows = roles.data ?? [];
  const d = detail.data;

  return (
    <section className={`${CARD} flex flex-col gap-3 p-4`}>
      <CardTitle>Assign custom roles</CardTitle>

      <div>
        <label htmlFor="assign-user" className={LABEL}>
          Member
        </label>
        <span className="relative flex max-w-md">
          <select
            id="assign-user"
            className="h-[38px] w-full appearance-none rounded-[9px] border border-input bg-card pr-8 pl-3 text-[13.5px] text-foreground"
            value={userId}
            onChange={(e) => {
              setUserId(e.target.value);
              setDraft(new Set());
              setError(undefined);
              onMessage(undefined);
            }}
          >
            <option value="">Choose a member…</option>
            {(users.data ?? []).map((u) => (
              <option key={u.id} value={u.id}>
                {u.display_name ? `${u.display_name} · ${u.email}` : u.email} —{" "}
                {u.role}
                {pendingFor(u.id).length
                  ? " · custom role pending approval"
                  : ""}
              </option>
            ))}
          </select>
          <ChevronDown
            aria-hidden="true"
            className="pointer-events-none absolute top-1/2 right-3 size-4 -translate-y-1/2 text-foreground-secondary"
          />
        </span>
      </div>

      {detail.loading && userId ? (
        <BlockSkeleton label="Loading their roles" rows={2} size="sm" />
      ) : null}
      {detail.error ? <Notice>{detail.error}</Notice> : null}
      {error ? <Notice tone="warning">{error}</Notice> : null}

      {d ? (
        <>
          <div className="flex flex-wrap gap-1.5">
            <StatusChip
              variant="tint"
              tone="neutral"
              title="The role from the Members page; a custom role only adds to it."
            >
              built-in: {d.built_in}
            </StatusChip>
            {pendingFor(d.user_id).map((g) => (
              <PendingMarker
                key={g.approval_id}
                grant={g}
                label={
                  g.roles?.length
                    ? `${g.roles.join(", ")} pending approval`
                    : "Custom role pending approval"
                }
                what={`Giving ${user?.email ?? "this member"} ${g.roles?.length ? `the custom role ${g.roles.join(", ")}` : "an admin-level custom role"} waits for another member of this workspace to approve it in Change approvals; the chips below show what they hold now.`}
              />
            ))}
            {d.group_roles.length ? (
              <StatusChip
                variant="tint"
                tone="info"
                title="Added by the groups this person is in (see SCIM groups); not changed here."
              >
                via groups: {d.group_roles.join(", ")}
              </StatusChip>
            ) : null}
          </div>

          <div>
            <Eyebrow>Custom roles</Eyebrow>
            {rows.length === 0 ? (
              <p className="text-[13px] text-foreground-secondary">
                No custom roles exist yet; create one above.
              </p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {rows.map((r) => (
                  <Chip
                    key={r.name}
                    on={picked.has(r.name)}
                    onClick={() => canEdit && toggle(r.name)}
                    title={
                      canEdit
                        ? `${r.description || "no description"} · ${permissionCount(r)}`
                        : "Read-only"
                    }
                  >
                    {r.name}
                  </Chip>
                ))}
              </div>
            )}
          </div>

          {canEdit ? (
            <div className="flex flex-wrap items-center gap-3">
              <Button
                type="button"
                size="sm"
                disabled={busy !== undefined}
                onClick={() => void save()}
              >
                {busy === "assign:" + user?.id ? "Saving…" : "Save assignment"}
              </Button>
              <span className="text-[12.5px] text-foreground-secondary">
                Replaces the member's direct assignment; group-added roles are
                untouched.
              </span>
            </div>
          ) : (
            <p className="text-[12.5px] text-foreground-secondary">
              Read-only: <span className="font-mono">rbac.manage</span> is
              needed to change an assignment.
            </p>
          )}
        </>
      ) : userId ? (
        <p className="text-[13px] text-foreground-secondary">
          Select a member to see their roles.
        </p>
      ) : null}
    </section>
  );
}

/** M-5: a held custom-role change, marked until someone decides it; links
 *  to the request in Change approvals. */
function PendingMarker({
  grant,
  label,
  what,
}: {
  grant: RbacPendingGrant;
  label: string;
  what: string;
}) {
  return (
    <InfoTooltip
      text={`${what} It expires ${relativeTime(grant.expires_at)} if nobody decides it.`}
    >
      <Link
        to="/change-approvals"
        className="no-underline"
        aria-label={`${label}: ${what}`}
      >
        <StatusChip tone="warning" dot>
          {label}
        </StatusChip>
      </Link>
    </InfoTooltip>
  );
}
