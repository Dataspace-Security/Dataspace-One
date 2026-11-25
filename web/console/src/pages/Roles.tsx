import { useEffect, useState } from "react";
import { Pencil, Plus } from "lucide-react";
import { api, type RbacRole, type SessionInfo } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import {
  BUILTIN_RANK,
  groupPermissions,
  permissionCount,
  roleNameProblem,
} from "../lib/rbac";
import { useAsync } from "../lib/useAsync";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  Chip,
  ConfirmButton,
  EmptyState,
  Loading,
  Notice,
  PageHead,
} from "../components/ui";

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
    <>
      <PageHead
        title="Roles"
        subtitle="Custom roles add permissions to the four built-in roles; they can never take them away."
      />

      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}

      {!canEdit ? (
        <Notice tone="warning">
          Only a role holding <span className="mono">rbac.manage</span> (owners)
          changes roles and assignments.{" "}
          {canRead
            ? "You can read them."
            : "Custom roles are visible to owners and admins."}
        </Notice>
      ) : null}

      <div className="split-layout">
        <div className="split-main">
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
    </>
  );
}

/** The catalogue's built-in matrix, straight from the server: no second
 *  copy of the role table in the console. */
function MatrixCard({ onUnauthenticated }: { onUnauthenticated: () => void }) {
  const perms = useAsync(() => api.rbacPermissions(), [], {
    onUnauthenticated,
  });

  if (perms.loading && !perms.data) return <Loading />;
  if (perms.error) return <Notice>{perms.error}</Notice>;

  const builtIn = perms.data?.built_in ?? {};

  return (
    <aside className="split-aside">
      <section className="card">
        <h2 className="card-title">What each built-in role holds</h2>
        <p className="tile-note" style={{ marginTop: -6 }}>
          Straight from the catalogue; a custom role only adds to one of these,
          never subtracts.
        </p>
        <table className="role-matrix">
          <thead>
            <tr>
              <th>Permission</th>
              {/* The four columns under 400px: the Members matrix's own
                  shortened heads, so the table fits its column. */}
              {BUILTIN_RANK.map((r) => (
                <th key={r} title={r}>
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
                <td>
                  <span className="mono">{p.name}</span>
                  <div className="muted tile-note" style={{ margin: 0 }}>
                    {p.description}
                  </div>
                </td>
                {BUILTIN_RANK.map((r) => (
                  <td
                    key={r}
                    className={
                      (builtIn[r] ?? []).includes(p.name) ? "yes" : "no"
                    }
                    aria-label={
                      (builtIn[r] ?? []).includes(p.name) ? "yes" : "no"
                    }
                  >
                    {(builtIn[r] ?? []).includes(p.name) ? "●" : "—"}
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
        tone: "warning",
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
    <section className="card">
      <div className="hooks-head">
        <h2 className="card-title">Custom roles</h2>
        {canEdit ? (
          <button
            type="button"
            className={buttonVariants({ variant: "outline", size: "sm" })}
            aria-expanded={creating}
            onClick={() => setCreating((v) => !v)}
          >
            <Plus size={14} aria-hidden="true" /> New role
          </button>
        ) : null}
      </div>

      {creating ? (
        <RoleForm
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
        <EmptyState>
          Custom roles are visible to owners and admins. The permissions each
          built-in role holds are listed alongside.
        </EmptyState>
      ) : roles.loading && !roles.data ? (
        <Loading />
      ) : roles.error ? (
        <Notice>{roles.error}</Notice>
      ) : rows.length === 0 ? (
        <EmptyState>
          No custom roles yet. The four built-in roles carry the whole console;
          a custom role is how one grants exactly one more permission.
        </EmptyState>
      ) : (
        rows.map((role) => (
          <div className="hooks-row" key={role.name}>
            <div style={{ minWidth: 0, flexGrow: 1 }}>
              <span className="hooks-url" style={{ display: "block" }}>
                {role.name}
              </span>
              <span className="hooks-summary" style={{ display: "block" }}>
                {role.description || "no description"} · {permissionCount(role)}{" "}
                · changed{" "}
                <span title={absoluteTime(role.updated_at)}>
                  {relativeTime(role.updated_at)}
                </span>
              </span>
            </div>
            {canEdit ? (
              <div className="hooks-actions">
                <button
                  type="button"
                  className={buttonVariants({ variant: "outline", size: "sm" })}
                  disabled={busy !== undefined}
                  onClick={() => setEditing(role)}
                >
                  <Pencil size={14} aria-hidden="true" /> Edit
                </button>
                <ConfirmButton
                  className={buttonVariants({ variant: "destructive", size: "sm" })}
                  disabled={busy !== undefined}
                  label="Delete"
                  armedLabel="Confirm delete"
                  onConfirm={() => void remove(role)}
                />
              </div>
            ) : null}
          </div>
        ))
      )}

      {editing ? (
        <RoleForm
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
  role,
  existing = [],
  busy,
  setBusy,
  onSaved,
  onCancel,
  onUnauthenticated,
}: {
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
        await api.rbacUpdateRole(role.name, {
          description,
          permissions: [...selected],
        });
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
      className="hooks-form"
      style={{ margin: "12px 0" }}
      onSubmit={(e) => {
        e.preventDefault();
        if (canSave) void save();
      }}
    >
      {role ? null : (
        <div className="field" style={{ margin: "0 0 10px" }}>
          <label htmlFor="role-name">Name</label>
          <Input
            id="role-name"
            className="input mono"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="patch-reviewer"
          />
          {problem ? (
            <span
              className="tile-note attention"
              style={{ display: "block", margin: "4px 0 0" }}
            >
              {problem}
            </span>
          ) : null}
        </div>
      )}

      <div className="field" style={{ margin: "0 0 10px" }}>
        <label htmlFor="role-description">Description</label>
        <Input
          id="role-description"
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          placeholder="What this role is for"
        />
      </div>

      {groups.map((g) => (
        <div key={g.group} style={{ margin: "8px 0" }}>
          <h3 className="eyebrow">{g.group}</h3>
          <div className="chips">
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

      <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
        <button
          type="submit"
          className={buttonVariants({ variant: "default" })}
          disabled={!canSave}
        >
          {busy ? "Saving…" : role ? "Save" : "Create role"}
        </button>
        <button
          type="button"
          className={buttonVariants({ variant: "outline" })}
          onClick={onCancel}
          disabled={busy !== undefined}
        >
          Cancel
        </button>
      </div>

      <p className="tile-note" style={{ margin: "8px 0 0" }}>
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
      await api.rbacSetUserRoles(user.id, [...picked]);
      onMessage({
        tone: "success",
        text: `${user.email} now holds the selected custom roles. Effective at their next request.`,
      });
      reloadDetail();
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
    <section className="card" style={{ marginTop: 16 }}>
      <h2 className="card-title">Assign custom roles</h2>

      <div className="field" style={{ margin: "10px 0" }}>
        <label htmlFor="assign-user">Member</label>
        <select
          id="assign-user"
          className="select"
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
            </option>
          ))}
        </select>
      </div>

      {detail.loading && userId ? <Loading /> : null}
      {detail.error ? <Notice>{detail.error}</Notice> : null}
      {error ? <Notice tone="warning">{error}</Notice> : null}

      {d ? (
        <>
          <div
            style={{
              margin: "10px 0",
              display: "flex",
              flexWrap: "wrap",
              gap: 4,
            }}
          >
            <Badge
              className="badge"
              data-tone="neutral"
              title="The role from the Members page; a custom role only adds to it."
            >
              <span className="badge-dot" aria-hidden="true" />
              built-in: {d.built_in}
            </Badge>
            {d.group_roles.length ? (
              <Badge
                className="badge"
                data-tone="info"
                title="Added by the groups this person is in (see SCIM groups); not changed here."
              >
                <span className="badge-dot" aria-hidden="true" />
                via groups: {d.group_roles.join(", ")}
              </Badge>
            ) : null}
          </div>

          <h3 className="eyebrow">Custom roles</h3>
          {rows.length === 0 ? (
            <p className="tile-note">
              No custom roles exist yet; create one above.
            </p>
          ) : (
            <div className="chips">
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

          {canEdit ? (
            <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
              <button
                type="button"
                className={buttonVariants({ variant: "default", size: "sm" })}
                disabled={busy !== undefined}
                onClick={() => void save()}
              >
                {busy === "assign:" + user?.id ? "Saving…" : "Save assignment"}
              </button>
              <span className="tile-note" style={{ alignSelf: "center" }}>
                Replaces the member's direct assignment; group-added roles are
                untouched.
              </span>
            </div>
          ) : (
            <p className="tile-note">
              Read-only: <span className="mono">rbac.manage</span> is needed to
              change an assignment.
            </p>
          )}
        </>
      ) : userId ? (
        <p className="tile-note">Select a member to see their roles.</p>
      ) : null}
    </section>
  );
}
