import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Plus, Trash2 } from "lucide-react";
import {
  ApiError,
  api,
  SCIM_GROUP_EXT,
  type ScimGroup,
  type ScimGroupInput,
  type ScimPatchOp,
  type ScimRole,
  type User,
} from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { Chip, EmptyState, Loading, Notice, PageHead } from "../components/ui";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";

type Message = { tone: "success" | "warning" | "error"; text: string };

/** The extension's `role` options. owner is the deliberate omission: the
 *  server refuses it, and owners are made in the console, by an owner. */
const ROLE_OPTIONS: readonly { value: string; label: string }[] = [
  { value: "", label: "No role — members keep their role" },
  { value: "admin", label: "Admin" },
  { value: "analyst", label: "Analyst" },
  { value: "auditor", label: "Auditor" },
];

/**
 * The identity provider's view of "who holds which role".
 *
 * A group is a list of member user ids plus the product's extension
 * (`urn:dssone:params:scim:schemas:extension:2.0:Group`): `role` maps the
 * members to a built-in role, `rbacRole` to a custom role (see the Roles
 * page). A member's console role is the highest-ranking `role` among their
 * groups; deleting a group leaves them with the role they otherwise hold,
 * and no group ever touches an owner.
 *
 * The endpoint is the identity provider's, so a session cookie is refused
 * outright: the page borrows the tenant's own "scim"-scoped key, the same
 * credential Okta or Entra would use, and keeps it in memory for this
 * visit only. A refusal that is worth reading — the key may not hand out a
 * custom role it does not itself hold — comes back as the 403's `detail`,
 * and this page shows it instead of "403 Forbidden".
 */
export function ScimGroups({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const [token, setToken] = useState("");
  const [message, setMessage] = useState<Message | undefined>();
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState("");
  const [newRole, setNewRole] = useState<ScimRole | "">("");
  const [newRbacRole, setNewRbacRole] = useState("");
  const [newMembers, setNewMembers] = useState<string[]>([]);
  const [busy, setBusy] = useState<string | undefined>();

  const users = useAsync(() => api.users(), [], { onUnauthenticated });
  const roles = useAsync(() => api.rbacRoles(), [], { onUnauthenticated });
  // The SCIM call carries the pasted key, never the session: a 401 here
  // means the key is not recognised, and must not sign the console out --
  // it is the one reason this fetch deliberately has no onUnauthenticated.
  const groups = useAsync(
    () =>
      token
        ? api.scimGroups(token).catch((err) => {
            if (err instanceof ApiError && err.isUnauthenticated)
              // Not an ApiError(401): useAsync reads every 401 ApiError as an
              // expired session and swallows it, so the bad key said nothing.
              throw new Error(
                "The server did not recognise that key; check it is one of this workspace's scim-scoped keys and still usable.",
              );
            throw err;
          })
        : Promise.resolve([] as ScimGroup[]),
    [token],
  );

  const who = useMemo(() => {
    const byId = new Map<string, User>();
    for (const u of users.data ?? []) byId.set(u.id, u);
    return byId;
  }, [users.data]);

  const reload = () => {
    groups.reload();
  };

  /** The one place a refusal gets read: a 403 names what the key may not
   *  hand out, and a 409 names the duplicate displayName. */
  const report = (err: unknown, fallback: string) => {
    if (err instanceof ApiError && err.isForbidden)
      setMessage({ tone: "warning", text: err.message });
    else
      setMessage({
        tone: "error",
        text: err instanceof Error ? err.message : fallback,
      });
  };

  const create = async () => {
    if (!token || !newName.trim()) return;
    setBusy("create");
    setMessage(undefined);
    try {
      const input: ScimGroupInput = {
        displayName: newName.trim(),
        role: newRole,
        rbacRole: newRbacRole,
      };
      if (newMembers.length) input.memberIds = newMembers;
      await api.scimCreateGroup(input, token);
      setCreating(false);
      setNewName("");
      setNewRole("");
      setNewRbacRole("");
      setNewMembers([]);
      setMessage({
        tone: "success",
        text: "Group created. The members' roles recompute at their next request.",
      });
      reload();
    } catch (err) {
      report(err, "Could not create the group");
    } finally {
      setBusy(undefined);
    }
  };

  const memberCell = (id: string) => {
    const u = who.get(id);
    return u
      ? u.display_name
        ? `${u.display_name} · ${u.email}`
        : u.email
      : `user ${id.slice(0, 8)}…`;
  };

  return (
    <>
      <PageHead
        title="SCIM groups"
        subtitle="How the identity provider says “these people are auditors”: a group of members, each group mapping to a built-in role or a custom role."
      />

      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}

      <section className="card">
        <h2 className="card-title">SCIM key</h2>
        <p className="tile-note" style={{ marginTop: -6 }}>
          The groups resource is the identity provider’s endpoint — a session is
          refused at the door. Paste this workspace’s own{" "}
          <span className="mono">scim</span>-scoped key (Developers ▸ API keys)
          to manage the groups from here. It is kept in memory for this visit
          only, never stored, and is the same credential an Okta or Entra
          connector would use against{" "}
          <span className="mono">/scim/v2/Groups</span>.
        </p>
        <div className="field" style={{ margin: "10px 0 0" }}>
          <label htmlFor="scim-key">API key</label>
          <Input
            id="scim-key"
            className="input mono"
            type="password"
            placeholder="dsdlp_sat_…"
            value={token}
            onChange={(e) => {
              setToken(e.target.value.trim());
              setMessage(undefined);
            }}
          />
        </div>
        {!token ? (
          <p className="tile-note" style={{ margin: "10px 0 0" }}>
            No key yet? <Link to="/developers">Developers</Link> mints one
            scoped <span className="mono">scim</span>; the server answers what a
            key that cannot manage is refused with.
          </p>
        ) : null}
      </section>

      {creating ? (
        <section className="card" style={{ marginTop: 16 }}>
          <h2 className="card-title">New group</h2>
          <div className="field" style={{ margin: "10px 0" }}>
            <label htmlFor="group-name">Display name</label>
            <Input
              id="group-name"
              value={newName}
              placeholder="Auditors"
              maxLength={200}
              onChange={(e) => setNewName(e.target.value)}
            />
          </div>
          <div className="field" style={{ margin: "10px 0" }}>
            <label htmlFor="group-role">
              Maps members to the built-in role
            </label>
            <select
              id="group-role"
              className="select"
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as ScimRole | "")}
            >
              {ROLE_OPTIONS.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </select>
          </div>
          <div className="field" style={{ margin: "10px 0" }}>
            <label htmlFor="group-rbac">…and to the custom role</label>
            <select
              id="group-rbac"
              className="select"
              value={newRbacRole}
              onChange={(e) => setNewRbacRole(e.target.value)}
            >
              <option value="">None</option>
              {(roles.data ?? []).map((r) => (
                <option key={r.name} value={r.name}>
                  {r.name}
                </option>
              ))}
            </select>
            <span className="tile-note" style={{ margin: "4px 0 0" }}>
              The key may only hand out a role it holds completely; a 403 names
              the permission it cannot pass on.
            </span>
          </div>
          <div className="field" style={{ margin: "10px 0" }}>
            <label>Members</label>
            <div className="chips">
              {(users.data ?? []).map((u) => (
                <Chip
                  key={u.id}
                  on={newMembers.includes(u.id)}
                  onClick={() =>
                    setNewMembers((cur) =>
                      cur.includes(u.id)
                        ? cur.filter((x) => x !== u.id)
                        : [...cur, u.id],
                    )
                  }
                >
                  {u.display_name ? `${u.display_name} · ${u.email}` : u.email}
                </Chip>
              ))}
            </div>
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <button
              className={buttonVariants({ variant: "default" })}
              disabled={busy !== undefined || !newName.trim()}
              onClick={() => void create()}
            >
              {busy === "create" ? "Creating…" : "Create group"}
            </button>
            <button className={buttonVariants({ variant: "outline" })} onClick={() => setCreating(false)}>
              Cancel
            </button>
          </div>
        </section>
      ) : null}

      <section className="card" style={{ marginTop: 16 }}>
        <div className="hooks-head">
          <h2 className="card-title">Groups</h2>
          <button
            type="button"
            className={buttonVariants({ variant: "outline", size: "sm" })}
            onClick={() => setCreating((v) => !v)}
            disabled={!token}
          >
            <Plus size={14} aria-hidden="true" /> New group
          </button>
        </div>

        {!token ? (
          <EmptyState>Paste a key above to load the groups.</EmptyState>
        ) : groups.loading && !groups.data ? (
          <Loading />
        ) : groups.error ? (
          <Notice>{groups.error}</Notice>
        ) : (groups.data ?? []).length === 0 ? (
          <EmptyState>
            No groups yet. The identity provider creates them, or add one here.
          </EmptyState>
        ) : (
          (groups.data ?? []).map((g) => (
            <GroupCard
              key={g.id}
              group={g}
              token={token}
              users={users.data ?? []}
              roles={(roles.data ?? []).map((r) => r.name)}
              who={memberCell}
              onSaved={(text, tone) => {
                setMessage({ tone, text });
                reload();
              }}
            />
          ))
        )}
      </section>
    </>
  );
}

function GroupCard({
  group,
  token,
  users,
  roles,
  who,
  onSaved,
}: {
  group: ScimGroup;
  token: string;
  users: User[];
  roles: string[];
  who: (id: string) => string;
  onSaved: (text: string, tone: Message["tone"]) => void;
}) {
  const ext = group[SCIM_GROUP_EXT];
  const [editing, setEditing] = useState(false);
  const [draftRole, setDraftRole] = useState<ScimRole | "">(ext?.role ?? "");
  const [draftRbac, setDraftRbac] = useState(ext?.rbacRole ?? "");
  const [draftMembers, setDraftMembers] = useState<string[]>(
    (group.members ?? []).map((m) => m.value),
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [confirming, setConfirming] = useState(false);

  const currentMemberIds = (group.members ?? []).map((m) => m.value);

  const save = async () => {
    const ops: ScimPatchOp[] = [];
    if (draftRole !== (ext?.role ?? ""))
      ops.push({
        op: "replace",
        path: `${SCIM_GROUP_EXT}:role`,
        value: draftRole,
      });
    if (draftRbac !== (ext?.rbacRole ?? ""))
      ops.push({
        op: "replace",
        path: `${SCIM_GROUP_EXT}:rbacRole`,
        value: draftRbac,
      });
    const before = new Set(currentMemberIds);
    const after = new Set(draftMembers);
    const add = [...after].filter((id) => !before.has(id));
    const remove = [...before].filter((id) => !after.has(id));
    if (add.length)
      ops.push({
        op: "add",
        path: "members",
        value: add.map((value) => ({ value })),
      });
    if (remove.length)
      ops.push({
        op: "remove",
        path: "members",
        value: remove.map((value) => ({ value })),
      });
    if (ops.length === 0) {
      setEditing(false);
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      await api.scimPatchGroup(group.id, ops, token);
      setEditing(false);
      onSaved(
        `Group ${group.displayName} updated. Affected members’ roles recompute at their next request.`,
        "success",
      );
    } catch (err) {
      // The refusal the extension can return is a 403 that says which
      // permission the key cannot hand out — show it, not a generic 403.
      setError(err instanceof Error ? err.message : "Could not save the group");
    } finally {
      setBusy(false);
    }
  };

  const del = async () => {
    setBusy(true);
    setError(undefined);
    try {
      await api.scimDeleteGroup(group.id, token);
      setConfirming(false);
      onSaved(
        `Group ${group.displayName} deleted. Its members keep their roles.`,
        "warning",
      );
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not delete the group",
      );
    } finally {
      setBusy(false);
    }
  };

  const dirty =
    draftRole !== (ext?.role ?? "") ||
    draftRbac !== (ext?.rbacRole ?? "") ||
    draftMembers.join("\n") !== currentMemberIds.join("\n");

  return (
    <div className="hooks-row">
      <div style={{ minWidth: 0, flexGrow: 1 }}>
        <span className="hooks-url" style={{ display: "block" }}>
          {group.displayName}
          {group.externalId ? (
            <span className="muted"> · {group.externalId}</span>
          ) : null}
        </span>
        <div
          style={{ marginTop: 4, display: "flex", flexWrap: "wrap", gap: 4 }}
        >
          <Badge
            className="badge"
            data-tone="neutral"
            title="The built-in role the group maps its members to; owner is granted in the console only."
          >
            <span className="badge-dot" aria-hidden="true" />
            role: {ext?.role || "—"}
          </Badge>
          <Badge
            className="badge"
            data-tone="neutral"
            title="The custom role the group adds on top of the built-in one."
          >
            <span className="badge-dot" aria-hidden="true" />
            custom: {ext?.rbacRole || "—"}
          </Badge>
          <Badge className="badge" data-tone="info" title="The group's members.">
            <span className="badge-dot" aria-hidden="true" />
            {(group.members ?? []).length} member
            {(group.members ?? []).length === 1 ? "" : "s"}
          </Badge>
        </div>
        {!editing && currentMemberIds.length > 0 ? (
          <span
            className="muted"
            style={{ fontSize: 12, display: "block", marginTop: 4 }}
          >
            {currentMemberIds.map(who).join(", ")}
          </span>
        ) : null}
      </div>

      {editing ? (
        <div
          style={{
            display: "flex",
            flexDirection: "column",
            gap: 8,
            minWidth: 220,
          }}
        >
          <div className="field" style={{ margin: 0 }}>
            <label>Maps to</label>
            <div style={{ display: "flex", gap: 8 }}>
              <select
                className="select"
                value={draftRole}
                onChange={(e) => setDraftRole(e.target.value as ScimRole | "")}
                aria-label="Built-in role"
              >
                {ROLE_OPTIONS.map((o) => (
                  <option key={o.value} value={o.value}>
                    {o.value === "" ? "none" : o.value}
                  </option>
                ))}
              </select>
              <select
                className="select"
                value={draftRbac}
                onChange={(e) => setDraftRbac(e.target.value)}
                aria-label="Custom role"
              >
                <option value="">none</option>
                {roles.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="field" style={{ margin: 0 }}>
            <label>Members</label>
            <div className="chips">
              {users.map((u) => (
                <Chip
                  key={u.id}
                  on={draftMembers.includes(u.id)}
                  onClick={() =>
                    setDraftMembers((cur) =>
                      cur.includes(u.id)
                        ? cur.filter((x) => x !== u.id)
                        : [...cur, u.id],
                    )
                  }
                >
                  {u.display_name ? u.display_name : u.email}
                </Chip>
              ))}
            </div>
          </div>
          {error ? <Notice tone="error">{error}</Notice> : null}
          <div style={{ display: "flex", gap: 8 }}>
            <button
              className={buttonVariants({ variant: "default", size: "sm" })}
              disabled={busy || !dirty}
              onClick={() => void save()}
            >
              {busy ? "Saving…" : "Save"}
            </button>
            <button
              className={buttonVariants({ variant: "outline", size: "sm" })}
              onClick={() => setEditing(false)}
              disabled={busy}
            >
              Cancel
            </button>
          </div>
        </div>
      ) : (
        <div className="hooks-actions">
          <button
            type="button"
            className={buttonVariants({ variant: "outline", size: "sm" })}
            onClick={() => setEditing(true)}
          >
            Edit
          </button>
          {confirming ? (
            <>
              <button
                type="button"
                className={buttonVariants({ variant: "destructive", size: "sm" })}
                disabled={busy}
                onClick={() => void del()}
              >
                {busy ? "Deleting…" : "Delete"}
              </button>
              <button
                type="button"
                className={buttonVariants({ variant: "outline", size: "sm" })}
                onClick={() => setConfirming(false)}
                disabled={busy}
              >
                Keep
              </button>
            </>
          ) : (
            <button
              type="button"
              className={buttonVariants({ variant: "destructive", size: "sm" })}
              onClick={() => setConfirming(true)}
            >
              <Trash2 size={14} aria-hidden="true" /> Delete
            </button>
          )}
        </div>
      )}
    </div>
  );
}
