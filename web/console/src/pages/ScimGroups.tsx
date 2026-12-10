import { useMemo, useState, type ReactNode } from "react";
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
  scimGroupHeldNote,
} from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { Chip, Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";
import { StatusChip } from "@/components/ui/status-chip";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

const CARD = "rounded-lg border border-border bg-card shadow-sm";
const LABEL = "mb-1 block text-[12.5px] font-medium text-foreground-secondary";

function CardTitle({ children }: { children: ReactNode }) {
  return (
    <h2 className="text-[15px] font-semibold tracking-tight text-foreground">
      {children}
    </h2>
  );
}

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
  // M-7: without a key the groups and their mappings are still readable
  // with the session (Owners and Admins); the key is only for changing them.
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
        : api.scimGroupsView(),
    [token],
    { onUnauthenticated },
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
      const created = await api.scimCreateGroup(input, token);
      setCreating(false);
      setNewName("");
      setNewRole("");
      setNewRbacRole("");
      setNewMembers([]);
      const held = scimGroupHeldNote(created);
      setMessage({
        tone: held ? "warning" : "success",
        text: held
          ? `Group created. ${held}`
          : "Group created. The members' roles recompute at their next request.",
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
    <div className="flex flex-col gap-5">
      <PageHeader
        title="SCIM groups"
        description="How the identity provider says “these people are auditors”: a group of members, each group mapping to a built-in role or a custom role."
      />

      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}

      <section className={`${CARD} p-4`}>
        <CardTitle>SCIM key</CardTitle>
        <p className="mt-1 max-w-3xl text-[13px] text-foreground-secondary">
          You can read the groups and their role mappings below with your own
          session. Changing them goes through the identity provider’s endpoint,
          which takes a key, not a session: paste this workspace’s own{" "}
          <span className="font-mono">scim</span>-scoped key (Developers ▸ API
          keys) to manage the groups from here. It is kept in memory for this
          visit only, never stored, and is the same credential an Okta or Entra
          connector would use against{" "}
          <span className="font-mono">/scim/v2/Groups</span>.
        </p>
        <div className="mt-3 max-w-md">
          <label htmlFor="scim-key" className={LABEL}>
            API key
          </label>
          <Input
            id="scim-key"
            className="font-mono"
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
          <p className="mt-3 text-[12.5px] text-foreground-secondary">
            No key yet?{" "}
            <Link
              to="/developers"
              className="font-medium text-link hover:underline"
            >
              Developers
            </Link>{" "}
            mints one scoped <span className="font-mono">scim</span>. A key
            whose account cannot manage groups is refused, and the refusal says
            why.
          </p>
        ) : null}
      </section>

      {creating ? (
        <section className={`${CARD} flex flex-col gap-3 p-4`}>
          <CardTitle>New group</CardTitle>
          <div className="max-w-md">
            <label htmlFor="group-name" className={LABEL}>
              Display name
            </label>
            <Input
              id="group-name"
              value={newName}
              placeholder="Auditors"
              maxLength={200}
              onChange={(e) => setNewName(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="group-role" className={LABEL}>
              Maps members to the built-in role
            </label>
            <Select
              value={newRole || "__none__"}
              onValueChange={(v) =>
                setNewRole((v === "__none__" ? "" : v) as ScimRole | "")
              }
            >
              <SelectTrigger id="group-role" className="w-full max-w-md">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {ROLE_OPTIONS.map((o) => (
                  <SelectItem
                    key={o.value || "__none__"}
                    value={o.value || "__none__"}
                  >
                    {o.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div>
            <label htmlFor="group-rbac" className={LABEL}>
              …and to the custom role
            </label>
            <Select
              value={newRbacRole || "__none__"}
              onValueChange={(v) => setNewRbacRole(v === "__none__" ? "" : v)}
            >
              <SelectTrigger id="group-rbac" className="w-full max-w-md">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="__none__">None</SelectItem>
                {(roles.data ?? []).map((r) => (
                  <SelectItem key={r.name} value={r.name}>
                    {r.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <span className="mt-1 block text-[12.5px] text-foreground-secondary">
              The key may only hand out a role it holds completely; a 403 names
              the permission it cannot pass on.
            </span>
          </div>
          <div>
            <span className={LABEL}>Members</span>
            <div className="flex flex-wrap gap-1.5">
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
          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              disabled={busy !== undefined || !newName.trim()}
              onClick={() => void create()}
            >
              {busy === "create" ? "Creating…" : "Create group"}
            </Button>
            <Button
              size="sm"
              intent="neutral"
              variant="outline"
              onClick={() => setCreating(false)}
            >
              Cancel
            </Button>
          </div>
        </section>
      ) : null}

      <section className={CARD}>
        <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
          <CardTitle>Groups</CardTitle>
          <InfoTooltip
            text={
              token
                ? "Opens the form for a new group; it is created with the pasted key when you submit it."
                : "Paste a scim-scoped key first; groups are managed with that key, not your session."
            }
          >
            {/* A span keeps the tooltip reachable while the button is
                disabled (a disabled button takes no pointer or focus). */}
            <span tabIndex={!token ? 0 : undefined}>
              <Button
                type="button"
                intent="approve"
                size="sm"
                onClick={() => setCreating((v) => !v)}
                disabled={!token}
              >
                <Plus aria-hidden="true" /> New group
              </Button>
            </span>
          </InfoTooltip>
        </div>

        {!token && groups.data && groups.data.length > 0 ? (
          <p className="border-b border-border px-4 py-2 text-[12.5px] text-foreground-secondary">
            Read-only with your session. Paste a scim-scoped key above to change
            a group.
          </p>
        ) : null}
        {groups.loading && !groups.data ? (
          <BlockSkeleton
            label="Loading groups"
            className="rounded-none border-0 shadow-none"
          />
        ) : groups.error ? (
          <ErrorState
            what="groups"
            hint={groups.error}
            onRetry={groups.reload}
            retrying={groups.loading}
          />
        ) : (groups.data ?? []).length === 0 ? (
          <EmptyState
            title="No groups yet."
            hint={
              token
                ? "The identity provider creates them, or add one here."
                : "The identity provider creates them. To add one here, paste a scim-scoped key above."
            }
          />
        ) : (
          <div>
            {(groups.data ?? []).map((g) => (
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
            ))}
          </div>
        )}
      </section>
    </div>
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
      const updated = await api.scimPatchGroup(group.id, ops, token);
      setEditing(false);
      const held = scimGroupHeldNote(updated);
      onSaved(
        held
          ? `Group ${group.displayName} updated. ${held}`
          : `Group ${group.displayName} updated. Affected members’ roles recompute at their next request.`,
        held ? "warning" : "success",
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
    <div className="flex flex-wrap items-start gap-4 border-t border-border px-4 py-3 first:border-t-0">
      <div className="min-w-0 flex-1">
        <span className="block text-sm font-semibold text-foreground">
          {group.displayName}
          {group.externalId ? (
            <span className="font-normal text-foreground-secondary">
              {" "}
              · {group.externalId}
            </span>
          ) : null}
        </span>
        <div className="mt-1.5 flex flex-wrap gap-1.5">
          <StatusChip
            variant="tint"
            tone="neutral"
            title="The built-in role the group maps its members to; owner is granted in the console only."
          >
            role: {ext?.role || "—"}
          </StatusChip>
          <StatusChip
            variant="tint"
            tone="neutral"
            title="The custom role the group adds on top of the built-in one."
          >
            custom: {ext?.rbacRole || "—"}
          </StatusChip>
          {ext?.pendingRole ? (
            <StatusChip
              variant="tint"
              tone="warning"
              title="Another member of this workspace approves this in Change approvals; until then the group keeps its current mapping."
            >
              {ext.pendingRole.charAt(0).toUpperCase() +
                ext.pendingRole.slice(1)}{" "}
              mapping waiting for approval
            </StatusChip>
          ) : null}
          <StatusChip variant="tint" tone="info" title="The group's members.">
            {(group.members ?? []).length} member
            {(group.members ?? []).length === 1 ? "" : "s"}
          </StatusChip>
        </div>
        {!editing && currentMemberIds.length > 0 ? (
          <span className="mt-1.5 block text-[12.5px] text-foreground-secondary">
            {currentMemberIds.map(who).join(", ")}
          </span>
        ) : null}
      </div>

      {editing ? (
        <div className="flex min-w-[220px] flex-col gap-3">
          <div>
            <span className={LABEL}>Maps to</span>
            <div className="flex flex-wrap gap-2">
              <Select
                value={draftRole || "__none__"}
                onValueChange={(v) =>
                  setDraftRole((v === "__none__" ? "" : v) as ScimRole | "")
                }
              >
                <SelectTrigger aria-label="Built-in role">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {ROLE_OPTIONS.map((o) => (
                    <SelectItem
                      key={o.value || "__none__"}
                      value={o.value || "__none__"}
                    >
                      {o.value === "" ? "none" : o.value}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select
                value={draftRbac || "__none__"}
                onValueChange={(v) => setDraftRbac(v === "__none__" ? "" : v)}
              >
                <SelectTrigger aria-label="Custom role">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__none__">none</SelectItem>
                  {roles.map((r) => (
                    <SelectItem key={r} value={r}>
                      {r}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
          <div>
            <span className={LABEL}>Members</span>
            <div className="flex flex-wrap gap-1.5">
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
          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              disabled={busy || !dirty}
              onClick={() => void save()}
            >
              {busy ? "Saving…" : "Save"}
            </Button>
            <Button
              size="sm"
              intent="neutral"
              variant="outline"
              onClick={() => setEditing(false)}
              disabled={busy}
            >
              Cancel
            </Button>
          </div>
        </div>
      ) : token ? (
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            intent="configure"
            size="sm"
            onClick={() => setEditing(true)}
          >
            Edit
          </Button>
          {confirming ? (
            <>
              <Button
                type="button"
                variant="destructive"
                size="sm"
                disabled={busy}
                onClick={() => void del()}
              >
                {busy ? "Deleting…" : "Delete"}
              </Button>
              <Button
                type="button"
                intent="neutral"
                variant="outline"
                size="sm"
                onClick={() => setConfirming(false)}
                disabled={busy}
              >
                Keep
              </Button>
            </>
          ) : (
            <Button
              type="button"
              intent="danger"
              variant="outline"
              size="sm"
              onClick={() => setConfirming(true)}
            >
              <Trash2 aria-hidden="true" /> Delete
            </Button>
          )}
        </div>
      ) : (
        <InfoTooltip text="Groups are changed with the identity provider's scim-scoped key, pasted above; your session can read them only.">
          <span tabIndex={0} className="text-[12.5px] text-muted-foreground">
            Read-only
          </span>
        </InfoTooltip>
      )}
    </div>
  );
}
