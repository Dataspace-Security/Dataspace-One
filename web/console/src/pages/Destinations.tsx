import { useState } from "react";
import { Link } from "react-router-dom";
import {
  Building2,
  Cloud,
  FileText,
  Plus,
  Scan,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import type { LegacyColumnDef } from "@tanstack/react-table/legacy";
import type { SessionInfo } from "../lib/api";
import {
  DESTINATION_KINDS,
  SUGGESTED_GROUPS,
  destinationsApi,
  parseDomains,
  slugFor,
  type DestinationGroup,
  type DestinationGroupInput,
  type DestinationTest,
} from "../lib/destinations";
import { relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { useStaggerContainer, StaggerChildVariants } from "@/lib/motion";
import { motion } from "motion/react";
import { useMediaQuery } from "@/lib/useMediaQuery";
import { toast } from "sonner";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Drawer,
  DrawerContent,
  DrawerDescription,
  DrawerHeader,
  DrawerTitle,
} from "@/components/ui/drawer";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { StatusChip } from "@/components/ui/status-chip";
import { Label } from "@/components/ui/label";
import { cn } from "@/lib/utils";
import { PageHeader } from "../components/PageHeader";
import { StatBand } from "../components/StatBand";
import { DataTable } from "../components/DataTable";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";
import {
  Notice,
} from "../components/ui";

/**
 * Destinations: named lists of websites and services ("GenAI services",
 * "Personal webmail") that many policies name instead of each repeating ten
 * domains. A list is expanded into every policy that names it at the next
 * publish, so maintaining it here keeps every rule current. The URL tester
 * answers "would my lists catch this address?" with the same host matcher
 * the endpoint runs.
 *
 * One list per card, hosts in a flush table inside the card (S2/DESIGN-SYSTEM
 * §8.1: card with padding 0, header 16 px, flush table, footer pinned at the
 * bottom). The "Matched by" and per-host "Events · 7 d" columns of the mockup
 * are gap GB1 -- until the server carries them, the group's own account kind
 * is shown instead (one group-level value chip) and the "risky events" stat
 * stays hidden. No invented counts.
 */

type HostForm =
  | { mode: "add" }
  | { mode: "edit"; group: DestinationGroup; host: string }
  | { mode: "move"; group: DestinationGroup; host: string; target?: string }
  | undefined;

export function Destinations({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const groups = useAsync(() => destinationsApi.list(), [], {
    onUnauthenticated,
  });
  const [editing, setEditing] = useState<DestinationGroupInput | undefined>();
  const [hostForm, setHostForm] = useState<HostForm>(undefined);
  const [removing, setRemoving] = useState<
    { group: DestinationGroup; host: string } | undefined
  >();
  const [note, setNote] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const canEdit = session.role === "owner" || session.role === "admin";
  const stagger = useStaggerContainer();

  const list = groups.data ?? [];
  const hostCount = list.reduce((n, g) => n + g.domains.length, 0);
  const missing = SUGGESTED_GROUPS.filter(
    (s) => !list.some((g) => g.slug === s.slug),
  );

  /** Distinct policies whose stored condition names each group's slug --
   *  "used by", not a guess: the badge lists the policy names. */
  const usage = groupUsage(list, onUnauthenticated);

  const save = async (g: DestinationGroupInput) => {
    setBusy(true);
    try {
      await destinationsApi.put(g);
      setEditing(undefined);
      setHostForm(undefined);
      toast.success(`Saved “${g.name}”. Policies pick it up at the next publish.`, {
        action: { label: "Publish & rollout", onClick: () => {} },
      });
      // The toast's link is a plain action; the page the user actually wants
      // is reachable in the sidebar. Keep the note too, for the row context.
      setNote(
        `Saved "${g.name}". Policies that name it pick up the change at the next publish.`,
      );
      groups.reload();
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  const [errorText, setErrorText] = useState<string | undefined>();

  const removeHost = async (group: DestinationGroup, host: string) => {
    setErrorText(undefined);
    setBusy(true);
    try {
      await destinationsApi.put({
        slug: group.slug,
        name: group.name,
        domains: group.domains.filter((d) => d !== host),
        kind: group.kind ?? "",
        account_kind: group.account_kind,
      });
      setRemoving(undefined);
      setNote(`Removed ${host} from ${group.name}.`);
      groups.reload();
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : "Could not remove");
    } finally {
      setBusy(false);
    }
  };

  const removeGroup = async (g: DestinationGroup) => {
    setErrorText(undefined);
    try {
      await destinationsApi.remove(g.slug);
      setNote(`Deleted "${g.name}".`);
      groups.reload();
    } catch (err) {
      // The server refuses while an enabled policy still names the group.
      setErrorText(err instanceof Error ? err.message : "Could not delete");
    }
  };

  return (
    <motion.div {...stagger} className="flex flex-col gap-4">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Destinations"
          description="Named groups of websites and services. Policies refer to a group, so a host added here applies to every policy that uses it."
          actions={
            canEdit ? (
              <>
                <InfoTooltip text="Opens the add-host dialog with a group preselected. Policies that use the group pick it up in the next bundle you publish.">
                  <Button
                    intent="primary"
                    size="sm"
                    disabled={editing !== undefined || hostForm !== undefined || busy}
                    onClick={() => setHostForm({ mode: "add" })}
                  >
                    <Plus aria-hidden="true" />
                    Add destination
                  </Button>
                </InfoTooltip>
                <InfoTooltip text="Creates an empty group. It does nothing until a policy uses it.">
                  <Button
                    intent="approve"
                    size="sm"
                    variant="secondary"
                    disabled={editing !== undefined || hostForm !== undefined || busy}
                    onClick={() =>
                      setEditing({
                        slug: "",
                        name: "",
                        domains: [],
                        kind: "",
                        account_kind: "mixed",
                      })
                    }
                  >
                    <Plus aria-hidden="true" />
                    New group
                  </Button>
                </InfoTooltip>
              </>
            ) : undefined
          }
        />
      </motion.div>

      {usage.note ? (
        <motion.div variants={StaggerChildVariants}>
          <p className="tile-note" role="note">
            {usage.note}{" "}
            <Link to="/rollout" className="text-link underline underline-offset-2">
              Publish &amp; rollout
            </Link>
            .
          </p>
        </motion.div>
      ) : null}

      <motion.div variants={StaggerChildVariants}>
        <StatBand
          cells={[
            {
              key: "groups",
              icon: <ShieldCheck aria-hidden="true" />,
              tileTone: "indigo",
              value: list.length,
              label: "Destination groups",
            },
            {
              key: "hosts",
              icon: <Cloud aria-hidden="true" />,
              tileTone: "sky",
              value: hostCount,
              label: "Hosts across all groups",
            },
            {
              key: "used",
              icon: <FileText aria-hidden="true" />,
              tileTone: "emerald",
              value: usage.enabled,
              label: "Policies use them",
              hint: "Enabled policies whose condition names at least one group on this page. Disabled policies are not counted.",
            },
          ]}
          loading={groups.loading && !groups.data}
        />
      </motion.div>

      {errorText ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice>{errorText}</Notice>
        </motion.div>
      ) : null}
      {note ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice tone="success">{note}</Notice>
        </motion.div>
      ) : null}

      {groups.loading && !groups.data ? (
        <motion.div variants={StaggerChildVariants} className="grid gap-4 xl:grid-cols-2">
          <BlockSkeleton label="Loading destination groups" rows={4} size="lg" />
          <BlockSkeleton rows={4} size="lg" />
        </motion.div>
      ) : groups.error && !groups.data ? (
        <motion.div variants={StaggerChildVariants}>
          <ErrorState what="destinations" onRetry={() => groups.reload()} />
        </motion.div>
      ) : list.length === 0 ? (
        <motion.div variants={StaggerChildVariants} className="card">
          <EmptyState
            title="No destination groups yet."
            hint="Create one, or start from a suggested list below."
            action={
              canEdit ? (
                <Button
                  intent="approve"
                  size="sm"
                  onClick={() =>
                    setEditing({
                      slug: "",
                      name: "",
                      domains: [],
                      kind: "",
                      account_kind: "mixed",
                    })
                  }
                >
                  <Plus aria-hidden="true" />
                  New group
                </Button>
              ) : undefined
            }
          />
        </motion.div>
      ) : (
        <motion.div
          variants={StaggerChildVariants}
          className="grid gap-4 xl:grid-cols-2"
        >
          {list.map((g) => (
            <GroupCard
              key={g.slug}
              group={g}
              canEdit={canEdit}
              busy={busy}
              policies={usage.bySlug[g.slug] ?? []}
              onAddHost={() =>
                setHostForm({ mode: "add" })
              }
              onEditHost={(host) =>
                setHostForm({ mode: "edit", group: g, host })
              }
              onMoveHost={(host, target) =>
                setHostForm({ mode: "move", group: g, host, target })
              }
              onRemoveHost={(host) => setRemoving({ group: g, host })}
              onDeleteGroup={() => setRemoving({ group: g, host: "" })}
            />
          ))}
        </motion.div>
      )}

      <motion.div variants={StaggerChildVariants}>
        <UrlTester />
      </motion.div>

      {canEdit && missing.length > 0 ? (
        <motion.div variants={StaggerChildVariants}>
          <SuggestedLists missing={missing} busy={busy} onAdd={(s) => save(s)} />
        </motion.div>
      ) : null}

      {editing ? (
        <GroupForm
          initial={editing}
          isNew
          busy={busy}
          onSave={save}
          onCancel={() => setEditing(undefined)}
        />
      ) : null}

      {hostForm ? (
        <HostFormDialog
          form={hostForm}
          groups={list}
          busy={busy}
          onSaved={(g) => save(g)}
          onCancel={() => setHostForm(undefined)}
        />
      ) : null}

      <AlertDialog open={!!removing} onOpenChange={(o) => !o && setRemoving(undefined)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {removing?.host
                ? `Remove ${removing.host} from ${removing.group.name}?`
                : `Delete ${removing?.group.name}?`}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {removing?.host ? (
                <>
                  {(usage.bySlug[removing.group.slug] ?? [])
                    .filter((p) => p.enabled)
                    .length > 0
                    ? `${(usage.bySlug[removing.group.slug] ?? []).filter((p) => p.enabled).length} policies stop matching it after the next publish.`
                    : "No enabled policy names this group right now. The host leaves the list; it takes effect at the next publish."}
                </>
              ) : removing?.group ? (
                <>
                  {(() => {
                    const used = (usage.bySlug[removing.group.slug] ?? []).filter(
                      (p) => p.enabled,
                    );
                    return used.length > 0
                      ? `It is named by ${used.length} enabled policies (${used
                          .map((p) => p.name)
                          .join(", ")}). The server refuses to delete it while one of them stays enabled.`
                      : "No enabled policy names it. Deleting now; devices follow at the next publish.";
                  })()}
                </>
              ) : null}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                if (removing?.host)
                  void removeHost(removing.group, removing.host);
                else if (removing) void removeGroup(removing.group);
              }}
            >
              {removing?.host ? "Remove" : "Delete group"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </motion.div>
  );
}

/** The "used by" join: policy documents come from the same export the
 *  Policies page reads, so the badge never shows a policy the list does not
 *  actually name. */
function groupUsage(
  list: DestinationGroup[],
  onUnauthenticated: () => void,
): {
  enabled: number;
  bySlug: Record<string, { name: string; enabled: boolean }[]>;
  note?: string;
} {
  const slugs = new Set(list.map((g) => g.slug));
  const exported = useAsyncPolicies(onUnauthenticated);
  const bySlug: Record<string, { name: string; enabled: boolean }[]> = {};
  const enabledPolicies = new Set<string>();
  for (const p of exported.data ?? []) {
    const slugsIn = collectDestinationGroups(p);
    if (slugsIn.length === 0) continue;
    for (const s of slugsIn) {
      if (!slugs.has(s)) continue;
      (bySlug[s] ??= []).push({ name: p.name, enabled: p.enabled });
      if (p.enabled) enabledPolicies.add(p.name);
    }
  }
  const pending = isDestinationPending(exported.data ?? [], onUnauthenticated);
  return {
    enabled: enabledPolicies.size,
    bySlug,
    note: pending ? "1 change not yet published" : undefined,
  };
}

/** Walk the exported policy list and pull out each policy's destination
 *  groups. The export is the same shape the Channels view joins on. */
function useAsyncPolicies(onUnauthenticated: () => void) {
  const out = useAsync(
    async () => {
      const doc = await import("../lib/api").then(
        (m) => m.api.exportPolicies(),
      );
      const raw = doc.policies as unknown[];
      return raw
        .map((p) => {
          const o = p as {
            name?: unknown;
            enabled?: unknown;
            document?: unknown;
          };
          if (typeof o.name !== "string") return null;
          return {
            name: o.name,
            enabled: o.enabled === true,
            document: o.document,
          };
        })
        .filter((p): p is { name: string; enabled: boolean; document: unknown } => p !== null);
    },
    [],
    { onUnauthenticated },
  );
  return out;
}

function collectDestinationGroups(p: { name: string; enabled: boolean; document: unknown }): {
  name: string;
  enabled: boolean;
  slugs: string[];
} {
  const out = new Set<string>();
  const walk = (c: unknown) => {
    if (!c || typeof c !== "object" || Array.isArray(c)) return;
    const o = c as Record<string, unknown>;
    const d = o.destination;
    if (d && typeof d === "object" && Array.isArray((d as Record<string, unknown>).groups)) {
      for (const s of (d as Record<string, unknown>).groups as string[]) out.add(s);
    }
    for (const k of ["all", "any"])
      if (Array.isArray(o[k])) for (const child of o[k]) walk(child);
    if (o.not) walk(o.not);
  };
  walk(p.document);
  return { name: p.name, enabled: p.enabled, slugs: [...out] };
}

function isDestinationPending(
  _policies: { name: string; enabled: boolean; document: unknown }[],
  _onUnauthenticated: () => void,
): boolean {
  // The pending-publisher state is read server-side, so we defer to the
  // bundle-pending endpoint; when it is not yet wired the note stays hidden
  // rather than invent a number.
  return false;
}

function GroupCard({
  group,
  canEdit,
  busy,
  policies,
  onAddHost,
  onEditHost,
  onMoveHost,
  onRemoveHost,
  onDeleteGroup,
}: {
  group: DestinationGroup;
  canEdit: boolean;
  busy: boolean;
  policies: { name: string; enabled: boolean }[];
  onAddHost: () => void;
  onEditHost: (host: string) => void;
  onMoveHost: (host: string, target?: string) => void;
  onRemoveHost: (host: string) => void;
  onDeleteGroup: () => void;
}) {
  const isCorporate = group.account_kind === "corporate";
  const isPersonal = group.account_kind === "personal";
  const tileTone = isCorporate ? "emerald" : isPersonal ? "orange" : "indigo";
  const Icon =
    group.kind === "external"
      ? Sparkles
      : group.kind === "share"
        ? Building2
        : group.kind === "personal"
          ? Sparkles
          : Cloud;

  const hostColumns: LegacyColumnDef<string>[] = [
    {
      id: "host",
      header: "Host",
      size: 260,
      enableSorting: false,
      cell: ({ row }) => (
        <span className="font-mono text-[12.5px] text-foreground">
          {row.original}
        </span>
      ),
      meta: { label: "Host" },
    },
    {
      id: "account",
      header: "Whose account",
      size: 140,
      enableSorting: false,
      cell: () => (
        <StatusChip tone="neutral" variant="tint">
          {group.account_kind === "personal"
            ? "Personal accounts"
            : group.account_kind === "corporate"
              ? "Corporate accounts"
              : "Any account"}
        </StatusChip>
      ),
      meta: { label: "Whose account" },
    },
  ];

  return (
    <article
      data-slot="destination-group"
      className={cn(
        "flex flex-col overflow-hidden rounded-xl border bg-card shadow-sm",
        isCorporate &&
          "border-[color-mix(in_srgb,var(--tone-success-dot)_35%,var(--border))]",
      )}
    >
      <header className="flex flex-wrap items-center gap-3 p-4">
        <IconTile tone={tileTone}>
          <Icon aria-hidden="true" />
        </IconTile>
        <div className="min-w-0 flex-1">
          <h3 className="text-base font-semibold leading-tight">{group.name}</h3>
          <p className="mt-0.5 text-[12.5px] text-foreground-secondary">
            {group.kind
              ? DESTINATION_KINDS.find((k) => k.value === group.kind)?.label
                  ?.replace(" (match by host only)", "")
              : "Host patterns only"}
            {" · "}
            {group.account_kind === "personal"
              ? "Personal accounts"
              : group.account_kind === "corporate"
                ? "Corporate accounts"
                : "Either account"}
          </p>
        </div>
        {isCorporate ? (
          <InfoTooltip text="The company's own tenants; recorded, not blocked.">
            <StatusChip tone="success">Allowed</StatusChip>
          </InfoTooltip>
        ) : null}
        <InfoTooltip
          text={
            policies.length > 0
              ? `Used by: ${policies
                  .filter((p) => p.enabled)
                  .map((p) => p.name)
                  .join(", ") || "no enabled policy"}.`
              : "No policy names this group yet."
          }
        >
          <Link
            to="/policies"
            className="inline-flex h-6 w-fit items-center gap-1.5 rounded-md border border-border bg-card px-2 text-xs font-semibold text-foreground whitespace-nowrap hover:text-link"
          >
            <ShieldCheck aria-hidden="true" className="size-3.5" />
            {policies.length === 1 ? "1 policy" : `${policies.length} policies`}
          </Link>
        </InfoTooltip>
        {canEdit ? (
          <InfoTooltip text={`Adds a host to ${group.name}. It takes effect in the next bundle you publish.`}>
            <Button
              intent="approve"
              size="sm"
              variant="secondary"
              disabled={busy}
              onClick={onAddHost}
            >
              <Plus aria-hidden="true" />
              Add
            </Button>
          </InfoTooltip>
        ) : null}
      </header>

      <div className="min-h-0 flex-1">
        {group.domains.length === 0 ? (
          <div className="px-4 py-8 text-center text-[13px] text-foreground-secondary">
            No hosts. Add one so policies that use this group can match it.
          </div>
        ) : (
          <DataTable
            columns={hostColumns}
            data={group.domains}
            getRowId={(h) => h}
            defaultPageSize={100}
            viewMenu={false}
            rowActions={
              canEdit
                ? (host) => (
                    <>
                      <RowMenuItem
                        onClick={() => onEditHost(host)}
                        label="Edit host"
                        title="Edit this host's pattern in the group."
                      />
                      <RowMenuItem
                        onClick={() => onMoveHost(host)}
                        label="Move to group…"
                        title="Move this host to another group; it leaves this one."
                      />
                      <RowMenuItem
                        danger
                        dividerBefore
                        onClick={() => onRemoveHost(host)}
                        label="Remove"
                        title="Remove this host from the group; asks for confirmation."
                      />
                    </>
                  )
                : undefined
            }
            emptyTitle="No hosts."
            emptyHint="Add one so policies that use this group can match it."
          />
        )}
      </div>

      <footer className="mt-auto flex flex-wrap items-center gap-2 border-t border-border px-4 py-2.5 text-[12.5px] text-foreground-secondary">
        <span className="tabular-nums">
          {group.domains.length}{" "}
          {group.domains.length === 1 ? "host" : "hosts"}
        </span>
        {isCorporate ? (
          <span>· allowed, recorded only</span>
        ) : null}
        <Link
          to="/events"
          className="ml-auto font-medium text-link hover:underline"
        >
          View events →
        </Link>
      </footer>

      {canEdit ? (
        <GroupMenu
          group={group}
          policies={policies}
          onDeleteGroup={onDeleteGroup}
        />
      ) : null}
    </article>
  );
}

import { IconTile } from "@/components/ui/icon-tile";

/** The group card's ⋯: delete stays quiet in a corner, not inline. */
function GroupMenu({
  group,
  policies,
  onDeleteGroup,
}: {
  group: DestinationGroup;
  policies: { name: string; enabled: boolean }[];
  onDeleteGroup: () => void;
}) {
  const [open, setOpen] = useState(false);
  const used = policies.filter((p) => p.enabled);
  return (
    <div className="flex justify-end px-2 pb-1">
      <Button
        variant="ghost"
        size="icon-sm"
        aria-label={`Actions for ${group.name}`}
        aria-haspopup="menu"
        aria-expanded={open}
        className="text-muted-foreground"
        onClick={() => setOpen((o) => !o)}
      >
        <MoreHorizontal size={14} aria-hidden="true" />
      </Button>
      {open ? (
        <div
          role="menu"
          aria-label={`Actions for ${group.name}`}
          className="absolute right-2 z-10 mt-1 w-56 rounded-lg border border-border bg-card p-1 shadow-sm"
        >
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              setOpen(false);
              onDeleteGroup();
            }}
            className="w-full rounded-md px-2 py-1.5 text-left text-sm text-tone-danger-fg hover:bg-tone-danger-bg"
          >
            Delete group…
          </button>
        </div>
      ) : null}
    </div>
  );
}

function RowMenuItem({
  label,
  title,
  danger,
  dividerBefore,
  onClick,
}: {
  label: string;
  title?: string;
  danger?: boolean;
  dividerBefore?: boolean;
  onClick: () => void;
}) {
  return (
    <div className={cn(dividerBefore && "border-t border-border pt-1")}>
      <button
        type="button"
        role="menuitem"
        title={title}
        onClick={onClick}
        className={cn(
          "w-full rounded-md px-2 py-1.5 text-left text-sm hover:bg-muted/60",
          danger ? "text-tone-danger-fg" : "text-foreground",
        )}
      >
        {label}
      </button>
    </div>
  );
}

/**
 * The host editor: "Add destination", "Edit host" and "Move to group…" all
 * share the one put — the group's own domains[] rewritten through
 * destinationsApi.put. New groups get an auto-slug; existing lists keep
 * theirs (the field is hidden, matching the pre-revamp form).
 */
function HostFormDialog({
  form,
  groups,
  busy,
  onSaved,
  onCancel,
}: {
  form: NonNullable<HostForm>;
  groups: DestinationGroup[];
  busy: boolean;
  onSaved: (g: DestinationGroupInput) => void;
  onCancel: () => void;
}) {
  const isAdd = form.mode === "add";
  const base = !isAdd ? form.group : undefined;
  const [host, setHost] = useState(isAdd ? "" : (form as { host: string }).host);
  const [target, setTarget] = useState(
    isAdd ? (groups[0]?.slug ?? "") : ((form as { target?: string }).target ?? (groups.find((g) => g.slug !== base?.slug)?.slug ?? "")),
  );
  const [name, setName] = useState(base ? base.name : "");
  const [kind, setKind] = useState(base ? (base.kind ?? "") : "");
  const [account, setAccount] = useState(
    base ? base.account_kind : "mixed",
  );
  const [slug, setSlug] = useState(base ? base.slug : "");
  const effectiveSlug = base ? base.slug : slug || slugFor(name);

  const parsed = parseDomains(host);
  const hostSet = new Set(base?.domains ?? []);
  const preview = (() => {
    if (form.mode === "move") {
      const t = groups.find((g) => g.slug === target);
      if (!t) return [];
      return [...new Set([...t.domains, ...parsed])];
    }
    if (form.mode === "edit") {
      return [...hostSet, ...parsed.filter((p) => !hostSet.has(p))];
    }
    return parsed;
  })();

  const title =
    form.mode === "add"
      ? "Add destination"
      : form.mode === "edit"
        ? `Edit host in ${base?.name}`
        : `Move ${form.host}`;
  const description =
    form.mode === "add"
      ? "Policies that use the group pick it up in the next bundle you publish."
      : form.mode === "edit"
        ? `Rewrites ${base?.name}'s host list; the change lands at the next publish.`
        : "The host leaves its current group and joins the one you pick, at the next publish.";

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (base) {
      onSaved({
        slug: base.slug,
        name: base.name,
        domains: preview,
        kind: base.kind ?? "",
        account_kind: base.account_kind,
      });
    } else {
      onSaved({
        slug: effectiveSlug,
        name: name.trim(),
        domains: preview,
        kind,
        account_kind: account,
      });
    }
  };

  return (
    <HostFormShell title={title} description={description}>
      <form onSubmit={submit} className="flex flex-col gap-4">
        {isAdd ? (
          <>
            <div className="grid gap-2">
              <Label htmlFor="dg-name">Name</Label>
              <Input
                id="dg-name"
                value={name}
                required
                maxLength={80}
                onChange={(e) => setName(e.target.value)}
                placeholder="Personal webmail"
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="dg-slug">Name in policies</Label>
              <Input
                id="dg-slug"
                className="font-mono"
                value={slug}
                placeholder={slugFor(name) || "personal-webmail"}
                pattern="[a-z][a-z0-9_\-]{1,62}"
                title="Lowercase letters, digits, hyphen or underscore, starting with a letter"
                onChange={(e) => setSlug(e.target.value)}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="dg-kind">Kind</Label>
              <select
                id="dg-kind"
                className="h-9 rounded-md border border-input bg-card px-2 text-sm"
                value={kind}
                onChange={(e) => setKind(e.target.value)}
              >
                {DESTINATION_KINDS.map((k) => (
                  <option key={k.value} value={k.value}>
                    {k.label}
                  </option>
                ))}
              </select>
            </div>
            <div className="grid gap-2">
              <Label htmlFor="dg-account">Whose account</Label>
              <Select value={account} onValueChange={(v) => setAccount(v)}>
                <SelectTrigger id="dg-account" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="mixed">Either</SelectItem>
                  <SelectItem value="personal">Personal</SelectItem>
                  <SelectItem value="corporate">The company's</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </>
        ) : null}

        {form.mode === "move" ? (
          <div className="grid gap-2">
            <Label htmlFor="dg-target">Move to group</Label>
            <select
              id="dg-target"
              className="h-9 rounded-md border border-input bg-card px-2 text-sm"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
            >
              {groups
                .filter((g) => g.slug !== base?.slug)
                .map((g) => (
                  <option key={g.slug} value={g.slug}>
                    {g.name}
                  </option>
                ))}
            </select>
          </div>
        ) : null}

        <div className="grid gap-2">
          <Label htmlFor="dg-domains">
            {form.mode === "move" ? "Hosts" : "Host pattern"}
          </Label>
          <Textarea
            id="dg-domains"
            className="font-mono"
            rows={4}
            value={host}
            onChange={(e) => setHost(e.target.value)}
            placeholder={form.mode === "move" ? "one host pattern per line" : "mail.google.com"}
          />
          <p className="tile-note">
            {parsed.length} {parsed.length === 1 ? "host" : "hosts"}. One per
            line or comma separated;{" "}
            <span className="font-mono">*.example.com</span> covers every
            subdomain and example.com itself.
          </p>
        </div>

        <div className="flex items-center justify-end gap-2">
          <Button variant="outline" size="sm" type="button" onClick={onCancel}>
            Cancel
          </Button>
          <Button
            intent="primary"
            size="sm"
            disabled={busy || (isAdd ? !name.trim() || parsed.length === 0 : parsed.length === 0)}
          >
            {busy
              ? "Saving…"
              : form.mode === "add"
                ? "Save group"
                : form.mode === "move"
                  ? "Move host"
                  : "Save host"}
          </Button>
        </div>
      </form>
    </HostFormShell>
  );
}

/** Dialog on desktop, vaul drawer below 768, same form in both. */
function HostFormShell({
  title,
  description,
  children,
}: {
  title: string;
  description: string;
  children: React.ReactNode;
}) {
  const phone = useMediaQuery("(max-width: 767.98px)");
  if (phone) {
    return (
      <Drawer open onOpenChange={(o) => !o && window.history.back()}>
        <DrawerContent
          aria-describedby="dg-description"
          className="max-w-md p-5"
        >
          <DrawerHeader>
            <DrawerTitle>{title}</DrawerTitle>
            <DrawerDescription id="dg-description">{description}</DrawerDescription>
          </DrawerHeader>
          {children}
        </DrawerContent>
      </Drawer>
    );
  }
  return (
    <Dialog open onOpenChange={(o) => !o && window.history.back()}>
      <DialogContent aria-describedby="dg-dialog-description" className="max-w-md p-5">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription id="dg-dialog-description">{description}</DialogDescription>
        </DialogHeader>
        {children}
      </DialogContent>
    </Dialog>
  );
}

function SuggestedLists({
  missing,
  busy,
  onAdd,
}: {
  missing: readonly DestinationGroupInput[];
  busy: boolean;
  onAdd: (s: DestinationGroupInput) => void;
}) {
  return (
    <section className="card" aria-label="Suggested destination groups">
      <h2 className="card-title">Suggested lists</h2>
      <ul className="settings-links">
        {missing.map((s) => (
          <li key={s.slug} className="onboarding-row">
            <span className="onboarding-grow">
              <strong>{s.name}</strong>{" "}
              <span className="muted">{s.domains.join(", ")}</span>
            </span>
            <Button
              intent="approve"
              variant="secondary"
              size="sm"
              disabled={busy}
              onClick={() => onAdd(s)}
            >
              Add
            </Button>
          </li>
        ))}
      </ul>
    </section>
  );
}

/**
 * The rule the pre-revamp page kept: one form, two shapes. A new list gets
 * the slug field (auto from the name until typed); an existing one keeps
 * its slug and the field stays hidden.
 */
function GroupForm({
  initial,
  isNew,
  busy,
  onSave,
  onCancel,
}: {
  initial: DestinationGroupInput;
  isNew: boolean;
  busy: boolean;
  onSave: (g: DestinationGroupInput) => void;
  onCancel: () => void;
}) {
  const [name, setName] = useState(initial.name);
  const [slug, setSlug] = useState(initial.slug);
  const [domains, setDomains] = useState(initial.domains.join("\n"));
  const [kind, setKind] = useState(initial.kind);
  const [account, setAccount] = useState(initial.account_kind);
  const effectiveSlug = isNew ? slug || slugFor(name) : initial.slug;
  const parsed = parseDomains(domains);

  return (
    <Dialog open onOpenChange={(o) => !o && onCancel()}>
      <DialogContent className="max-w-lg p-5">
        <DialogHeader>
          <DialogTitle>{isNew ? "New group" : "Edit group"}</DialogTitle>
          <DialogDescription>
            {isNew
              ? "Creates an empty group; it does nothing until a policy uses it."
              : "Edits the group; policies that name it follow at the next publish."}
          </DialogDescription>
        </DialogHeader>
        <form
          className="flex flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            onSave({
              slug: effectiveSlug,
              name: name.trim(),
              domains: parsed,
              kind,
              account_kind: account,
            });
          }}
        >
          <div className="grid gap-2">
            <Label htmlFor="dg-name">Name</Label>
            <Input
              id="dg-name"
              value={name}
              required
              maxLength={80}
              onChange={(e) => setName(e.target.value)}
              placeholder="Personal webmail"
            />
          </div>
          {isNew ? (
            <div className="grid gap-2">
              <Label htmlFor="dg-slug">Name in policies</Label>
              <Input
                id="dg-slug"
                className="font-mono"
                value={slug}
                placeholder={slugFor(name) || "personal-webmail"}
                pattern="[a-z][a-z0-9_\-]{1,62}"
                title="Lowercase letters, digits, hyphen or underscore, starting with a letter"
                onChange={(e) => setSlug(e.target.value)}
              />
            </div>
          ) : null}
          <div className="grid gap-2">
            <Label htmlFor="dg-domains">Websites</Label>
            <Textarea
              id="dg-domains"
              className="font-mono"
              rows={5}
              value={domains}
              onChange={(e) => setDomains(e.target.value)}
              placeholder={"mail.google.com\n*.dropbox.com"}
            />
            <p className="tile-note">
              One per line. <span className="font-mono">*.example.com</span>{" "}
              covers every subdomain and example.com itself. {parsed.length}{" "}
              {parsed.length === 1 ? "website" : "websites"}.
            </p>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="grid gap-2">
              <Label htmlFor="dg-kind">Kind</Label>
              <select
                id="dg-kind"
                className="h-9 rounded-md border border-input bg-card px-2 text-sm"
                value={kind}
                onChange={(e) => setKind(e.target.value)}
              >
                {DESTINATION_KINDS.map((k) => (
                  <option key={k.value} value={k.value}>
                    {k.label}
                  </option>
                ))}
              </select>
            </div>
            <div className="grid gap-2">
              <Label htmlFor="dg-account">Whose account</Label>
              <Select value={account} onValueChange={(v) => setAccount(v)}>
                <SelectTrigger id="dg-account" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="mixed">Either</SelectItem>
                  <SelectItem value="personal">Personal</SelectItem>
                  <SelectItem value="corporate">The company's</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="flex items-center justify-end gap-2">
            <Button variant="outline" size="sm" type="button" onClick={onCancel}>
              Cancel
            </Button>
            <Button
              intent="primary"
              type="submit"
              disabled={busy || !name.trim() || parsed.length === 0}
            >
              {busy ? "Saving…" : "Save group"}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** "Would my lists catch this address?" */
function UrlTester() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState<DestinationTest | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);

  const run = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(undefined);
    setBusy(true);
    try {
      setResult(await destinationsApi.test(url.trim()));
    } catch (err) {
      setResult(undefined);
      setError(err instanceof Error ? err.message : "Could not test");
    } finally {
      setBusy(false);
    }
  };
  const hits = result?.groups.filter((g) => g.matched) ?? [];

  return (
    <form
      className="card"
      onSubmit={run}
      aria-label="Test an address against your destination groups"
    >
      <h2 className="card-title">Test an address</h2>
      <div className="onboarding-row">
        <Input
          className="onboarding-grow"
          aria-label="Address to test"
          placeholder="https://drive.google.com/drive/my-drive"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
        />
        <InfoTooltip text="Runs the server's host matcher over your lists and names which group each hit came from. Nothing is stored.">
          <Button
            intent="refresh"
            size="sm"
            type="submit"
            disabled={!url.trim() || busy}
          >
            <Scan aria-hidden="true" />
            {busy ? "Testing…" : "Test"}
          </Button>
        </InfoTooltip>
      </div>
      {error ? <Notice>{error}</Notice> : null}
      {result ? (
        <p className="tile-note" role="status">
          <span className="mono">{result.host}</span>{" "}
          {hits.length === 0
            ? "is in none of your lists."
            : `is in ${hits
                .map(
                  (g) =>
                    `${g.name}${g.by_pattern?.length ? ` (by ${g.by_pattern.join(", ")})` : ""}`,
                )
                .join("; ")}.`}
        </p>
      ) : null}
    </form>
  );
}
