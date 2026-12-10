import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { motion } from "motion/react";
import {
  Activity,
  ArrowRightLeft,
  Building2,
  CloudUpload,
  FolderPlus,
  Globe,
  Info,
  ListPlus,
  MoreHorizontal,
  Pencil,
  Plus,
  Scan,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { ApiError, api, type SessionInfo } from "../lib/api";
import { p6Api, type DestinationGroupStat } from "../lib/api-p6";
import {
  DESTINATION_KINDS,
  SUGGESTED_GROUPS,
  collectDestinationGroups,
  destinationsApi,
  existingList,
  groupInput,
  listExistsMessage,
  moveHost,
  parseHostList,
  slugFor,
  type DestinationGroup,
  type DestinationGroupInput,
  type DestinationTest,
} from "../lib/destinations";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { IconTile, type IconTileTone } from "@/components/ui/icon-tile";
import { StatusChip } from "@/components/ui/status-chip";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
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
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";
import {
  FieldLabel,
  FieldNote,
  SectionCard,
  SectionHead,
} from "./protectParts";

/**
 * Destinations: named lists of websites and services ("GenAI services",
 * "Personal webmail") that many policies name instead of each repeating ten
 * domains. A list is expanded into every policy that names it at the next
 * publish, so maintaining it here keeps every rule current. The URL tester
 * answers "would my lists catch this address?" with the same host matcher
 * the endpoint runs.
 *
 * Laid out as the destinations mockup: one card per list with its websites
 * in a flush table (Host · Matched by · Events · 7 d · ⋯). Events per host
 * and per list, and the risky-events stat, come from the server
 * (GET /api/v1/destination-groups/stats), which matches each event's host
 * with the endpoint's own matcher; "Matched by" is the host match every
 * list entry uses today. The "used by" badges read the
 * policies' own documents (the export), the same walk the server does
 * before it refuses a delete.
 */

/** "Whose account" as the form names it. */
const ACCOUNT_LABEL: Record<DestinationGroup["account_kind"], string> = {
  mixed: "Either account",
  personal: "Personal accounts",
  corporate: "The company's accounts",
};

const ACCOUNT_TILE: Record<DestinationGroup["account_kind"], IconTileTone> = {
  mixed: "sky",
  personal: "orange",
  corporate: "emerald",
};

const NO_EVENTS_HINT =
  "Events per destination could not be loaded, so no count is shown.";

const RISKY_HINT =
  "Sensitive data sent in the last 7 days to a host in a list that is not marked as the company's accounts. Moves to the company's own lists are counted apart.";

/** The meter colour of a list's hosts, by whose account it holds. */
const METER_COLOR: Record<DestinationGroup["account_kind"], string> = {
  personal: "var(--chart-4)",
  mixed: "var(--chart-2)",
  corporate: "var(--tone-success-dot)",
};

/** A policy that names a list, for the badges and the confirms. */
interface PolicyRef {
  name: string;
  enabled: boolean;
}

/** Which policies name each list, from the policies' own documents
 *  (`document.match`, as the server's delete guard reads it). */
function usageBySlug(policies: unknown[]): Record<string, PolicyRef[]> {
  const out: Record<string, PolicyRef[]> = {};
  for (const raw of policies) {
    if (!raw || typeof raw !== "object") continue;
    const p = raw as { name?: unknown; enabled?: unknown; document?: unknown };
    if (typeof p.name !== "string") continue;
    const match =
      p.document && typeof p.document === "object"
        ? (p.document as { match?: unknown }).match
        : undefined;
    for (const slug of collectDestinationGroups(match))
      (out[slug] ??= []).push({ name: p.name, enabled: p.enabled === true });
  }
  return out;
}

const inputOf = groupInput;

const NEW_LIST: DestinationGroupInput = {
  slug: "",
  name: "",
  domains: [],
  kind: "",
  account_kind: "mixed",
};

type Confirm =
  | { kind: "delete"; group: DestinationGroup }
  | { kind: "remove-host"; group: DestinationGroup; host: string };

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
  // Read-only: which policies name each list. A failure only hides the
  // badges and that stat; it never blocks the page.
  const exported = useAsync(() => api.exportPolicies(), [], {
    onUnauthenticated,
  });
  // Events per list and host in the last 7 days; a failure only leaves the
  // counts out.
  const statsReq = useAsync(() => p6Api.destinationStats("7d"), [], {
    onUnauthenticated,
  });
  const stats = {
    ...statsReq,
    data: Array.isArray(statsReq.data?.groups) ? statsReq.data : undefined,
  };
  const [editing, setEditing] = useState<DestinationGroupInput | undefined>();
  // The "Add destination" dialog, with the list it opened on.
  const [adding, setAdding] = useState<{ slug: string } | undefined>();
  const [confirm, setConfirm] = useState<Confirm | undefined>();
  // The host being moved to another list, and from which.
  const [moving, setMoving] = useState<
    { group: DestinationGroup; host: string } | undefined
  >();
  const [error, setError] = useState<string | undefined>();
  // A refused create names the list that already has the name, so the
  // notice can offer to open it instead.
  const [existing, setExisting] = useState<DestinationGroup | undefined>();
  const [note, setNote] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const canEdit = session.role === "owner" || session.role === "admin";
  const stagger = useStaggerContainer();

  const usage = useMemo(
    () =>
      exported.data ? usageBySlug(exported.data.policies ?? []) : undefined,
    [exported.data],
  );

  /** Saves a list: a new one (no expected_updated_at) is created and never
   *  replaces a list that has its name or slug; a saved one is replaced only
   *  if nobody changed it since it was read. True when it saved. */
  const save = async (g: DestinationGroupInput): Promise<boolean> => {
    setError(undefined);
    setExisting(undefined);
    setNote(undefined);
    const isNew = g.expected_updated_at === undefined;
    if (isNew) {
      const clash = existingList(groups.data ?? [], g.name, g.slug);
      if (clash) {
        setError(listExistsMessage(clash.name));
        setExisting(clash);
        return false;
      }
    }
    setBusy(true);
    try {
      if (isNew) await destinationsApi.create(g);
      else await destinationsApi.update(g);
      setEditing(undefined);
      setAdding(undefined);
      setNote(
        isNew
          ? `Added "${g.name}". It does nothing until a policy names it.`
          : `Saved "${g.name}". Policies that name it pick up the change at the next publish.`,
      );
      groups.reload();
      return true;
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const body = err.body as
          | { existing?: DestinationGroup; current?: DestinationGroup }
          | undefined;
        if (err.code === "destination_group_stale") {
          // Someone else saved the list after it was read: nothing was
          // written, the form's copy is stale, so it closes and the list
          // reloads for the change to be made again.
          setEditing(undefined);
          setAdding(undefined);
          groups.reload();
        } else if (body?.existing) setExisting(body.existing);
      }
      setError(err instanceof Error ? err.message : "Could not save");
      return false;
    } finally {
      setBusy(false);
    }
  };

  /** "Open it instead": closes the new-list form and opens the saved list. */
  const openExisting = (g: DestinationGroup) => {
    setError(undefined);
    setExisting(undefined);
    setAdding(undefined);
    setEditing(inputOf(g));
  };

  /** Moves a host: added to the new list first, then taken out of the old
   *  one (lib/destinations moveHost); either failure is said as it is. */
  const move = async (from: DestinationGroup, toSlug: string, host: string) => {
    const to = (groups.data ?? []).find((g) => g.slug === toSlug);
    if (!to) return;
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      await moveHost(from, to, host);
      setMoving(undefined);
      setNote(
        `Moved ${host} from "${from.name}" to "${to.name}". Policies that name either list pick up the change at the next publish.`,
      );
    } catch (err) {
      setMoving(undefined);
      setExisting(undefined);
      setError(err instanceof Error ? err.message : "Could not move the host");
    } finally {
      setBusy(false);
      groups.reload();
    }
  };

  const remove = async (g: DestinationGroup) => {
    setError(undefined);
    try {
      await destinationsApi.remove(g.slug);
      setNote(`Deleted "${g.name}".`);
      groups.reload();
    } catch (err) {
      // The server refuses while an enabled policy still names the group.
      setError(err instanceof Error ? err.message : "Could not delete");
    }
  };

  const loading = groups.loading && !groups.data;
  const list = groups.data ?? [];
  // A suggestion whose slug or name a saved list already has is not
  // offered: adding it would be refused rather than overwrite that list.
  const missing = SUGGESTED_GROUPS.filter(
    (s) => !existingList(list, s.name, s.slug),
  );
  const hosts = list.reduce((n, g) => n + g.domains.length, 0);

  let policiesUsing: number | undefined;
  if (usage) {
    const slugs = new Set(list.map((g) => g.slug));
    const names = new Set<string>();
    for (const [slug, refs] of Object.entries(usage))
      if (slugs.has(slug)) for (const r of refs) names.add(r.name);
    policiesUsing = names.size;
  }

  const cells: StatCell[] = [
    {
      key: "lists",
      icon: <Globe aria-hidden="true" />,
      tileTone: "sky",
      value: list.length,
      label: list.length === 1 ? "destination list" : "destination lists",
    },
    {
      key: "hosts",
      icon: <Globe aria-hidden="true" />,
      tileTone: "indigo",
      value: hosts,
      label: hosts === 1 ? "host" : "hosts",
      hint: "Each line of a list counts once; a *.example.com line covers every subdomain and example.com itself.",
    },
    policiesUsing === undefined
      ? {
          key: "policies",
          icon: <ShieldCheck aria-hidden="true" />,
          tileTone: "emerald",
          valueLabel: "—",
          label: "policies use them",
          hint: "The policies could not be read, so who names these lists is not shown.",
        }
      : {
          key: "policies",
          icon: <ShieldCheck aria-hidden="true" />,
          tileTone: "emerald",
          value: policiesUsing,
          label: policiesUsing === 1 ? "policy uses them" : "policies use them",
          hint: "Policies, on or off, whose conditions name at least one of these lists.",
        },
    stats.data
      ? {
          key: "events",
          icon: <Activity aria-hidden="true" />,
          tileTone: "warn",
          value: stats.data.risky_events,
          label: "risky events · 7 d",
          hint: RISKY_HINT,
        }
      : {
          key: "events",
          icon: <Activity aria-hidden="true" />,
          tileTone: "warn",
          valueLabel: "—",
          label: "risky events · 7 d",
          hint: stats.error ? NO_EVENTS_HINT : RISKY_HINT,
        },
  ];

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Destinations"
          description="Named lists of websites and services. Policies refer to a list, so a host added here applies to every policy that names it at the next publish."
          actions={
            canEdit ? (
              <>
                <InfoTooltip text="Opens a form for a new list of websites. It does nothing until a policy names it.">
                  <Button intent="approve" onClick={() => setEditing(NEW_LIST)}>
                    <FolderPlus aria-hidden="true" />
                    New list
                  </Button>
                </InfoTooltip>
                <InfoTooltip
                  text={
                    list.length === 0
                      ? "Create a list first; a website is always added to a list."
                      : "Adds websites to a list. Policies that name the list pick them up at the next publish."
                  }
                >
                  <span
                    className="inline-flex"
                    tabIndex={list.length === 0 ? 0 : undefined}
                  >
                    <Button
                      disabled={list.length === 0}
                      onClick={() => setAdding({ slug: list[0]?.slug ?? "" })}
                    >
                      <Plus aria-hidden="true" />
                      Add destination
                    </Button>
                  </span>
                </InfoTooltip>
              </>
            ) : null
          }
        />
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        <StatBand cells={cells} loading={loading} />
      </motion.div>

      {error && !editing && !adding ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice>
            {error}
            {existing ? (
              <>
                {" "}
                <ExistingListLink group={existing} onOpen={openExisting} />
              </>
            ) : null}
          </Notice>
        </motion.div>
      ) : null}
      {note ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice tone="success">{note}</Notice>
        </motion.div>
      ) : null}
      {groups.error && groups.data ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice>{groups.error}</Notice>
        </motion.div>
      ) : null}

      <motion.div variants={StaggerChildVariants}>
        {loading ? (
          <div className="grid gap-4 min-[1440px]:grid-cols-2">
            <BlockSkeleton label="Loading destinations" rows={4} size="lg" />
            <BlockSkeleton rows={4} size="lg" />
          </div>
        ) : groups.error && !groups.data ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <ErrorState
              what="destinations"
              onRetry={groups.reload}
              hint={groups.error}
            />
          </div>
        ) : list.length === 0 ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <EmptyState
              title="No lists yet."
              hint={
                <>
                  Start from a suggestion below, or create your own with{" "}
                  <strong>New list</strong>; then name it in a policy's "Where"
                  step on the{" "}
                  <Link
                    to="/policies"
                    className="text-link underline-offset-4 hover:underline"
                  >
                    Policies
                  </Link>{" "}
                  page. Add destination turns on once a list exists, since every
                  website belongs to a list.
                </>
              }
              action={
                canEdit ? (
                  <Button
                    intent="approve"
                    size="sm"
                    onClick={() => setEditing(NEW_LIST)}
                  >
                    <FolderPlus aria-hidden="true" />
                    New list
                  </Button>
                ) : undefined
              }
            />
          </div>
        ) : (
          <div className="grid items-stretch gap-4 min-[1440px]:grid-cols-2">
            {[...list]
              .sort(
                (a, b) =>
                  Number(a.account_kind === "corporate") -
                  Number(b.account_kind === "corporate"),
              )
              .map((g) => (
                <GroupCard
                  key={g.slug}
                  group={g}
                  canEdit={canEdit}
                  busy={busy}
                  policies={usage ? (usage[g.slug] ?? []) : undefined}
                  stats={
                    stats.data
                      ? (stats.data.groups.find((x) => x.slug === g.slug) ?? {
                          slug: g.slug,
                          account_kind: g.account_kind,
                          events: 0,
                          hosts: [],
                        })
                      : undefined
                  }
                  onAdd={() => setAdding({ slug: g.slug })}
                  onEdit={() => setEditing(inputOf(g))}
                  onDelete={() => setConfirm({ kind: "delete", group: g })}
                  onRemoveHost={(host) =>
                    setConfirm({ kind: "remove-host", group: g, host })
                  }
                  onMoveHost={
                    list.length > 1
                      ? (host) => setMoving({ group: g, host })
                      : undefined
                  }
                />
              ))}
          </div>
        )}
      </motion.div>

      <motion.div
        variants={StaggerChildVariants}
        className="flex flex-col gap-2.5"
      >
        <SectionHead
          title="Test an address"
          description="Which of your lists would catch an address, by the same host matching devices use."
        />
        <UrlTester />
      </motion.div>

      {canEdit && missing.length > 0 ? (
        <motion.div
          variants={StaggerChildVariants}
          className="flex flex-col gap-2.5"
        >
          <SectionHead
            title="Suggested lists"
            description="Starter lists, each one click to add. You can edit a list after adding it."
          />
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <ul className="m-0 list-none divide-y divide-border/60 p-0">
              {missing.map((s) => (
                <li
                  key={s.slug}
                  className="flex min-h-[54px] flex-wrap items-center justify-between gap-3 px-4 py-2.5"
                >
                  <span className="min-w-0 flex-1">
                    <strong className="font-semibold text-foreground">
                      {s.name}
                    </strong>{" "}
                    <span className="font-mono text-[12.5px] text-foreground-secondary">
                      {s.domains.join(", ")}
                    </span>
                  </span>
                  <Button
                    intent="approve"
                    size="sm"
                    disabled={busy}
                    onClick={() => void save(s)}
                    aria-label={`Add ${s.name}`}
                  >
                    <ListPlus aria-hidden="true" />
                    Add
                  </Button>
                </li>
              ))}
            </ul>
          </div>
        </motion.div>
      ) : null}

      <Dialog
        open={!!editing}
        onOpenChange={(open) => {
          if (!open) {
            setEditing(undefined);
            setError(undefined);
            setExisting(undefined);
          }
        }}
      >
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-xl">
          {editing ? (
            <GroupForm
              key={editing.slug || "new"}
              initial={editing}
              isNew={editing.expected_updated_at === undefined}
              groups={list}
              error={error}
              existing={existing}
              onOpenExisting={openExisting}
              busy={busy}
              onSave={(g) => void save(g)}
              onCancel={() => setEditing(undefined)}
            />
          ) : null}
        </DialogContent>
      </Dialog>

      <Dialog
        open={!!adding}
        onOpenChange={(open) => {
          if (!open) {
            setAdding(undefined);
            setError(undefined);
          }
        }}
      >
        <DialogContent className="sm:max-w-lg">
          {adding ? (
            <AddHostForm
              groups={list}
              initialSlug={adding.slug}
              error={error}
              busy={busy}
              onSave={(g) => void save(g)}
              onCancel={() => setAdding(undefined)}
            />
          ) : null}
        </DialogContent>
      </Dialog>

      <Dialog
        open={!!moving}
        onOpenChange={(open) => {
          if (!open) setMoving(undefined);
        }}
      >
        <DialogContent className="sm:max-w-lg">
          {moving ? (
            <MoveHostForm
              host={moving.host}
              from={moving.group}
              targets={list.filter((g) => g.slug !== moving.group.slug)}
              busy={busy}
              onMove={(toSlug) => void move(moving.group, toSlug, moving.host)}
              onCancel={() => setMoving(undefined)}
            />
          ) : null}
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={!!confirm}
        onOpenChange={(open) => {
          if (!open) setConfirm(undefined);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {confirm?.kind === "remove-host"
                ? `Remove ${confirm.host} from ${confirm.group.name}?`
                : `Delete “${confirm?.group.name}”?`}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {confirm
                ? confirm.kind === "delete"
                  ? deleteText(usage?.[confirm.group.slug])
                  : removeHostText(usage?.[confirm.group.slug], confirm.host)
                : null}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                const c = confirm;
                setConfirm(undefined);
                if (!c) return;
                if (c.kind === "delete") void remove(c.group);
                else if (c.group.domains.length > 1)
                  void save({
                    ...inputOf(c.group),
                    domains: c.group.domains.filter((d) => d !== c.host),
                  });
              }}
            >
              <Trash2 aria-hidden="true" />
              {confirm?.kind === "remove-host"
                ? "Remove"
                : `Delete ${confirm?.group.name ?? ""}`}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </motion.div>
  );
}

/** The delete confirm's body: what the server will do, the naming
 *  policies included when the page could read them. */
function deleteText(refs: PolicyRef[] | undefined): string {
  const enabled = (refs ?? []).filter((r) => r.enabled).map((r) => r.name);
  if (enabled.length > 0)
    return `Enabled policies name it: ${enabled.join(", ")}. Nothing is deleted while one of them does, and you are told which.`;
  return "Policies stop matching its websites from the next publish. If an enabled policy still names it, nothing is deleted and you are told which.";
}

function removeHostText(refs: PolicyRef[] | undefined, host: string): string {
  if (refs === undefined)
    return `Policies that name this list stop matching ${host} after the next publish; the list's other websites stay as they are.`;
  if (refs.length === 0)
    return "No policy names this list, so nothing changes on devices.";
  const enabled = refs.filter((r) => r.enabled).length;
  const who =
    refs.length === 1
      ? "1 policy names this list"
      : `${refs.length} policies name this list`;
  const live = enabled > 0 ? ` (${enabled} enabled)` : "";
  return `${who}${live}; from the next publish ${refs.length === 1 ? "it stops" : "they stop"} matching ${host}, and the list's other websites stay as they are.`;
}

/** One list: header (tile, name, account, badge, Add, ⋯), its hosts in a
 *  flush table, and a footer. */
function GroupCard({
  group: g,
  canEdit,
  busy,
  policies,
  stats,
  onAdd,
  onEdit,
  onDelete,
  onRemoveHost,
  onMoveHost,
}: {
  group: DestinationGroup;
  /** Events in the last 7 days; undefined while not loaded. */
  stats?: DestinationGroupStat;
  canEdit: boolean;
  busy: boolean;
  /** undefined while the policies could not be read: no badge. */
  policies: PolicyRef[] | undefined;
  onAdd: () => void;
  onEdit: () => void;
  onDelete: () => void;
  onRemoveHost: (host: string) => void;
  /** Absent while there is no other list to move a host to. */
  onMoveHost?: (host: string) => void;
}) {
  const kind = g.kind
    ? (DESTINATION_KINDS.find((k) => k.value === g.kind)?.label ?? g.kind)
    : undefined;
  const Icon =
    g.account_kind === "corporate"
      ? Building2
      : g.account_kind === "personal"
        ? CloudUpload
        : Globe;
  const count = policies?.length ?? 0;
  const hostEvents = (d: string) =>
    stats?.hosts.find((h) => h.pattern === d)?.events ?? 0;
  const maxHost = Math.max(1, ...g.domains.map(hostEvents));
  return (
    <section
      aria-label={g.name}
      className={
        "flex min-w-0 flex-col overflow-hidden rounded-lg border bg-card text-sm shadow-sm " +
        (g.account_kind === "corporate"
          ? "border-[color-mix(in_srgb,var(--tone-success-dot)_35%,var(--border))]"
          : "border-border")
      }
    >
      <div className="flex flex-wrap items-start gap-3 p-4 md:flex-nowrap">
        <IconTile tone={ACCOUNT_TILE[g.account_kind]}>
          <Icon aria-hidden="true" />
        </IconTile>
        <div className="min-w-0 flex-1">
          <h3 className="flex flex-wrap items-center gap-2 text-[15px] leading-normal font-semibold text-foreground">
            {g.name}
            {g.account_kind !== "mixed" ? (
              <StatusChip
                tone={g.account_kind === "corporate" ? "success" : "warning"}
              >
                {ACCOUNT_LABEL[g.account_kind]}
              </StatusChip>
            ) : null}
          </h3>
          <div className="mt-[3px] text-[12.5px] leading-normal text-muted-foreground">
            <span className="font-mono">{g.slug}</span>
            {kind ? <> · {kind}</> : null}
            {g.account_kind === "mixed" ? <> · {ACCOUNT_LABEL.mixed}</> : null}
          </div>
        </div>
        <div className="flex w-full flex-none items-center gap-1.5 md:ml-auto md:w-auto">
          {policies ? (
            <InfoTooltip
              text={
                count === 0
                  ? "No policy's conditions name this list."
                  : `Used by: ${policies
                      .map((p) => (p.enabled ? p.name : `${p.name} (off)`))
                      .join(", ")}.`
              }
            >
              <Link
                to="/policies"
                className="inline-flex h-[22px] items-center gap-1.5 rounded-[7px] border border-border px-2 text-xs font-medium whitespace-nowrap text-foreground-secondary no-underline hover:underline focus-visible:outline-2 focus-visible:outline-ring [&>svg]:size-3.5"
              >
                <ShieldCheck aria-hidden="true" />
                {count === 1 ? "1 policy" : `${count} policies`}
              </Link>
            </InfoTooltip>
          ) : null}
          {canEdit ? (
            <>
              <InfoTooltip
                text={`Adds websites to ${g.name}. Policies that name it pick them up at the next publish.`}
              >
                <Button
                  intent="approve"
                  size="sm"
                  className="h-[30px] text-[13px]"
                  disabled={busy}
                  onClick={onAdd}
                  aria-label={`Add a website to ${g.name}`}
                >
                  <Plus aria-hidden="true" />
                  Add
                </Button>
              </InfoTooltip>
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    disabled={busy}
                    aria-label={`Actions for ${g.name}`}
                    className="text-foreground-secondary"
                  >
                    <MoreHorizontal aria-hidden="true" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-48">
                  <DropdownMenuItem onSelect={onEdit}>
                    <Pencil aria-hidden="true" />
                    Edit list…
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem variant="destructive" onSelect={onDelete}>
                    <Trash2 aria-hidden="true" />
                    Delete list…
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </>
          ) : null}
        </div>
      </div>

      {g.domains.length === 0 ? (
        <p className="border-t border-border px-4 py-4 text-[13px] text-foreground-secondary">
          No hosts. Add one so policies that name this list can match it.
        </p>
      ) : (
        <div className="max-w-full overflow-x-auto">
          <table className="w-full border-collapse text-sm">
            <caption className="sr-only">Hosts in {g.name}</caption>
            <thead>
              <tr className="bg-head">
                <th
                  scope="col"
                  className="h-[38px] px-4 py-0 text-left text-xs font-medium whitespace-nowrap text-muted-foreground"
                >
                  Host
                </th>
                <th
                  scope="col"
                  className="hidden h-[38px] px-4 py-0 text-left text-xs font-medium whitespace-nowrap text-muted-foreground sm:table-cell"
                >
                  Matched by
                </th>
                <th
                  scope="col"
                  className="h-[38px] px-4 py-0 text-right text-xs font-medium whitespace-nowrap text-muted-foreground"
                >
                  Events · 7 d
                </th>
                {canEdit ? (
                  <th scope="col" className="w-11 py-0">
                    <span className="sr-only">Actions</span>
                  </th>
                ) : null}
              </tr>
            </thead>
            <tbody>
              {g.domains.map((d) => {
                const wildcard = d.startsWith("*.");
                return (
                  <tr
                    key={d}
                    className="h-12 border-t border-border/60 transition-colors hover:bg-muted/50"
                  >
                    <td className="px-4 py-0">
                      <div className="flex min-w-0 items-center gap-2.5">
                        <Globe
                          size={17}
                          aria-hidden="true"
                          className="flex-none text-foreground-secondary"
                        />
                        <div className="min-w-0">
                          <span className="font-mono text-[12.5px] whitespace-nowrap text-foreground">
                            {d}
                          </span>
                          {wildcard ? (
                            <span className="block text-xs text-foreground-secondary">
                              {d.slice(2)} and every subdomain
                            </span>
                          ) : null}
                        </div>
                      </div>
                    </td>
                    <td className="hidden px-4 py-0 sm:table-cell">
                      <InfoTooltip
                        text={
                          wildcard
                            ? `Matches ${d.slice(2)} and every subdomain of it, whoever is signed in.`
                            : "Matches this host exactly, whoever is signed in."
                        }
                      >
                        <span tabIndex={0}>
                          <StatusChip tone="neutral" variant="tint">
                            {wildcard ? "Domain + subdomains" : "Domain"}
                            <Info
                              aria-hidden="true"
                              className="text-foreground-secondary"
                            />
                          </StatusChip>
                        </span>
                      </InfoTooltip>
                    </td>
                    <td className="px-4 py-0 text-right">
                      {stats ? (
                        <HostEvents
                          host={d}
                          events={hostEvents(d)}
                          max={maxHost}
                          color={METER_COLOR[g.account_kind]}
                        />
                      ) : (
                        <InfoTooltip text={NO_EVENTS_HINT}>
                          <span
                            tabIndex={0}
                            className="font-semibold text-foreground-secondary tabular-nums"
                            aria-label="Not loaded"
                          >
                            —
                          </span>
                        </InfoTooltip>
                      )}
                    </td>
                    {canEdit ? (
                      <td className="w-11 py-0 pr-2 text-right">
                        <DropdownMenu>
                          <InfoTooltip
                            text={
                              onMoveHost
                                ? "Edit this list, move this host to another list, or remove it."
                                : "Edit this list, or remove this host from it."
                            }
                          >
                            <DropdownMenuTrigger asChild>
                              <Button
                                variant="ghost"
                                size="icon-sm"
                                disabled={busy}
                                aria-label={`Actions for ${d}`}
                                className="h-[30px] w-[31px] text-muted-foreground"
                              >
                                <MoreHorizontal aria-hidden="true" />
                              </Button>
                            </DropdownMenuTrigger>
                          </InfoTooltip>
                          <DropdownMenuContent align="end" className="w-48">
                            <DropdownMenuItem onSelect={onEdit}>
                              <Pencil aria-hidden="true" />
                              Edit list…
                            </DropdownMenuItem>
                            {onMoveHost ? (
                              <DropdownMenuItem
                                disabled={g.domains.length <= 1}
                                title={
                                  g.domains.length <= 1
                                    ? "A list needs at least one website, so its last one cannot leave it."
                                    : "Adds this host to another list, then takes it out of this one."
                                }
                                onSelect={() => onMoveHost(d)}
                              >
                                <ArrowRightLeft aria-hidden="true" />
                                Move to another list…
                              </DropdownMenuItem>
                            ) : null}
                            <DropdownMenuSeparator />
                            {/* A list keeps at least one website, as the
                                list form always required: the last one
                                goes with the list (Delete), never alone. */}
                            <DropdownMenuItem
                              variant="destructive"
                              disabled={g.domains.length <= 1}
                              title={
                                g.domains.length <= 1
                                  ? "A list needs at least one website; delete the list instead."
                                  : undefined
                              }
                              onSelect={() => onRemoveHost(d)}
                            >
                              <Trash2 aria-hidden="true" />
                              {g.domains.length <= 1
                                ? "Last website"
                                : "Remove…"}
                            </DropdownMenuItem>
                          </DropdownMenuContent>
                        </DropdownMenu>
                      </td>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <div className="mt-auto flex flex-wrap items-center justify-between gap-2 border-t border-border px-3 py-2.5 text-[13px] leading-normal text-muted-foreground">
        <span>
          {g.domains.length} {g.domains.length === 1 ? "host" : "hosts"}
          {stats
            ? ` · ${stats.events} ${stats.events === 1 ? "event" : "events"} in 7 days`
            : ""}
        </span>
        <span title={absoluteTime(g.updated_at)}>
          Updated {relativeTime(g.updated_at)}
        </span>
      </div>
    </section>
  );
}

/** A host's events in 7 days: a meter scaled to the list's busiest host
 *  and the count. An exact host links to Events filtered to it. */
function HostEvents({
  host,
  events,
  max,
  color,
}: {
  host: string;
  events: number;
  max: number;
  color: string;
}) {
  if (events === 0)
    return (
      <span className="font-semibold text-muted-foreground tabular-nums">
        0
      </span>
    );
  const count = (
    <span className="font-semibold text-foreground tabular-nums">{events}</span>
  );
  return (
    <span className="inline-flex items-center justify-end gap-2.5">
      <span
        aria-hidden="true"
        className="block h-[5px] w-12 overflow-hidden rounded-full bg-muted"
      >
        <span
          className="block h-full rounded-full"
          style={{
            width: `${Math.max(8, Math.round((events / max) * 100))}%`,
            background: color,
          }}
        />
      </span>
      {host.startsWith("*.") ? (
        <InfoTooltip
          text={`Sensitive events in the last 7 days to ${host.slice(2)} or any of its subdomains.`}
        >
          <span tabIndex={0}>{count}</span>
        </InfoTooltip>
      ) : (
        <InfoTooltip
          text={`Sensitive events in the last 7 days to ${host}. Opens Events for this host.`}
        >
          <Link
            to={`/events?to=${encodeURIComponent(host)}&range=7d`}
            className="underline-offset-4 hover:underline"
          >
            {count}
          </Link>
        </InfoTooltip>
      )}
    </span>
  );
}

/** Where a host goes: the other lists, one select, and the order the move
 *  runs in said up front. */
function MoveHostForm({
  host,
  from,
  targets,
  busy,
  onMove,
  onCancel,
}: {
  host: string;
  from: DestinationGroup;
  targets: DestinationGroup[];
  busy: boolean;
  onMove: (toSlug: string) => void;
  onCancel: () => void;
}) {
  const [to, setTo] = useState(targets[0]?.slug ?? "");
  const target = targets.find((g) => g.slug === to);
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (to) onMove(to);
      }}
      className="grid gap-4"
    >
      <DialogHeader>
        <DialogTitle>Move {host}</DialogTitle>
        <DialogDescription>
          From “{from.name}” to another list. It is added there first and taken
          out of “{from.name}” only once that has saved, so it is never in
          neither. Policies that name either list pick up the change at the next
          publish.
        </DialogDescription>
      </DialogHeader>
      <div>
        <FieldLabel htmlFor="move-host-to">Move to</FieldLabel>
        <Select value={to} onValueChange={setTo}>
          <SelectTrigger id="move-host-to" className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {targets.map((g) => (
              <SelectItem key={g.slug} value={g.slug}>
                {g.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {target?.domains.includes(host) ? (
          <FieldNote>
            “{target.name}” already has {host}, so the move only takes it out of
            “{from.name}”.
          </FieldNote>
        ) : null}
      </div>
      <DialogFooter>
        <Button
          type="button"
          variant="ghost"
          onClick={onCancel}
          disabled={busy}
        >
          Cancel
        </Button>
        <Button type="submit" disabled={busy || !to}>
          <ArrowRightLeft aria-hidden="true" />
          {busy ? "Moving…" : "Move host"}
        </Button>
      </DialogFooter>
    </form>
  );
}

/** "Open it instead": the saved list a refused name belongs to. */
function ExistingListLink({
  group,
  onOpen,
}: {
  group: DestinationGroup;
  onOpen: (g: DestinationGroup) => void;
}) {
  return (
    <button
      type="button"
      className="font-medium text-link underline underline-offset-4"
      onClick={() => onOpen(group)}
    >
      Open {group.name}
    </button>
  );
}

/** The hosts a form will refuse, each with the reason, under the field. */
function InvalidHosts({
  invalid,
}: {
  invalid: { entry: string; reason: string }[];
}) {
  if (invalid.length === 0) return null;
  return (
    <ul
      role="alert"
      className="m-0 mt-1.5 flex list-none flex-col gap-0.5 p-0 text-[12.5px] text-destructive"
    >
      {invalid.slice(0, 5).map((x) => (
        <li key={x.entry}>{x.reason}</li>
      ))}
      {invalid.length > 5 ? (
        <li>and {invalid.length - 5} more entries that are not hosts.</li>
      ) : null}
    </ul>
  );
}

function GroupForm({
  initial,
  isNew,
  groups,
  error,
  existing,
  onOpenExisting,
  busy,
  onSave,
  onCancel,
}: {
  initial: DestinationGroupInput;
  isNew: boolean;
  groups: DestinationGroup[];
  error?: string;
  existing?: DestinationGroup;
  onOpenExisting: (g: DestinationGroup) => void;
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
  const { hosts: parsed, invalid } = parseHostList(domains);
  // A new list may not take a saved list's slug or name, and an edit may
  // not rename onto another list's name: the server refuses both with a
  // 409, so the form says it first and offers the saved list instead.
  const clash = isNew
    ? existingList(groups, name, effectiveSlug)
    : existingList(
        groups.filter((g) => g.slug !== initial.slug),
        name,
        "",
      );

  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(e) => {
        e.preventDefault();
        if (clash || invalid.length > 0) return;
        onSave({
          slug: effectiveSlug,
          name: name.trim(),
          domains: parsed,
          kind,
          account_kind: account,
          expected_updated_at: initial.expected_updated_at,
        });
      }}
    >
      <DialogHeader>
        <DialogTitle>{isNew ? "New list" : `Edit ${initial.name}`}</DialogTitle>
        <DialogDescription>
          Policies that name this list pick up a change at the next publish.
        </DialogDescription>
      </DialogHeader>
      {error && !clash ? (
        <Notice>
          {error}
          {existing ? (
            <>
              {" "}
              <ExistingListLink group={existing} onOpen={onOpenExisting} />
            </>
          ) : null}
        </Notice>
      ) : null}
      <div>
        <FieldLabel htmlFor="dg-name">Name</FieldLabel>
        <Input
          id="dg-name"
          value={name}
          required
          maxLength={80}
          onChange={(e) => setName(e.target.value)}
          placeholder="Personal webmail"
          aria-invalid={clash ? true : undefined}
          aria-describedby={clash ? "dg-name-clash" : undefined}
        />
        {clash ? (
          <p
            id="dg-name-clash"
            role="alert"
            className="mt-1.5 text-[12.5px] text-destructive"
          >
            {listExistsMessage(clash.name)}{" "}
            <ExistingListLink group={clash} onOpen={onOpenExisting} />
          </p>
        ) : null}
      </div>
      {isNew ? (
        <div>
          <FieldLabel htmlFor="dg-slug">Name in policies</FieldLabel>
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
      <div>
        <FieldLabel htmlFor="dg-domains">Websites</FieldLabel>
        <Textarea
          id="dg-domains"
          className="font-mono"
          rows={5}
          value={domains}
          onChange={(e) => setDomains(e.target.value)}
          placeholder={"mail.google.com\n*.dropbox.com"}
          aria-invalid={invalid.length > 0 ? true : undefined}
        />
        <FieldNote>
          One per line. <span className="font-mono">*.example.com</span> covers
          every subdomain and example.com itself; an IP address is matched
          exactly. {parsed.length}{" "}
          {parsed.length === 1 ? "website" : "websites"}.
        </FieldNote>
        <InvalidHosts invalid={invalid} />
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <FieldLabel htmlFor="dg-kind">Kind</FieldLabel>
          <Select value={kind} onValueChange={setKind}>
            <SelectTrigger id="dg-kind" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {DESTINATION_KINDS.map((k) => (
                <SelectItem key={k.value} value={k.value}>
                  {k.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div>
          <FieldLabel htmlFor="dg-account">Whose account</FieldLabel>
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
      <DialogFooter>
        <Button
          type="button"
          variant="outline"
          intent="neutral"
          onClick={onCancel}
        >
          Cancel
        </Button>
        <Button
          type="submit"
          disabled={
            busy ||
            !name.trim() ||
            parsed.length === 0 ||
            invalid.length > 0 ||
            !!clash
          }
        >
          {busy ? "Saving…" : "Save list"}
        </Button>
      </DialogFooter>
    </form>
  );
}

/** "Add destination": hosts appended to one list, saved as the whole list
 *  through the same PUT the list form uses. */
function AddHostForm({
  groups,
  initialSlug,
  error,
  busy,
  onSave,
  onCancel,
}: {
  groups: DestinationGroup[];
  initialSlug: string;
  error?: string;
  busy: boolean;
  onSave: (g: DestinationGroupInput) => void;
  onCancel: () => void;
}) {
  const [slug, setSlug] = useState(initialSlug || groups[0]?.slug || "");
  const [text, setText] = useState("");
  const group = groups.find((g) => g.slug === slug);
  const { hosts: parsed, invalid } = parseHostList(text);
  const fresh = group ? parsed.filter((d) => !group.domains.includes(d)) : [];
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(e) => {
        e.preventDefault();
        if (!group || fresh.length === 0 || invalid.length > 0) return;
        onSave({ ...inputOf(group), domains: [...group.domains, ...fresh] });
      }}
    >
      <DialogHeader>
        <DialogTitle>Add destination</DialogTitle>
        <DialogDescription>
          Policies that name the list pick it up at the next publish.
        </DialogDescription>
      </DialogHeader>
      {error ? <Notice>{error}</Notice> : null}
      <div>
        <FieldLabel htmlFor="dh-hosts">Host</FieldLabel>
        <Textarea
          id="dh-hosts"
          className="font-mono"
          rows={3}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder={"wetransfer.com\n*.dropbox.com"}
          aria-invalid={invalid.length > 0 ? true : undefined}
        />
        <FieldNote>
          One per line. <span className="font-mono">*.example.com</span> covers
          every subdomain and example.com itself.{" "}
          {parsed.length > fresh.length
            ? `${parsed.length - fresh.length} already in the list. `
            : ""}
          {fresh.length} to add.
        </FieldNote>
        <InvalidHosts invalid={invalid} />
      </div>
      <div>
        <FieldLabel htmlFor="dh-group">List</FieldLabel>
        <Select value={slug} onValueChange={setSlug}>
          <SelectTrigger id="dh-group" className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {groups.map((g) => (
              <SelectItem key={g.slug} value={g.slug}>
                {g.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <DialogFooter>
        <Button
          type="button"
          variant="outline"
          intent="neutral"
          onClick={onCancel}
        >
          Cancel
        </Button>
        <Button
          type="submit"
          disabled={busy || !group || fresh.length === 0 || invalid.length > 0}
        >
          {busy ? "Saving…" : "Add"}
        </Button>
      </DialogFooter>
    </form>
  );
}

/** "Would my lists catch this address?" */
function UrlTester() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState<DestinationTest | undefined>();
  const [error, setError] = useState<string | undefined>();
  const run = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(undefined);
    try {
      setResult(await destinationsApi.test(url.trim()));
    } catch (err) {
      setResult(undefined);
      setError(err instanceof Error ? err.message : "Could not test");
    }
  };
  const hits = result?.groups.filter((g) => g.matched) ?? [];
  return (
    <SectionCard>
      <form className="flex flex-col gap-3" onSubmit={run}>
        <FieldLabel htmlFor="dest-test-url">Address to test</FieldLabel>
        <div className="-mt-2 flex flex-wrap items-center gap-2">
          <Input
            id="dest-test-url"
            className="min-w-0 flex-1 basis-64 font-mono"
            placeholder="https://drive.google.com/drive/my-drive"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
          <InfoTooltip text="Asks the server which lists match this address; nothing is saved.">
            <Button
              type="submit"
              intent="refresh"
              size="sm"
              disabled={!url.trim()}
            >
              <Scan aria-hidden="true" />
              Test
            </Button>
          </InfoTooltip>
        </div>
        {error ? <Notice>{error}</Notice> : null}
        {result ? (
          <p
            className="rounded-md border border-border bg-muted/40 px-3 py-2 text-[13px] text-foreground"
            role="status"
          >
            <span className="font-mono">{result.host}</span>{" "}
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
    </SectionCard>
  );
}
