import { Fragment, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  CircleCheck,
  ChevronRight,
  CirclePlus,
  Copy,
  Download,
  FileText,
  History,
  ServerCog,
  ShieldCheck,
  Tags,
  Users,
  X,
} from "lucide-react";
import { motion } from "motion/react";
import {
  api,
  type AuditEntry,
  type AuditQuery,
  type SessionInfo,
} from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { saveText } from "../lib/reportPacks";
import { useAsync } from "../lib/useAsync";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { cn } from "@/lib/utils";
import { useMediaQuery } from "@/lib/useMediaQuery";
import { Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { InfoTooltip } from "../components/InfoTooltip";
import { ErrorState } from "../components/ErrorState";
import { EmptyState } from "../components/EmptyState";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { csvCell } from "../lib/csv";
import { actionParts, actionSentence } from "../lib/auditWords";
import { PartsText } from "./remoteActivity";
import { SearchBox, WindowChip } from "./govParts";
import {
  ActionTypeFacet,
  ActorFacet,
  ResultFacet,
  ViewColumns,
  type AuditColumn,
} from "./auditFilters";

const PAGE = 100;

/** The windows somebody reviewing a change actually asks for. */
const WINDOWS: { label: string; hours: number }[] = [
  { label: "Last 24 hours", hours: 24 },
  { label: "Last 7 days", hours: 24 * 7 },
  { label: "Last 30 days", hours: 24 * 30 },
  { label: "Last 90 days", hours: 24 * 90 },
  { label: "All time", hours: 0 },
];

/**
 * The audit log, which until now the product wrote and nobody could read.
 *
 * Entries have gone into `audit_log` since the first migration, from
 * twenty-seven distinct actions — who viewed match evidence and who was refused
 * it, who retired a device, who turned a policy off, who changed how long this
 * tenant's data is kept. The only question that could be asked of them was
 * whether the hash chain was intact. So the product could prove its audit trail
 * had not been tampered with and could not show it to the person asking.
 *
 * Under the RBI's cyber-security direction and the DPDP Act that trail is the
 * thing an auditor asks to see, and "our DBA can run a query" is not an answer:
 * the people who need it are exactly the people without database credentials.
 *
 * Defaults to the last seven days rather than everything. An auditor arriving
 * at a log of a year's activity with no starting point is being handed the same
 * problem they came here to solve.
 */
export function Audit({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  // A link can open the log on one target (a remote session's View log):
  // ?target_type=&target_id=, shown over all time.
  const [params] = useSearchParams();
  const linkedTarget = params.get("target_type") ?? undefined;
  const [filters, setFilters] = useState<AuditQuery>(() =>
    linkedTarget
      ? { target_type: linkedTarget, target_id: params.get("target_id") ?? undefined }
      : {},
  );
  const [windowHours, setWindowHours] = useState(linkedTarget ? 0 : 24 * 7);
  // Action type: one action is the server's filter (as the old Action
  // select was); several narrow the loaded entries.
  const [actionSel, setActionSel] = useState<string[]>([]);
  const [q, setQ] = useState("");
  const [oldestFirst, setOldestFirst] = useState(false);
  const [hidden, setHidden] = useState<ReadonlySet<AuditColumn>>(new Set());
  const [extraPages, setExtraPages] = useState<AuditEntry[]>([]);
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState<string | undefined>();

  const mayRead = session.role !== "analyst";

  // Anchored to the minute, as Events does: a `since` that moves on every
  // render changes the fetch key on every render, and the page refetches
  // until the server throttles it.
  const minute = Math.floor(Date.now() / 60_000) * 60_000;
  const since =
    windowHours > 0
      ? new Date(minute - windowHours * 3600_000).toISOString()
      : undefined;

  const query: AuditQuery = {
    ...filters,
    action: actionSel.length === 1 ? actionSel[0] : undefined,
    since,
    limit: PAGE,
  };
  const key = JSON.stringify(query);

  const log = useAsync(() => api.auditLog(query), [key], { onUnauthenticated });
  const actions = useAsync(() => api.auditActions(), [], {});
  // The same endpoint the Compliance Center's audit_chain_intact probe uses,
  // not a second implementation of the check. Shown here because an auditor
  // reading entries needs to know they are intact *on this page* — a log you
  // can read and cannot trust is half of one.
  const chain = useAsync(() => api.verifyAudit(), [], {});
  const stagger = useStaggerContainer();

  useEffect(() => {
    setExtraPages([]);
    setMoreError(undefined);
  }, [key]);
  const exportRows = [...(log.data?.entries ?? []), ...extraPages];

  const header = (withActions: boolean) => (
    <PageHeader
      title="Audit log"
      description={
        withActions
          ? "Every admin action, in order. Entries are chained by hash, so an edited or deleted entry breaks the chain."
          : undefined
      }
      actions={
        withActions ? (
          // One row that never wraps, as in the mockup.
          <div className="flex shrink-0 items-center gap-2">
            <InfoTooltip text="Re-runs the hash-chain check and reads the entries again, so the count it verified matches the list.">
              <Button
                variant="outline"
                intent="refresh"
                className="px-3.5"
                onClick={() => {
                  // Both, not just the chain: the chain statement names how
                  // many entries it verified, and one left behind the list
                  // reads as "20 verified" beside 23 rows.
                  log.reload();
                  chain.reload();
                }}
              >
                <ShieldCheck aria-hidden="true" />
                Verify chain
              </Button>
            </InfoTooltip>
            <InfoTooltip text="Downloads the entries loaded on this page as CSV, with each entry's hash so the copy can be checked later.">
              <Button
                variant="outline"
                intent="export"
                className="px-3.5"
                disabled={exportRows.length === 0}
                onClick={() =>
                  saveText("audit-log.csv", auditCsv(exportRows), "text/csv")
                }
              >
                <Download aria-hidden="true" />
                Export CSV
              </Button>
            </InfoTooltip>
          </div>
        ) : null
      }
    />
  );

  if (!mayRead) {
    return (
      <div className="flex flex-col gap-5">
        {header(false)}
        <Notice tone="warning">
          Reading the audit log requires an admin or auditor role. It records
          who viewed match evidence and who was refused it, which is a
          governance question rather than part of triaging an incident.
        </Notice>
      </div>
    );
  }

  const loaded = [...(log.data?.entries ?? []), ...extraPages];
  const needle = q.trim().toLowerCase();
  const narrowed = loaded.filter(
    (e) =>
      (actionSel.length <= 1 || actionSel.includes(e.action)) &&
      (!needle || entryText(e).includes(needle)),
  );
  const rows = oldestFirst ? [...narrowed].reverse() : narrowed;
  const local = actionSel.length > 1 || needle.length > 0;
  const cursor =
    extraPages.length > 0
      ? extraPages[extraPages.length - 1]!.seq
      : log.data?.nextBefore;
  const more = Boolean(cursor) && loaded.length > 0 && loaded.length % PAGE === 0;

  const loadMore = async () => {
    if (!cursor) return;
    setLoadingMore(true);
    setMoreError(undefined);
    try {
      const next = await api.auditLog({ ...query, before: cursor });
      setExtraPages((pages) => [...pages, ...next.entries]);
    } catch (err) {
      setMoreError(err instanceof Error ? err.message : "Could not load more");
    } finally {
      setLoadingMore(false);
    }
  };

  const filtered =
    Object.values(filters).some(Boolean) ||
    windowHours > 0 ||
    actionSel.length > 0 ||
    needle.length > 0;
  const windowLabel =
    WINDOWS.find((w) => w.hours === windowHours)?.label ?? "All time";
  const firstLoad = log.loading && !log.data;

  const actors = new Set(rows.map((e) => e.actor ?? "")).size;
  const actionKinds = new Set(rows.map((e) => e.action)).size;
  const actorChoices = [
    ...new Set(loaded.map((e) => e.actor).filter((a): a is string => Boolean(a))),
  ].sort();
  const cells: StatCell[] = [
    {
      key: "entries",
      icon: <History />,
      tileTone: "c1",
      valueLabel: `${rows.length.toLocaleString()}${more ? "+" : ""}`,
      label: `entries loaded · ${windowLabel.toLowerCase()}`,
      hint: more
        ? "Entries on this page so far; older ones load 100 at a time with Load older."
        : "Every entry that matches the filters below.",
    },
    {
      key: "actors",
      icon: <Users />,
      tileTone: "c2",
      value: actors,
      label: actors === 1 ? "person or job" : "people and jobs",
      hint: "Distinct actors among the entries loaded; a scheduled job such as the retention sweep counts as one.",
    },
    {
      key: "actions",
      icon: <Tags />,
      tileTone: "warn",
      value: actionKinds,
      label: actionKinds === 1 ? "kind of action" : "kinds of action",
      hint: "Distinct action names among the entries loaded.",
    },
    chainCell(chain.data, chain.error),
  ];

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants} className="flex flex-col gap-[18px]">
        {header(true)}
        <StatBand cells={cells} loading={firstLoad} />
      </motion.div>

      {/* A problem with the chain is said before any entry is read; the
          quiet "verified" sentence sits under the table instead. */}
      {chain.error || (chain.data && !chain.data.verified) ? (
        <ChainState state={chain.data} error={chain.error} />
      ) : null}
      {log.error ? (
        <motion.div
          variants={StaggerChildVariants}
          className="rounded-lg border border-border bg-card shadow-sm"
        >
          <ErrorState what="the audit log" onRetry={log.reload} hint={log.error} />
        </motion.div>
      ) : (
        <motion.div variants={StaggerChildVariants} className="flex min-w-0 flex-col gap-3">
          <div data-slot="dt-bar" className="flex flex-wrap items-center gap-2">
            <InfoTooltip text="Narrows the entries loaded on this page to those whose action, target, actor or detail contain these words.">
              <span className="inline-flex">
                <SearchBox
                  value={q}
                  onChange={setQ}
                  placeholder="Filter by action, target or actor…"
                />
              </span>
            </InfoTooltip>

            <ActorFacet
              value={filters.actor}
              actors={actorChoices}
              onChange={(actor) => setFilters((f) => ({ ...f, actor }))}
            />
            <ActionTypeFacet
              actions={actions.data ?? []}
              selected={actionSel}
              onChange={setActionSel}
            />
            <ResultFacet />

            {filters.target_type ? (
              <span
                data-facet="target"
                data-applied
                className="inline-flex h-[34px] max-w-full items-center gap-1.5 rounded-md border border-[color-mix(in_srgb,var(--primary)_55%,var(--input))] bg-[color-mix(in_srgb,var(--primary)_6%,var(--card))] pl-2.5 pr-1 text-[13px]"
              >
                <CirclePlus aria-hidden="true" className="size-3.5 text-primary" />
                <span className="font-medium text-foreground">Target</span>
                <span className="max-w-[260px] truncate rounded-[6px] bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] px-1.5 py-0.5 text-[12px] text-foreground">
                  {filters.target_type}
                  {filters.target_id ? ` · ${filters.target_id}` : ""}
                </span>
                <button
                  type="button"
                  aria-label="Remove the target filter"
                  className="rounded p-0.5 text-foreground-secondary hover:text-foreground"
                  onClick={() =>
                    setFilters((f) => ({ ...f, target_type: undefined, target_id: undefined }))
                  }
                >
                  <X aria-hidden="true" className="size-3" />
                </button>
              </span>
            ) : null}
            {filtered || filters.actor ? (
              <InfoTooltip text="Clears the search, actor, action type and target filters and shows all time.">
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-[30px] bg-[color-mix(in_srgb,var(--primary)_10%,transparent)] px-2.5 text-[13px] font-medium text-link hover:bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] hover:text-link"
                  onClick={() => {
                    setFilters({});
                    setActionSel([]);
                    setQ("");
                    setWindowHours(0);
                  }}
                >
                  Reset
                  <X aria-hidden="true" />
                </Button>
              </InfoTooltip>
            ) : null}

            <span className="ml-auto" aria-hidden="true" />

            <WindowChip
              label="When"
              hours={windowHours}
              options={WINDOWS}
              onChange={setWindowHours}
              hint="Date range for the entries shown and exported."
            />
            <ViewColumns
              hidden={hidden}
              onToggle={(c) =>
                setHidden((h) => {
                  const n = new Set(h);
                  if (n.has(c)) n.delete(c);
                  else n.add(c);
                  return n;
                })
              }
            />
          </div>

          {local && actionSel.length > 1 ? (
            <p className="-mt-1 text-[12.5px] text-muted-foreground">
              Several action types narrow the {loaded.length.toLocaleString()} entries
              loaded{more ? "; Load older reads further back" : ""}.
            </p>
          ) : null}

          {moreError ? <Notice>{moreError}</Notice> : null}

          <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
            {firstLoad ? (
              <TableSkeleton />
            ) : rows.length === 0 ? (
              <EmptyState
                title={
                  filtered
                    ? "Nothing matches these filters."
                    : "Nothing has been recorded yet."
                }
                hint={
                  filtered
                    ? "Widen the window or clear a filter."
                    : undefined
                }
              />
            ) : (
              <AuditTable
                rows={rows}
                hidden={hidden}
                oldestFirst={oldestFirst}
                onSort={() => setOldestFirst((o) => !o)}
                chain={chain.data}
                onTarget={(target_type, target_id) =>
                  setFilters((f) => ({ ...f, target_type, target_id }))
                }
              />
            )}
          </div>

          {!firstLoad ? (
            <div className="flex flex-wrap items-center justify-between gap-3 px-1 pt-0.5 text-[13px] text-muted-foreground">
              <span>
                {local
                  ? `Showing ${rows.length.toLocaleString()} of ${loaded.length.toLocaleString()}${more ? "+" : ""} loaded ${loaded.length === 1 ? "entry" : "entries"} · ${windowLabel.toLowerCase()}`
                  : `Showing ${rows.length.toLocaleString()}${more ? "+" : ""} ${rows.length === 1 ? "entry" : "entries"} · ${windowLabel.toLowerCase()}`}
              </span>
              {more ? (
                <InfoTooltip text="Adds the next 100 older entries below; the filters stay as they are.">
                  <Button
                    intent="export"
                    size="sm"
                    onClick={loadMore}
                    disabled={loadingMore}
                  >
                    <History aria-hidden="true" />
                    {loadingMore ? "Loading…" : "Load older"}
                  </Button>
                </InfoTooltip>
              ) : null}
            </div>
          ) : null}
          {!chain.error && chain.data?.verified ? (
            <ChainState state={chain.data} />
          ) : null}
        </motion.div>
      )}
    </motion.div>
  );
}

/** The chain stat: the live check's answer, never a guess. */
function chainCell(
  state: { verified: boolean; rows_checked: number; detail?: string } | undefined,
  error: string | undefined,
): StatCell {
  const n = state?.rows_checked ?? 0;
  const entries = `${n.toLocaleString()} ${n === 1 ? "entry" : "entries"}`;
  if (error) {
    return {
      key: "chain",
      icon: <AlertTriangle />,
      tileTone: "danger",
      valueLabel: "Not checked",
      label: "the chain check failed",
      hint: `Could not verify: ${error}`,
    };
  }
  if (!state) {
    return {
      key: "chain",
      icon: <ShieldCheck />,
      tileTone: "primary",
      valueLabel: "Checking…",
      label: "hash chain",
    };
  }
  if (!state.verified) {
    return {
      key: "chain",
      icon: <AlertTriangle />,
      tileTone: "danger",
      valueLabel: "Broken",
      label: `after ${entries}`,
      hint: "The hash chain does not verify; see the notice below the summary.",
    };
  }
  if (n === 0) {
    return {
      key: "chain",
      icon: <ShieldCheck />,
      tileTone: "primary",
      valueLabel: "Nothing yet",
      label: "no chain to verify",
      hint: "Nothing has been recorded yet, so there is no chain to verify.",
    };
  }
  return {
    key: "chain",
    icon: <CircleCheck />,
    tileTone: "ok",
    valueLabel: "Verified",
    label: `${entries} checked`,
    hint: `Hash chain verified — ${entries}, each one covering the hash of the one before it. The log is append-only: the application role cannot update or delete a row.`,
  };
}

function TableSkeleton() {
  return (
    <div role="status" aria-label="Loading">
      <span className="sr-only">Loading…</span>
      {Array.from({ length: 10 }).map((_, i) => (
        <div
          key={i}
          aria-hidden="true"
          className="flex h-[54px] items-center gap-4 border-b border-border/60 px-4 last:border-0"
        >
          <Skeleton className="h-4 w-10 bg-muted" />
          <Skeleton className="h-4 w-20 bg-muted" />
          <Skeleton className="h-4 w-40 bg-muted" />
          <Skeleton className="h-4 w-56 bg-muted" />
        </div>
      ))}
    </div>
  );
}

/** "Today · Fri 27 Nov", "Yesterday · Thu 26 Nov", "Wed 25 Nov", in the
 *  browser's own time zone. */
export function dayLabel(iso: string, now: Date = new Date()): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "Unknown date";
  const day = (x: Date) =>
    new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const diff = Math.round((day(now) - day(d)) / 86_400_000);
  const sameYear = d.getFullYear() === now.getFullYear();
  const text = d.toLocaleDateString("en-GB", {
    weekday: "short",
    day: "numeric",
    month: "short",
    ...(sameYear ? {} : { year: "numeric" }),
  }).replace(",", "");
  if (diff === 0) return `Today · ${text}`;
  if (diff === 1) return `Yesterday · ${text}`;
  return text;
}

/** HH:MM:SS in the browser's time zone. */
function clockTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function initialsOf(email: string): string {
  const name = email.split("@")[0] ?? email;
  const parts = name.split(/[._-]+/).filter(Boolean);
  return ((parts[0]?.[0] ?? "") + (parts[1]?.[0] ?? parts[0]?.[1] ?? "")).toUpperCase();
}

/** The actor: a person's initials and email, or the scheduled job. An
 *  entry with no actor is the retention sweep; said in words rather than
 *  left blank, because an empty cell reads as missing data about a
 *  deletion. */
function Actor({ actor }: { actor?: string }) {
  return (
    <span className="flex min-w-0 items-center gap-2.5">
      <span
        aria-hidden="true"
        className={cn(
          "grid size-7 shrink-0 place-items-center rounded-full text-[10.5px] font-semibold",
          actor
            ? "bg-[color-mix(in_srgb,var(--primary)_14%,var(--card))] text-link"
            : "bg-muted text-foreground-secondary",
        )}
      >
        {actor ? initialsOf(actor) : <ServerCog className="size-3.5" />}
      </span>
      {actor ? (
        <span className="truncate text-[13px] text-foreground">{actor}</span>
      ) : (
        <span className="text-[13px] text-muted-foreground">system</span>
      )}
    </span>
  );
}

/** The hideable columns between the caret and Action, and after it. */
const AUDIT_SHOWN: AuditColumn[] = ["seq", "time", "actor", "target", "ip", "result"];

/** What the search matches: the sentence, the key, the target, the actor
 *  and the detail. */
function entryText(e: AuditEntry): string {
  return [
    actionSentence(e),
    e.action,
    e.target_type ?? "",
    e.target_id ?? "",
    e.actor ?? "system",
    describeDetail(e.detail),
  ]
    .join(" ")
    .toLowerCase();
}

const TH =
  "h-[42px] px-3 text-left align-middle font-sans text-xs font-medium text-muted-foreground";

type ChainCheck = { verified: boolean; rows_checked: number; detail?: string };

/** Every loaded entry, newest first, grouped under a row per day. A row
 *  opens to the entry itself: its detail as recorded, its place in the
 *  chain and its hash, with Copy JSON and All for this target. */
function AuditTable({
  rows,
  hidden,
  oldestFirst,
  onSort,
  chain,
  onTarget,
}: {
  rows: AuditEntry[];
  hidden: ReadonlySet<AuditColumn>;
  oldestFirst: boolean;
  onSort: () => void;
  chain?: ChainCheck;
  onTarget: (type: string, id?: string) => void;
}) {
  const show = (c: AuditColumn) => !hidden.has(c);
  const span = 2 + AUDIT_SHOWN.filter((c) => show(c)).length;
  const [open, setOpen] = useState<ReadonlySet<number>>(new Set());
  const toggle = (seq: number) =>
    setOpen((o) => {
      const n = new Set(o);
      if (n.has(seq)) n.delete(seq);
      else n.add(seq);
      return n;
    });
  const phone = useMediaQuery("(max-width: 767.98px)");
  const groups: { day: string; entries: AuditEntry[] }[] = [];
  for (const e of rows) {
    const day = dayLabel(e.occurred_at);
    const last = groups[groups.length - 1];
    if (last && last.day === day) last.entries.push(e);
    else groups.push({ day, entries: [e] });
  }

  if (phone) {
    return (
      <ul aria-label="Audit entries" className="m-0 list-none p-0">
        {groups.map((g) => (
          <li key={g.day + g.entries[0]!.seq}>
            <div className="sticky top-0 border-b border-border bg-head px-4 py-2 text-xs font-semibold text-foreground-secondary">
              {g.day}
            </div>
            <ul className="m-0 list-none p-0">
              {g.entries.map((e) => {
                const isOpen = open.has(e.seq);
                return (
                <li
                  key={e.seq}
                  data-open={isOpen || undefined}
                  className={cn(
                    "flex flex-col gap-1 border-b border-border/60 px-4 py-3 last:border-0",
                    isOpen &&
                      "bg-[color-mix(in_srgb,var(--primary)_6%,var(--card))] shadow-[inset_3px_0_0_0_var(--primary)]",
                  )}
                >
                  <div className="flex items-baseline justify-between gap-3">
                    <span className="font-medium text-foreground" title={e.action}>
                      <PartsText parts={actionParts(e)} />
                    </span>
                    {/* The desktop row's expand: the entry as recorded, its
                        place in the chain and its hash, Copy JSON and All
                        for this target. */}
                    <button
                      type="button"
                      aria-expanded={isOpen}
                      aria-label={`${isOpen ? "Hide" : "Show"} entry #${e.seq}`}
                      title={`row hash ${e.row_hash}`}
                      onClick={() => toggle(e.seq)}
                      className="-my-2 -mr-2 inline-flex min-h-10 shrink-0 items-center gap-1 rounded-md px-2 font-mono text-[11.5px] text-muted-foreground focus-visible:outline-2 focus-visible:outline-ring"
                    >
                      #{e.seq}
                      <ChevronRight
                        aria-hidden="true"
                        className={cn(
                          "size-4 transition-transform duration-150",
                          isOpen ? "rotate-90 text-primary" : "",
                        )}
                      />
                    </button>
                  </div>
                  <div className="text-[13px] text-foreground-secondary">
                    {e.actor || "system"} ·{" "}
                    <span title={absoluteTime(e.occurred_at)}>
                      {relativeTime(e.occurred_at)}
                    </span>{" "}
                    · <Target entry={e} inline />
                  </div>
                  {describeDetail(e.detail) ? (
                    <div className="text-[12.5px] [overflow-wrap:anywhere] text-muted-foreground">
                      {describeDetail(e.detail)}
                    </div>
                  ) : null}
                  {isOpen ? (
                    <div className="mt-2 min-w-0">
                      <EntryDetail entry={e} chain={chain} onTarget={onTarget} />
                    </div>
                  ) : null}
                </li>
                );
              })}
            </ul>
          </li>
        ))}
      </ul>
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[960px] border-collapse text-sm">
        <thead>
          <tr className="bg-head">
            <th scope="col" className={cn(TH, "w-[38px]")}>
              <span className="sr-only">Open</span>
            </th>
            {show("seq") ? (
              <th scope="col" className={cn(TH, "w-[64px]")}>
                <InfoTooltip text="The entry's number in the hash chain: what makes it citable.">
                  <span tabIndex={0} className="cursor-help">#</span>
                </InfoTooltip>
              </th>
            ) : null}
            {show("time") ? (
              <th
                scope="col"
                aria-sort={oldestFirst ? "ascending" : "descending"}
                className={cn(TH, "w-[90px]")}
              >
                <button
                  type="button"
                  onClick={onSort}
                  title={oldestFirst ? "Oldest first; click for newest first" : "Newest first; click for oldest first"}
                  className="-ml-1.5 inline-flex items-center gap-1 rounded-[6px] px-1.5 py-1 font-medium hover:bg-muted hover:text-foreground"
                >
                  Time
                  {oldestFirst ? (
                    <ArrowUp size={12} aria-hidden="true" />
                  ) : (
                    <ArrowDown size={12} aria-hidden="true" />
                  )}
                </button>
              </th>
            ) : null}
            {show("actor") ? <th scope="col" className={cn(TH, "w-[174px]")}>Actor</th> : null}
            <th scope="col" className={TH}>Action</th>
            {show("target") ? (
              <th scope="col" className={cn(TH, "w-[150px] min-[1500px]:w-[201px]")}>Target</th>
            ) : null}
            {show("ip") ? (
              <th scope="col" className={cn(TH, "w-[116px]")}>
                <InfoTooltip text="Audit entries do not record the address an action came from.">
                  <span tabIndex={0} className="cursor-help">IP address</span>
                </InfoTooltip>
              </th>
            ) : null}
            {show("result") ? (
              <th scope="col" className={cn(TH, "w-[111px]")}>
                <InfoTooltip text="An entry records an action that was taken; no separate result is stored with it.">
                  <span tabIndex={0} className="cursor-help">Result</span>
                </InfoTooltip>
              </th>
            ) : null}
          </tr>
        </thead>
        {groups.map((g) => (
          <tbody key={g.day + g.entries[0]!.seq}>
            <tr>
              <th
                scope="colgroup"
                colSpan={span}
                className="h-[34px] border-y border-border bg-head px-3 text-left font-sans text-xs font-semibold text-foreground-secondary"
              >
                {g.day}
              </th>
            </tr>
            {g.entries.map((e) => {
              const isOpen = open.has(e.seq);
              const detail = describeDetail(e.detail);
              return (
                <Fragment key={e.seq}>
                  <tr
                    data-open={isOpen || undefined}
                    onClick={() => toggle(e.seq)}
                    className={cn(
                      "h-[54px] cursor-pointer border-b border-border/60 transition-colors last:border-0",
                      isOpen
                        ? "bg-[color-mix(in_srgb,var(--primary)_9%,var(--card))] [&>td:first-child]:shadow-[inset_3px_0_0_0_var(--primary)]"
                        : "hover:bg-muted/60",
                    )}
                  >
                    <td className="px-3">
                      <button
                        type="button"
                        aria-expanded={isOpen}
                        aria-label={`${isOpen ? "Hide" : "Show"} entry #${e.seq}`}
                        title={`row hash ${e.row_hash}`}
                        onClick={(ev) => {
                          ev.stopPropagation();
                          toggle(e.seq);
                        }}
                        className="grid size-5 place-items-center rounded-sm focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                      >
                        <ChevronRight
                          aria-hidden="true"
                          className={cn(
                            "size-4 transition-transform duration-150",
                            isOpen ? "rotate-90 text-primary" : "text-muted-foreground",
                          )}
                        />
                      </button>
                    </td>
                    {show("seq") ? (
                      <td data-col="seq" className="whitespace-nowrap px-3 font-mono text-[11.5px] tabular-nums text-muted-foreground">
                        #{e.seq}
                      </td>
                    ) : null}
                    {show("time") ? (
                      <td
                        className="whitespace-nowrap px-3 text-[13px] tabular-nums text-foreground"
                        title={`${absoluteTime(e.occurred_at)} · ${relativeTime(e.occurred_at)}`}
                      >
                        {clockTime(e.occurred_at)}
                      </td>
                    ) : null}
                    {show("actor") ? (
                      <td className="max-w-[174px] px-3">
                        <Actor actor={e.actor} />
                      </td>
                    ) : null}
                    <td className="max-w-0 px-3">
                      <div className="truncate text-sm text-foreground" title={e.action}>
                        <PartsText parts={actionParts(e)} />
                      </div>
                      {detail ? (
                        <div
                          className="mt-px truncate text-xs text-muted-foreground"
                          title={detail}
                        >
                          {detail}
                        </div>
                      ) : null}
                    </td>
                    {show("target") ? (
                      <td className="px-3 text-[13px] text-foreground-secondary">
                        <Target entry={e} />
                      </td>
                    ) : null}
                    {show("ip") ? (
                      <td className="whitespace-nowrap px-3 font-mono text-xs text-foreground-secondary">
                        —
                      </td>
                    ) : null}
                    {show("result") ? <td className="px-3 text-foreground-secondary">—</td> : null}
                  </tr>
                  {isOpen ? (
                    <tr className="border-b border-border/60 bg-[color-mix(in_srgb,var(--primary)_6%,var(--card))] last:border-0">
                      <td className="shadow-[inset_3px_0_0_0_var(--primary)]" />
                      <td colSpan={span - 1} className="px-3 pt-3.5 pb-4">
                        <EntryDetail entry={e} chain={chain} onTarget={onTarget} />
                      </td>
                    </tr>
                  ) : null}
                </Fragment>
              );
            })}
          </tbody>
        ))}
      </table>
    </div>
  );
}

/** The open row: the entry's detail as recorded, numbered line by line,
 *  beside its place in the chain. */
function EntryDetail({
  entry: e,
  chain,
  onTarget,
}: {
  entry: AuditEntry;
  chain?: ChainCheck;
  onTarget: (type: string, id?: string) => void;
}) {
  const [copied, setCopied] = useState(false);
  const lines = e.detail ? JSON.stringify(e.detail, null, 2).split("\n") : [];
  const hash = e.row_hash
    ? `sha256:${e.row_hash.slice(0, 4)}…${e.row_hash.slice(-4)}`
    : "—";
  // "Links to" only when the live check passed over this entry: a broken
  // or unchecked chain makes no such claim.
  const linked = chain?.verified && e.seq <= chain.rows_checked;
  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,1fr)_280px] min-[1500px]:grid-cols-[minmax(0,1.5fr)_minmax(260px,1fr)]">
      <div className="overflow-hidden rounded-[10px] border border-border bg-card">
        <div className="flex items-center gap-2.5 border-b border-border bg-head px-3 py-2 text-[12.5px] text-foreground-secondary">
          <FileText aria-hidden="true" className="size-3.5" />
          <b className="font-semibold text-foreground">Detail</b>
          <span className="ml-auto text-muted-foreground">As recorded with the entry</span>
        </div>
        {lines.length > 0 ? (
          <pre className="m-0 overflow-x-auto py-1.5 font-mono text-[12.5px] leading-[1.65] text-foreground-secondary">
            {lines.map((l, i) => (
              <span key={i} className="grid grid-cols-[36px_18px_minmax(0,1fr)] pr-3 whitespace-pre">
                <span className="select-none pr-2 text-right text-muted-foreground opacity-80">
                  {i + 1}
                </span>
                <span aria-hidden="true" />
                <span>{l}</span>
              </span>
            ))}
          </pre>
        ) : (
          <p className="px-3 py-2.5 text-[12.5px] text-muted-foreground">
            No detail was recorded with this entry.
          </p>
        )}
      </div>
      <div className="rounded-[10px] border border-border bg-card px-3.5 py-3">
        <dl className="m-0 grid grid-cols-[96px_minmax(0,1fr)] gap-x-3 gap-y-[7px] text-[12.5px]">
          <dt className="text-muted-foreground">Action</dt>
          <dd className="m-0 truncate font-mono text-xs text-foreground-secondary" title={e.action}>
            {e.action}
          </dd>
          <dt className="text-muted-foreground">Entry</dt>
          <dd className="m-0 truncate font-mono text-xs text-foreground-secondary">#{e.seq}</dd>
          <dt className="text-muted-foreground">Hash</dt>
          <dd className="m-0 truncate font-mono text-xs text-foreground-secondary" title={e.row_hash}>
            {hash}
          </dd>
          <dt className="text-muted-foreground">Chain</dt>
          <dd className="m-0 truncate">
            {linked ? (
              <span className="inline-flex items-center gap-[5px] font-medium text-tone-success-fg">
                <CircleCheck aria-hidden="true" className="size-3.5" />
                {e.seq > 1 ? `Links to #${e.seq - 1}` : "First entry"}
              </span>
            ) : (
              <span className="text-foreground-secondary">Not verified</span>
            )}
          </dd>
          <dt className="text-muted-foreground">When</dt>
          <dd className="m-0 truncate text-foreground">{absoluteTime(e.occurred_at)}</dd>
          <dt className="text-muted-foreground">Target</dt>
          <dd className="m-0 truncate text-foreground" title={e.target_id}>
            {e.target_type ? `${e.target_type}${e.target_id ? ` · ${e.target_id}` : ""}` : "—"}
          </dd>
        </dl>
        <div className="mt-3 flex flex-wrap gap-2">
          <InfoTooltip text="Copies this entry as JSON, including its hash.">
            <Button
              variant="outline"
              intent="share"
              size="sm"
              className="h-[30px] px-2.5 text-[13px]"
              onClick={() => {
                void navigator.clipboard
                  ?.writeText(JSON.stringify(e, null, 2))
                  .then(() => setCopied(true));
              }}
            >
              <Copy aria-hidden="true" />
              {copied ? "Copied" : "Copy JSON"}
            </Button>
          </InfoTooltip>
          {e.target_type ? (
            <InfoTooltip text="Narrows the list to the entries about this target, within the time window and filters already set.">
              <Button
                variant="ghost"
                size="sm"
                className="h-[30px] bg-[color-mix(in_srgb,var(--primary)_9%,transparent)] px-2.5 text-[13px] font-medium text-link hover:bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] hover:text-link"
                onClick={() => onTarget(e.target_type!, e.target_id)}
              >
                All for this target
              </Button>
            </InfoTooltip>
          ) : null}
        </div>
      </div>
    </div>
  );
}

/** The loaded entries as CSV: one row each, the detail as JSON, the hash
 *  last. A cell that a spreadsheet would read as a formula is quoted with a
 *  leading apostrophe. */
export function auditCsv(rows: readonly AuditEntry[]): string {
  const head = ["seq", "occurred_at", "actor", "action", "target_type", "target_id", "detail", "row_hash"];
  const body = rows.map((e) =>
    [e.seq, e.occurred_at, e.actor ?? "", e.action, e.target_type ?? "", e.target_id ?? "", e.detail ?? "", e.row_hash]
      .map(csvCell)
      .join(","),
  );
  return [head.join(","), ...body].join("\n") + "\n";
}

function Target({ entry: e, inline }: { entry: AuditEntry; inline?: boolean }) {
  if (!e.target_type) return <>—</>;
  const text = e.target_id ? `${e.target_type} · ${e.target_id}` : e.target_type;
  if (inline) return <span title={e.target_id ?? text}>{text}</span>;
  return (
    <span className="block max-w-[150px] truncate min-[1500px]:max-w-[200px]" title={e.target_id ?? text}>
      {text}
    </span>
  );
}

/**
 * Whether the chain verifies, stated before any entry is read.
 *
 * Said out loud even when it is intact, quietly. The first instinct is to show
 * nothing until something is wrong — but an auditor cannot tell a silent page
 * from one where the check never ran, and "verified, 1,284 entries" is a
 * sentence they came here to be able to repeat. A failure is loud instead.
 *
 * A chain of zero entries is neither: nothing has been verified, and claiming
 * otherwise would be the page's first false statement.
 */
function ChainState({
  state,
  error,
}: {
  state?: { verified: boolean; rows_checked: number; detail?: string };
  error?: string;
}) {
  if (error) return <Notice tone="warning">Could not verify: {error}</Notice>;
  if (!state) return null;

  if (!state.verified) {
    return (
      <Notice>
        The hash chain does not verify after{" "}
        {state.rows_checked.toLocaleString()}{" "}
        {state.rows_checked === 1 ? "entry" : "entries"}
        {state.detail ? `: ${state.detail}` : ""}. Entries below that point
        cannot be relied on. This is append-only storage, so the likely causes
        are a restore from an inconsistent backup or direct database access.
      </Notice>
    );
  }
  if (state.rows_checked === 0) {
    return (
      <p className="text-[12.5px] text-foreground-secondary">
        Nothing has been recorded yet, so there is no chain to verify.
      </p>
    );
  }
  return (
    <p className="flex items-center gap-1.5 text-[12.5px] text-foreground-secondary">
      <ShieldCheck aria-hidden="true" className="size-3.5 text-tone-success-dot" />
      Hash chain verified — {state.rows_checked.toLocaleString()}{" "}
      {state.rows_checked === 1 ? "entry" : "entries"}, each one covering the
      hash of the one before it.
    </p>
  );
}

/**
 * The detail object as a short phrase: `enabled=false, version=3`.
 *
 * Rendered rather than dumped as JSON because this column sits in a table an
 * auditor scans, and the payloads are two or three scalars. Nested values fall
 * back to JSON rather than being flattened into something that looks like a
 * scalar and is not.
 */
export function describeDetail(detail?: Record<string, unknown>): string {
  if (!detail) return "";
  const parts = Object.entries(detail).map(([k, v]) => {
    if (v === null || typeof v === "object") return `${k}=${JSON.stringify(v)}`;
    return `${k}=${String(v)}`;
  });
  return parts.join(", ");
}
