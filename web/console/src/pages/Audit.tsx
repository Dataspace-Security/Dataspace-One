import {
  createContext,
  Fragment,
  useContext,
  useEffect,
  useRef,
  useState,
} from "react";
import { toast } from "sonner";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useSearchParams } from "react-router-dom";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  CircleCheck,
  ChevronLeft,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
  CirclePlus,
  FileDiff,
  Copy,
  Download,
  FileText,
  History,
  ServerCog,
  ShieldCheck,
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
import { fullTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  auditP8Api,
  type AuditFilterP8,
  type AuditVerification,
  auditExportName,
} from "../lib/api-p8";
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
import {
  actionParts,
  actionsWorded,
  auditTargetText,
  detailLine,
  type AuditNames,
} from "../lib/auditWords";
import { PartsText } from "./remoteActivity";
import { SearchBox, WindowChip } from "./govParts";
import {
  ActionTypeFacet,
  ActorFacet,
  ResultFacet,
  ViewColumns,
  type AuditColumn,
  type AuditResult,
} from "./auditFilters";

const PAGE = 100;

/** The ids the loaded pages resolved to names (AUD-2), for the rows. */
const NamesContext = createContext<AuditNames>({});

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
  // Every filter lives in the URL (?q=&actor=&action=&result=&target_type=
  // &target_id=&window=&order=asc), so a link opens the same view; a
  // remote session's View log links here with its target.
  const [params, setParams] = useSearchParams();
  const linkedTarget = params.get("target_type") ?? undefined;
  const filters: AuditQuery = {
    actor: params.get("actor") ?? undefined,
    target_type: linkedTarget,
    target_id: params.get("target_id") ?? undefined,
  };
  const actionSel = params.getAll("action");
  const resultSel = (params.get("result") ?? undefined) as
    AuditResult | undefined;
  const windowParam = params.get("window");
  const windowHours =
    windowParam !== null ? Number(windowParam) || 0 : linkedTarget ? 0 : 24 * 7;
  const oldestFirst = params.get("order") === "asc";
  const urlQ = params.get("q") ?? "";
  const [q, setQ] = useState(urlQ);
  const [hidden, setHidden] = useState<ReadonlySet<AuditColumn>>(new Set());
  const [extraPages, setExtraPages] = useState<AuditEntry[]>([]);
  const [extraNames, setExtraNames] = useState<Record<string, string>>({});
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState<string | undefined>();
  const [pageSize, setPageSize] = useState(25);
  const [page, setPage] = useState(0);

  const update = (patch: Record<string, string | string[] | undefined>) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        for (const [k, v] of Object.entries(patch)) {
          next.delete(k);
          if (Array.isArray(v)) for (const x of v) next.append(k, x);
          else if (v !== undefined && v !== "") next.set(k, v);
        }
        return next;
      },
      { replace: true },
    );

  // The search goes to the server a moment after typing stops.
  useEffect(() => {
    if (q === urlQ) return;
    const t = setTimeout(() => update({ q: q.trim() || undefined }), 350);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q]);

  const mayRead = session.role !== "analyst";

  // Anchored to the minute, as Events does: a `since` that moves on every
  // render changes the fetch key on every render, and the page refetches
  // until the server throttles it.
  const minute = Math.floor(Date.now() / 60_000) * 60_000;
  const since =
    windowHours > 0
      ? new Date(minute - windowHours * 3600_000).toISOString()
      : undefined;
  const since30 = new Date(minute - 30 * 24 * 3600_000).toISOString();

  const actions = useAsync(
    () => (mayRead ? api.auditActions() : Promise.resolve([])),
    [],
    {},
  );
  // AUD-3: every actor in the log, not only those on the loaded page.
  const actors = useAsync(
    () => (mayRead ? auditP8Api.actors() : Promise.resolve([])),
    [],
    {},
  );
  const filter: AuditFilterP8 = {
    ...filters,
    actions: actionSel,
    result: resultSel,
    q: urlQ || undefined,
    // AUD-1: the actions this console words the way the search reads
    // ("Removed MFA"); the server matches names, reasons and the rest.
    q_actions: urlQ ? actionsWorded(urlQ, actions.data ?? []) : undefined,
    since,
  };
  const key = JSON.stringify([filter, oldestFirst]);

  const log = useAsync(
    () =>
      mayRead
        ? auditP8Api.list(filter, {
            limit: PAGE,
            order: oldestFirst ? "asc" : undefined,
            count: true,
          })
        : Promise.resolve({
            entries: [],
            nextBefore: undefined,
            nextAfter: undefined,
          }),
    [key],
    { onUnauthenticated },
  );
  const stats = useAsync(
    () => (mayRead ? auditP8Api.stats(since30) : Promise.resolve(undefined)),
    [mayRead],
    {},
  );
  const stagger = useStaggerContainer();

  // The chain check. The newest recorded check (by a person, or the daily
  // run) is shown; when there is none from the last day, one runs now and
  // is recorded, so the page never claims more than was checked.
  const [chainNow, setChainNow] = useState<AuditVerification | undefined>();
  const [chainError, setChainError] = useState<string | undefined>();
  const [verifying, setVerifying] = useState(false);
  const autoRan = useRef(false);
  const runVerify = async (announce: boolean) => {
    setVerifying(true);
    setChainError(undefined);
    try {
      const r = await auditP8Api.verify();
      setChainNow({ ...r, verified_by: session.email });
      if (announce) {
        if (r.verified)
          toast.success(
            `Chain verified · ${r.rows_checked.toLocaleString()} entries checked`,
          );
        else
          toast.error(
            `The chain does not verify after #${r.head_seq.toLocaleString()}`,
          );
      }
      stats.reload();
      log.reload();
    } catch (err) {
      setChainError(err instanceof Error ? err.message : "Could not verify");
    } finally {
      setVerifying(false);
    }
  };
  useEffect(() => {
    if (!mayRead || autoRan.current || !stats.data || chainNow) return;
    const last = stats.data.last_verification;
    if (!last || Date.now() - Date.parse(last.verified_at) > 24 * 3600_000) {
      autoRan.current = true;
      void runVerify(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stats.data, mayRead]);
  const chain = chainNow ?? stats.data?.last_verification;

  useEffect(() => {
    setExtraPages([]);
    setExtraNames({});
    setMoreError(undefined);
    setPage(0);
  }, [key]);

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
            <InfoTooltip text="Re-checks every entry's hash against the one before it and reports the first break, if any. The check is recorded.">
              <Button
                variant="outline"
                intent="refresh"
                className="px-3.5"
                disabled={verifying}
                onClick={() => void runVerify(true)}
              >
                <ShieldCheck aria-hidden="true" />
                {verifying ? "Verifying…" : "Verify chain"}
              </Button>
            </InfoTooltip>
            <InfoTooltip text="Downloads the filtered entries as CSV, in the order the table shows them, with each entry's hash and the one before it so the copy can be checked later; the export is recorded in the audit log.">
              <Button
                variant="outline"
                intent="export"
                className="px-3.5"
                asChild
              >
                <a
                  href={auditP8Api.exportURL(
                    filter,
                    oldestFirst ? "asc" : "desc",
                  )}
                  download={auditExportName(new Date())}
                >
                  <Download aria-hidden="true" />
                  Export CSV
                </a>
              </Button>
            </InfoTooltip>
            <InfoTooltip text="Downloads the filtered audit entries as an A4 PDF document for offline auditor review.">
              <Button
                variant="outline"
                intent="export"
                className="px-3.5"
                asChild
              >
                <a
                  href={auditP8Api
                    .exportURL(filter, oldestFirst ? "asc" : "desc")
                    .replace(
                      "/api/v1/audit/export.csv",
                      "/api/v1/audit/export.pdf",
                    )}
                  download={auditExportName(new Date()).replace(
                    /\.csv$/,
                    ".pdf",
                  )}
                >
                  <Download aria-hidden="true" />
                  Export PDF
                </a>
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
  const lastPage =
    extraPages.length > 0 ? extraPages : (log.data?.entries ?? []);
  const cursor = loaded.length > 0 ? loaded[loaded.length - 1]!.seq : undefined;
  const more = Boolean(cursor) && lastPage.length === PAGE;

  const loadMore = async () => {
    if (!cursor) return;
    setLoadingMore(true);
    setMoreError(undefined);
    try {
      const next = await auditP8Api.list(
        filter,
        oldestFirst
          ? { after: cursor, limit: PAGE }
          : { before: cursor, limit: PAGE },
      );
      setExtraPages((pages) => [...pages, ...next.entries]);
      setExtraNames((n) => ({ ...n, ...next.names }));
    } catch (err) {
      setMoreError(err instanceof Error ? err.message : "Could not load more");
    } finally {
      setLoadingMore(false);
    }
  };

  const filtered =
    Object.values(filters).some(Boolean) ||
    actionSel.length > 0 ||
    Boolean(resultSel) ||
    urlQ.length > 0;
  const windowLabel =
    WINDOWS.find((w) => w.hours === windowHours)?.label ?? "All time";
  const firstLoad = log.loading && !log.data;

  // Rows per page slices what is loaded; the last page reads the next 100
  // from the server when there are more.
  const pages = Math.max(1, Math.ceil(loaded.length / pageSize));
  const current = Math.min(page, pages - 1);
  const rows = loaded.slice(current * pageSize, current * pageSize + pageSize);
  const goNext = async () => {
    if (current < pages - 1) setPage(current + 1);
    else if (more) {
      await loadMore();
      setPage(current + 1);
    }
  };

  const actorChoices = [
    ...new Set([
      ...(actors.data ?? []),
      ...loaded.map((e) => e.actor).filter((a): a is string => Boolean(a)),
    ]),
  ].sort();
  const names: AuditNames = { ...(log.data?.names ?? {}), ...extraNames };
  const total = log.data?.total;
  const totalCapped = log.data?.totalCapped ?? false;
  const st = stats.data;
  const cells: StatCell[] = [
    {
      key: "entries",
      icon: <History />,
      tileTone: "c1",
      valueLabel: st ? st.entries.toLocaleString() : "—",
      label: "entries · 30 days",
      hint: "Every entry written in the last 30 days, counted by the server.",
    },
    {
      key: "actors",
      icon: <Users />,
      tileTone: "c2",
      valueLabel: st ? st.actors.toLocaleString() : "—",
      label: st?.actors === 1 ? "person active" : "people active",
      hint: "Distinct people with at least one entry in the last 30 days; scheduled jobs are not counted.",
    },
    {
      key: "sensitive",
      icon: <AlertTriangle />,
      tileTone: "warn",
      valueLabel: st ? st.sensitive.toLocaleString() : "—",
      label: "sensitive changes",
      hint: "Changes to policies, retention, sign-in, enrollment, remote access and the agent's own protection, in the last 30 days.",
    },
    chainCell(chain, chainError, verifying),
  ];
  const brokenChain = chainError || (chain && !chain.verified);

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div
        variants={StaggerChildVariants}
        className="flex flex-col gap-[18px]"
      >
        {header(true)}
        <StatBand cells={cells} loading={stats.loading && !stats.data} />
      </motion.div>

      {/* A problem with the chain is said before any entry is read; the
          quiet "verified" sentence sits under the table instead. */}
      {brokenChain ? <ChainState state={chain} error={chainError} /> : null}
      {log.error ? (
        <motion.div
          variants={StaggerChildVariants}
          className="rounded-lg border border-border bg-card shadow-sm"
        >
          <ErrorState
            what="the audit log"
            onRetry={log.reload}
            hint={log.error}
          />
        </motion.div>
      ) : (
        <motion.div
          variants={StaggerChildVariants}
          className="flex min-w-0 flex-col gap-3"
        >
          <div data-slot="dt-bar" className="flex flex-wrap items-center gap-2">
            <InfoTooltip text="Finds entries, across the whole log, whose sentence, names, reason, actor, target (including a device's hostname or a person) or IP address contain these words.">
              <span className="inline-flex">
                <SearchBox
                  value={q}
                  onChange={setQ}
                  placeholder="Search what the log shows…"
                />
              </span>
            </InfoTooltip>

            <ActorFacet
              value={filters.actor}
              actors={actorChoices}
              onChange={(actor) => update({ actor })}
            />
            <ActionTypeFacet
              actions={actions.data ?? []}
              selected={actionSel}
              onChange={(next) => update({ action: next })}
            />
            <ResultFacet
              value={resultSel}
              onChange={(result) => update({ result })}
            />

            {filters.target_type ? (
              <span
                data-facet="target"
                data-applied
                className="inline-flex h-[34px] max-w-full items-center gap-1.5 rounded-md border border-[color-mix(in_srgb,var(--primary)_55%,var(--input))] bg-[color-mix(in_srgb,var(--primary)_6%,var(--card))] pl-2.5 pr-1 text-[13px]"
              >
                <CirclePlus
                  aria-hidden="true"
                  className="size-3.5 text-primary"
                />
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
                    update({ target_type: undefined, target_id: undefined })
                  }
                >
                  <X aria-hidden="true" className="size-3" />
                </button>
              </span>
            ) : null}
            {filtered || windowHours !== 24 * 7 ? (
              <InfoTooltip text="Clears the search, actor, action type, result and target filters and goes back to the last 7 days.">
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-[30px] bg-[color-mix(in_srgb,var(--primary)_10%,transparent)] px-2.5 text-[13px] font-medium text-link hover:bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] hover:text-link"
                  onClick={() => {
                    setQ("");
                    setParams(new URLSearchParams(), { replace: true });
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
              onChange={(h) => update({ window: String(h) })}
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

          {moreError ? <Notice>{moreError}</Notice> : null}

          <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
            {firstLoad ? (
              <TableSkeleton />
            ) : rows.length === 0 ? (
              <EmptyState
                title={
                  filtered || windowHours > 0
                    ? "No entries match these filters."
                    : "Nothing has been recorded yet, so there is no chain to verify."
                }
                hint={
                  filtered || windowHours > 0
                    ? "Widen the window or clear a filter."
                    : undefined
                }
              />
            ) : (
              <NamesContext.Provider value={names}>
                <AuditTable
                  rows={rows}
                  hidden={hidden}
                  oldestFirst={oldestFirst}
                  onSort={() =>
                    update({ order: oldestFirst ? undefined : "asc" })
                  }
                  chain={chain}
                  onTarget={(target_type, target_id) =>
                    update({ target_type, target_id })
                  }
                />
              </NamesContext.Provider>
            )}
          </div>

          {!firstLoad && loaded.length > 0 ? (
            <div className="flex flex-wrap items-center justify-between gap-3 px-1 pt-0.5 text-[13px] text-muted-foreground">
              <span>
                Showing {(current * pageSize + 1).toLocaleString()}–
                {(current * pageSize + rows.length).toLocaleString()} of{" "}
                {total !== undefined
                  ? `${totalCapped ? "more than " : ""}${total.toLocaleString()}`
                  : `${loaded.length.toLocaleString()}${more ? "+" : ""}`}{" "}
                {(total ?? loaded.length) === 1 ? "entry" : "entries"}{" "}
                {oldestFirst ? "oldest first" : "newest first"} ·{" "}
                {windowLabel.toLowerCase()}
                {st ? ` · ${st.entries.toLocaleString()} in 30 days` : ""}
              </span>
              <div className="flex w-full items-center justify-end gap-3 md:w-auto">
                <div className="hidden items-center gap-2 md:flex">
                  <span>Rows per page</span>
                  <Select
                    value={String(pageSize)}
                    onValueChange={(v) => {
                      setPageSize(Number(v));
                      setPage(0);
                    }}
                  >
                    <SelectTrigger aria-label="Rows per page" size="sm">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {[25, 50, 100].map((n) => (
                        <SelectItem key={n} value={String(n)}>
                          {n}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <span className="tabular-nums text-foreground">
                  Page {current + 1} of {pages}
                  {more ? "+" : ""}
                </span>
                <span className="flex items-center gap-1">
                  <PagerButton
                    label="First page"
                    disabled={current === 0}
                    onClick={() => setPage(0)}
                  >
                    <ChevronsLeft aria-hidden="true" />
                  </PagerButton>
                  <PagerButton
                    label="Previous page"
                    disabled={current === 0}
                    onClick={() => setPage(current - 1)}
                  >
                    <ChevronLeft aria-hidden="true" />
                  </PagerButton>
                  <PagerButton
                    label={
                      current < pages - 1 ? "Next page" : "Load older entries"
                    }
                    disabled={(current >= pages - 1 && !more) || loadingMore}
                    onClick={() => void goNext()}
                  >
                    <ChevronRight aria-hidden="true" />
                  </PagerButton>
                  <PagerButton
                    label="Last loaded page"
                    disabled={current >= pages - 1}
                    onClick={() => setPage(pages - 1)}
                  >
                    <ChevronsRight aria-hidden="true" />
                  </PagerButton>
                </span>
              </div>
            </div>
          ) : null}
          {!chainError && chain?.verified ? <ChainState state={chain} /> : null}
        </motion.div>
      )}
    </motion.div>
  );
}

function PagerButton({
  label,
  disabled,
  onClick,
  children,
}: {
  label: string;
  disabled?: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      disabled={disabled}
      onClick={onClick}
      className="grid size-8 place-items-center rounded-md border border-input bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))] text-link disabled:bg-card disabled:text-muted-foreground disabled:opacity-60 [&>svg]:size-4"
    >
      {children}
    </button>
  );
}

/** HH:MM in the browser's time zone, with the date when not today. */
function checkedAt(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const time = d.toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
  });
  const today = new Date().toDateString() === d.toDateString();
  return today
    ? time
    : `${d.toLocaleDateString("en-GB", { day: "numeric", month: "short" })} ${time}`;
}

/** The chain stat: the recorded check's answer, never a guess. */
function chainCell(
  state: AuditVerification | undefined,
  error: string | undefined,
  verifying: boolean,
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
      valueLabel: verifying ? "Checking…" : "Not checked",
      label: "hash chain",
      hint: "No chain check has been recorded yet.",
    };
  }
  const when = checkedAt(state.verified_at);
  const by = state.verified_by
    ? ` by ${state.verified_by}`
    : " by the daily check";
  if (!state.verified) {
    return {
      key: "chain",
      icon: <AlertTriangle />,
      tileTone: "danger",
      valueLabel: "Broken",
      label: `after #${state.head_seq.toLocaleString()}`,
      hint: `The hash chain did not verify when checked at ${when}${by}; see the notice below the summary.`,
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
    label: `chain checked ${when}`,
    hint: `Every entry up to #${state.head_seq.toLocaleString()} (${entries}) matched its hash when checked at ${when}${by}; newer entries are checked on the next daily run or when you press Verify chain.`,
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
  const text = d
    .toLocaleDateString("en-GB", {
      weekday: "short",
      day: "numeric",
      month: "short",
      ...(sameYear ? {} : { year: "numeric" }),
    })
    .replace(",", "");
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
  return (
    (parts[0]?.[0] ?? "") + (parts[1]?.[0] ?? parts[0]?.[1] ?? "")
  ).toUpperCase();
}

/** The actor: a person's initials and email, or the scheduled job. An
 *  entry with no actor is the retention sweep; said in words rather than
 *  left blank, because an empty cell reads as missing data about a
 *  deletion. */
function Actor({ actor, role }: { actor?: string; role?: string }) {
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
        <span className="flex min-w-0 flex-col leading-tight">
          <span className="truncate text-[13px] text-foreground">{actor}</span>
          {role ? (
            <span className="truncate text-[11.5px] text-muted-foreground">
              {roleWord(role)}
            </span>
          ) : null}
        </span>
      ) : (
        <span className="flex min-w-0 flex-col leading-tight">
          <span className="text-[13px] text-foreground">DSS ONE</span>
          <span className="text-[11.5px] text-muted-foreground">System</span>
        </span>
      )}
    </span>
  );
}

/** "security_analyst" → "Security analyst". */
function roleWord(role: string): string {
  const w = role.replace(/[_-]+/g, " ");
  return w ? w[0]!.toUpperCase() + w.slice(1) : role;
}

/** A short client name from a user agent: "Chrome 131 · Windows". Only
 *  what the header says; an unknown client is shown as recorded. */
export function clientName(ua?: string): string {
  if (!ua) return "";
  const browser =
    /Edg\/(\d+)/.exec(ua)?.[1] !== undefined
      ? `Edge ${/Edg\/(\d+)/.exec(ua)![1]}`
      : /Firefox\/(\d+)/.exec(ua)
        ? `Firefox ${/Firefox\/(\d+)/.exec(ua)![1]}`
        : /Chrome\/(\d+)/.exec(ua)
          ? `Chrome ${/Chrome\/(\d+)/.exec(ua)![1]}`
          : /Version\/(\d+).*Safari/.exec(ua)
            ? `Safari ${/Version\/(\d+).*Safari/.exec(ua)![1]}`
            : "";
  const os = /Windows/.test(ua)
    ? "Windows"
    : /Android/.test(ua)
      ? "Android"
      : /iPhone|iPad/.test(ua)
        ? "iOS"
        : /Mac OS X/.test(ua)
          ? "macOS"
          : /Linux/.test(ua)
            ? "Linux"
            : "";
  if (!browser && !os) return ua.length > 48 ? `${ua.slice(0, 45)}…` : ua;
  return [browser, os].filter(Boolean).join(" · ");
}

const RESULT_TONE: Record<string, { label: string; cls: string; dot: string }> =
  {
    success: {
      label: "Success",
      cls: "text-tone-success-fg",
      dot: "bg-tone-success-dot",
    },
    denied: {
      label: "Denied",
      cls: "text-tone-danger-fg",
      dot: "bg-tone-danger-dot",
    },
    failed: {
      label: "Failed",
      cls: "text-tone-warning-fg",
      dot: "bg-tone-warning-dot",
    },
  };

/** The result as an outline badge with a dot. */
function ResultBadge({ result }: { result?: string }) {
  const t = RESULT_TONE[result ?? "success"] ?? RESULT_TONE.success!;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border border-border bg-card px-2 py-0.5 text-[12px] font-medium whitespace-nowrap",
        t.cls,
      )}
    >
      <span aria-hidden="true" className={cn("size-1.5 rounded-full", t.dot)} />
      {t.label}
    </span>
  );
}

/** The "⚠ Sensitive" marker after an entry's sentence. */
function SensitiveMark() {
  return (
    <InfoTooltip text="Sensitive change: a change to policies, retention, sign-in, enrollment, remote access or the agent's own protection, counted in the stat above.">
      <span
        tabIndex={0}
        className="ml-2 inline-flex cursor-help items-center gap-1 align-baseline text-[11px] font-semibold text-tone-warning-fg"
      >
        <AlertTriangle aria-hidden="true" className="size-3" />
        Sensitive
      </span>
    </InfoTooltip>
  );
}

/** The hideable columns between the caret and Action, and after it. */
const AUDIT_SHOWN: AuditColumn[] = [
  "seq",
  "time",
  "actor",
  "target",
  "ip",
  "result",
];

const TH =
  "h-[42px] px-3 text-left align-middle font-sans text-xs font-medium text-muted-foreground";

type ChainCheck = AuditVerification;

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
  const names = useContext(NamesContext);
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
                      <span
                        className="min-w-0 font-medium text-foreground"
                        title={e.action}
                      >
                        <PartsText parts={actionParts(e)} />
                        {e.sensitive ? <SensitiveMark /> : null}
                        {e.result && e.result !== "success" ? (
                          <span className="ml-2 align-middle">
                            <ResultBadge result={e.result} />
                          </span>
                        ) : null}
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
                      <span title={fullTime(e.occurred_at)}>
                        {relativeTime(e.occurred_at)}
                      </span>{" "}
                      · <Target entry={e} inline />
                    </div>
                    {detailLine(e, 3, names) ? (
                      <div className="text-[12.5px] [overflow-wrap:anywhere] text-muted-foreground">
                        {detailLine(e, 3, names)}
                      </div>
                    ) : null}
                    {isOpen ? (
                      <div className="mt-2 min-w-0">
                        <EntryDetail
                          entry={e}
                          chain={chain}
                          onTarget={onTarget}
                        />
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
                  <span tabIndex={0} className="cursor-help">
                    #
                  </span>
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
                  title={
                    oldestFirst
                      ? "Oldest first; click for newest first"
                      : "Newest first; click for oldest first"
                  }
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
            {show("actor") ? (
              <th scope="col" className={cn(TH, "w-[174px]")}>
                Actor
              </th>
            ) : null}
            <th scope="col" className={TH}>
              Action
            </th>
            {show("target") ? (
              <th
                scope="col"
                className={cn(TH, "w-[150px] min-[1500px]:w-[201px]")}
              >
                Target
              </th>
            ) : null}
            {show("ip") ? (
              <th scope="col" className={cn(TH, "w-[116px]")}>
                <InfoTooltip text="The address the action came from, as the server saw it. Entries written before addresses were recorded show a dash.">
                  <span tabIndex={0} className="cursor-help">
                    IP address
                  </span>
                </InfoTooltip>
              </th>
            ) : null}
            {show("result") ? (
              <th scope="col" className={cn(TH, "w-[111px]")}>
                <InfoTooltip text="Whether the action succeeded, was refused or failed.">
                  <span tabIndex={0} className="cursor-help">
                    Result
                  </span>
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
              const detail = detailLine(e, 3, names);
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
                            isOpen
                              ? "rotate-90 text-primary"
                              : "text-muted-foreground",
                          )}
                        />
                      </button>
                    </td>
                    {show("seq") ? (
                      <td
                        data-col="seq"
                        className="whitespace-nowrap px-3 font-mono text-[11.5px] tabular-nums text-muted-foreground"
                      >
                        #{e.seq}
                      </td>
                    ) : null}
                    {show("time") ? (
                      <td
                        className="whitespace-nowrap px-3 text-[13px] tabular-nums text-foreground"
                        title={`${fullTime(e.occurred_at)} · ${relativeTime(e.occurred_at)}`}
                      >
                        {clockTime(e.occurred_at)}
                      </td>
                    ) : null}
                    {show("actor") ? (
                      <td className="max-w-[174px] px-3">
                        <Actor actor={e.actor} role={e.actor_role} />
                      </td>
                    ) : null}
                    <td className="max-w-0 px-3">
                      <div
                        className="flex min-w-0 items-baseline text-sm text-foreground"
                        title={e.action}
                      >
                        <span className="min-w-0 truncate">
                          <PartsText parts={actionParts(e)} />
                        </span>
                        {e.sensitive ? (
                          <span className="shrink-0">
                            <SensitiveMark />
                          </span>
                        ) : null}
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
                      <td
                        className="whitespace-nowrap px-3 font-mono text-xs text-foreground-secondary"
                        title={
                          e.ip
                            ? undefined
                            : "Not recorded: this entry predates address recording, or no person made it"
                        }
                      >
                        {e.ip || "—"}
                      </td>
                    ) : null}
                    {show("result") ? (
                      <td className="px-3">
                        <ResultBadge result={e.result} />
                      </td>
                    ) : null}
                  </tr>
                  {isOpen ? (
                    <tr className="border-b border-border/60 bg-[color-mix(in_srgb,var(--primary)_6%,var(--card))] last:border-0">
                      <td className="shadow-[inset_3px_0_0_0_var(--primary)]" />
                      <td colSpan={span - 1} className="px-3 pt-3.5 pb-4">
                        <EntryDetail
                          entry={e}
                          chain={chain}
                          onTarget={onTarget}
                        />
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

/** One line of the Before → after panel. */
export type DiffLine = { sign: "+" | "-" | " "; text: string };

/**
 * The changed fields of an entry, as JSON lines: removed values with "-",
 * added values with "+", unchanged fields as context. Built only from the
 * before and after the server recorded; an entry without them has no diff.
 */
export function diffLines(
  before?: Record<string, unknown>,
  after?: Record<string, unknown>,
): DiffLine[] {
  const b = before ?? {};
  const a = after ?? {};
  const keys = [...new Set([...Object.keys(b), ...Object.keys(a)])].sort();
  const out: DiffLine[] = [{ sign: " ", text: "{" }];
  const fmt = (k: string, v: unknown, last: boolean) =>
    `  "${k}": ${JSON.stringify(v)}${last ? "" : ","}`;
  keys.forEach((k, idx) => {
    const last = idx === keys.length - 1;
    const inB = k in b;
    const inA = k in a;
    const same = inB && inA && JSON.stringify(b[k]) === JSON.stringify(a[k]);
    if (same) out.push({ sign: " ", text: fmt(k, a[k], last) });
    else {
      if (inB) out.push({ sign: "-", text: fmt(k, b[k], last) });
      if (inA) out.push({ sign: "+", text: fmt(k, a[k], last) });
    }
  });
  out.push({ sign: " ", text: "}" });
  return out;
}

/** The open row: what changed (before → after) or the detail as recorded,
 *  numbered line by line, beside the entry's place in the chain. */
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
  const [showRaw, setShowRaw] = useState(false);
  const names = useContext(NamesContext);
  const hasDiff = Boolean(e.before || e.after);
  // The raw JSON the server recorded, as lines — the "evidence" view.
  const rawLines: DiffLine[] = e.detail
    ? JSON.stringify(e.detail, null, 2)
        .split("\n")
        .map((text) => ({ sign: " " as const, text }))
    : [];
  // Structured view: one "k": value line per field, the shape of the diff view,
  // so a reader sees fields rather than a JSON blob. A scalar detail has no
  // fields, so it falls back to the raw form.
  const detailLines: DiffLine[] =
    e.detail && typeof e.detail === "object"
      ? Object.entries(e.detail)
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([k, v], i, arr) => ({
            sign: " " as const,
            text: `  "${k}": ${JSON.stringify(v)}${i < arr.length - 1 ? "," : ""}`,
          }))
      : rawLines;
  const lines: DiffLine[] = hasDiff
    ? diffLines(e.before, e.after)
    : showRaw
      ? rawLines
      : detailLines;
  const added = lines.filter((l) => l.sign === "+").length;
  const removed = lines.filter((l) => l.sign === "-").length;
  const short = (h?: string) =>
    h ? `sha256:${h.slice(0, 4)}…${h.slice(-4)}` : "—";
  // "Links to" only when the recorded check passed over this entry: a broken
  // or unchecked chain makes no such claim.
  const linked = chain?.verified && e.seq <= chain.head_seq;
  const client = clientName(e.user_agent);
  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,1fr)_280px] min-[1500px]:grid-cols-[minmax(0,1.5fr)_minmax(260px,1fr)]">
      <div className="overflow-hidden rounded-[10px] border border-border bg-card">
        <div className="flex flex-wrap items-center gap-2.5 border-b border-border bg-head px-3 py-2 text-[12.5px] text-foreground-secondary">
          {hasDiff ? (
            <>
              <FileDiff aria-hidden="true" className="size-3.5" />
              <b className="font-semibold text-foreground">Before → after</b>
              <span className="font-mono text-tone-success-fg">+{added}</span>
              <span className="font-mono text-tone-danger-fg">−{removed}</span>
              <span className="ml-auto text-muted-foreground">
                {added || removed
                  ? "Changed fields only, plus context"
                  : "Recorded state · nothing changed"}
              </span>
            </>
          ) : (
            <>
              <FileText aria-hidden="true" className="size-3.5" />
              <b className="font-semibold text-foreground">Detail</b>
              <span className="ml-auto flex items-center gap-2 text-muted-foreground">
                {rawLines.length > 0 ? (
                  <button
                    type="button"
                    className="text-[11.5px] text-primary no-underline hover:underline"
                    onClick={() => setShowRaw((s) => !s)}
                  >
                    {showRaw ? "Fields" : "Raw JSON"}
                  </button>
                ) : null}
                As recorded with the entry
              </span>
            </>
          )}
        </div>
        {lines.length > 0 ? (
          <pre className="m-0 overflow-x-auto py-1.5 font-mono text-[12.5px] leading-[1.65] text-foreground-secondary">
            {lines.map((l, i) => (
              <span
                key={i}
                data-sign={l.sign === " " ? undefined : l.sign}
                className={cn(
                  "grid grid-cols-[36px_18px_minmax(0,1fr)] pr-3 whitespace-pre",
                  l.sign === "+" &&
                    "bg-[color-mix(in_srgb,var(--tone-success-dot)_12%,transparent)] text-foreground",
                  l.sign === "-" &&
                    "bg-[color-mix(in_srgb,var(--tone-danger-dot)_12%,transparent)] text-foreground",
                )}
              >
                <span className="select-none pr-2 text-right text-muted-foreground opacity-80">
                  {i + 1}
                </span>
                <span
                  aria-hidden="true"
                  className={cn(
                    "select-none",
                    l.sign === "+" && "text-tone-success-fg",
                    l.sign === "-" && "text-tone-danger-fg",
                  )}
                >
                  {l.sign === " " ? "" : l.sign === "-" ? "−" : "+"}
                </span>
                <span>{l.text}</span>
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
          <dt className="text-muted-foreground">Entry</dt>
          <dd className="m-0 truncate font-mono text-xs text-foreground-secondary">
            #{e.seq}
          </dd>
          <dt className="text-muted-foreground">Action</dt>
          <dd
            className="m-0 truncate font-mono text-xs text-foreground-secondary"
            title={e.action}
          >
            {e.action}
          </dd>
          <dt className="text-muted-foreground">Hash</dt>
          <dd
            className="m-0 truncate font-mono text-xs text-foreground-secondary"
            title={e.row_hash}
          >
            {short(e.row_hash)}
          </dd>
          {e.prev_hash ? (
            <>
              <dt className="text-muted-foreground">Previous hash</dt>
              <dd
                className="m-0 truncate font-mono text-xs text-foreground-secondary"
                title={e.prev_hash}
              >
                {short(e.prev_hash)}
              </dd>
            </>
          ) : null}
          <dt className="text-muted-foreground">Chain</dt>
          <dd className="m-0 truncate">
            {linked ? (
              <span className="inline-flex items-center gap-[5px] font-medium text-tone-success-fg">
                <CircleCheck aria-hidden="true" className="size-3.5" />
                {e.seq > 1 ? `Links to #${e.seq - 1}` : "First entry"}
              </span>
            ) : (
              <span className="text-foreground-secondary">
                Not verified yet
              </span>
            )}
          </dd>
          <dt className="text-muted-foreground">When</dt>
          <dd className="m-0 truncate text-foreground">
            {fullTime(e.occurred_at)}
          </dd>
          <dt className="text-muted-foreground">Target</dt>
          <dd className="m-0 truncate text-foreground" title={e.target_id}>
            {auditTargetText(e, names) ?? "—"}
          </dd>
          {e.ip ? (
            <>
              <dt className="text-muted-foreground">IP address</dt>
              <dd className="m-0 truncate font-mono text-xs text-foreground-secondary">
                {e.ip}
              </dd>
            </>
          ) : null}
          {client ? (
            <>
              <dt className="text-muted-foreground">Client</dt>
              <dd className="m-0 truncate text-foreground" title={e.user_agent}>
                {client}
              </dd>
            </>
          ) : null}
          {e.hash_version === 1 ? (
            <>
              <dt className="text-muted-foreground">Recorded</dt>
              <dd className="m-0 text-foreground-secondary">
                Before roles, addresses and clients were stored
              </dd>
            </>
          ) : null}
        </dl>
        <div className="mt-3 flex flex-wrap gap-2">
          <InfoTooltip text="Copies this entry as JSON, including both hashes.">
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
            <InfoTooltip text="Shows every entry about this target, within the time window and filters already set.">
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
  const head = [
    "seq",
    "occurred_at",
    "actor",
    "action",
    "target_type",
    "target_id",
    "detail",
    "row_hash",
  ];
  const body = rows.map((e) =>
    [
      e.seq,
      e.occurred_at,
      e.actor ?? "",
      e.action,
      e.target_type ?? "",
      e.target_id ?? "",
      e.detail ?? "",
      e.row_hash,
    ]
      .map(csvCell)
      .join(","),
  );
  return [head.join(","), ...body].join("\n") + "\n";
}

function Target({ entry: e, inline }: { entry: AuditEntry; inline?: boolean }) {
  const names = useContext(NamesContext);
  const text = auditTargetText(e, names);
  if (!text) return <>—</>;
  if (inline) return <span title={e.target_id ?? text}>{text}</span>;
  return (
    <span
      className="block max-w-[150px] truncate min-[1500px]:max-w-[200px]"
      title={e.target_id ?? text}
    >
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
  state?: AuditVerification;
  error?: string;
}) {
  if (error) return <Notice tone="warning">Could not verify: {error}</Notice>;
  if (!state) return null;

  if (!state.verified) {
    return (
      <Notice>
        The hash chain does not verify after #{state.head_seq.toLocaleString()}
        {state.detail ? `: ${state.detail}` : ""}. Entries after that point
        can&apos;t be trusted. This is append-only storage, so the likely causes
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
      <ShieldCheck
        aria-hidden="true"
        className="size-3.5 text-tone-success-dot"
      />
      Hash chain verified at {checkedAt(state.verified_at)} —{" "}
      {state.rows_checked.toLocaleString()}{" "}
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
