import { useEffect, useState, type ReactNode } from "react";
import {
  AlertTriangle,
  Calendar,
  ChevronDown,
  CircleCheck,
  CirclePlus,
  History,
  RefreshCw,
  Search,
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
  const [filters, setFilters] = useState<AuditQuery>({});
  const [windowHours, setWindowHours] = useState(24 * 7);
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

  const query: AuditQuery = { ...filters, since, limit: PAGE };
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

  const header = (withActions: boolean) => (
    <PageHeader
      title="Audit log"
      description={
        withActions
          ? "Every administrative action, hash-chained in the order it happened. Append-only: the application role cannot update or delete a row."
          : undefined
      }
      actions={
        withActions ? (
          <InfoTooltip text="Reads the entries again and re-runs the hash-chain check, so the count it verified matches the list.">
            <Button
              intent="refresh"
              onClick={() => {
                // Both, not just the list: the chain statement names how many
                // entries it verified, and one left behind the list reads as
                // "20 verified" beside 23 rows.
                log.reload();
                chain.reload();
              }}
            >
              <RefreshCw aria-hidden="true" />
              Refresh
            </Button>
          </InfoTooltip>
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

  const rows = [...(log.data?.entries ?? []), ...extraPages];
  const cursor =
    extraPages.length > 0
      ? extraPages[extraPages.length - 1]!.seq
      : log.data?.nextBefore;
  const more = Boolean(cursor) && rows.length > 0 && rows.length % PAGE === 0;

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

  const filtered = Object.values(filters).some(Boolean) || windowHours > 0;
  const windowLabel =
    WINDOWS.find((w) => w.hours === windowHours)?.label ?? "All time";
  const firstLoad = log.loading && !log.data;

  const actors = new Set(rows.map((e) => e.actor ?? "")).size;
  const actionKinds = new Set(rows.map((e) => e.action)).size;
  const cells: StatCell[] = [
    {
      key: "entries",
      icon: <History aria-hidden="true" />,
      tileTone: "sky",
      valueLabel: `${rows.length.toLocaleString()}${more ? "+" : ""}`,
      label: `entries loaded · ${windowLabel.toLowerCase()}`,
      hint: more
        ? "Entries on this page so far; older ones load 100 at a time with Load older."
        : "Every entry that matches the filters below.",
    },
    {
      key: "actors",
      icon: <Users aria-hidden="true" />,
      tileTone: "indigo",
      value: actors,
      label: actors === 1 ? "person or job" : "people and jobs",
      hint: "Distinct actors among the entries loaded; a scheduled job such as the retention sweep counts as one.",
    },
    {
      key: "actions",
      icon: <Tags aria-hidden="true" />,
      tileTone: "orange",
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

      <ChainState state={chain.data} error={chain.error} />

      {log.error ? (
        <motion.div
          variants={StaggerChildVariants}
          className="rounded-lg border border-border bg-card shadow-sm"
        >
          <ErrorState what="the audit log" onRetry={log.reload} hint={log.error} />
        </motion.div>
      ) : (
        <motion.div variants={StaggerChildVariants} className="flex min-w-0 flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <label className="relative">
              <span className="sr-only">Who</span>
              <Search
                size={14}
                aria-hidden="true"
                className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground"
              />
              <input
                type="text"
                aria-label="Who"
                placeholder="Who: exact email"
                value={filters.actor ?? ""}
                onChange={(e) =>
                  setFilters((f) => ({
                    ...f,
                    actor: e.target.value || undefined,
                  }))
                }
                className="h-[34px] w-[280px] max-w-full rounded-md border border-input bg-card pl-8 pr-3 text-[13px] text-foreground outline-none placeholder:text-muted-foreground focus-visible:ring-2 focus-visible:ring-ring"
              />
            </label>

            <SelectFacet
              label="Action"
              value={filters.action ?? ""}
              shown={filters.action}
              onChange={(v) =>
                setFilters((f) => ({ ...f, action: v || undefined }))
              }
            >
              <option value="">Any</option>
              {(actions.data ?? []).map((a) => (
                <option key={a} value={a}>
                  {a}
                </option>
              ))}
            </SelectFacet>

            {filtered || filters.actor ? (
              <InfoTooltip text="Clears the action and who filters and shows all time.">
                <Button
                  variant="ghost"
                  size="sm"
                  className="text-foreground-secondary"
                  onClick={() => {
                    setFilters({});
                    setWindowHours(0);
                  }}
                >
                  Clear
                  <X aria-hidden="true" />
                </Button>
              </InfoTooltip>
            ) : null}

            <span className="ml-auto" aria-hidden="true" />

            <label className="relative inline-flex h-[30px] items-center gap-1.5 rounded-md border border-border bg-card px-2.5 text-[12.5px] font-medium text-foreground focus-within:ring-2 focus-within:ring-ring">
              <Calendar aria-hidden="true" className="size-3.5 text-muted-foreground" />
              <span>{windowLabel}</span>
              <ChevronDown aria-hidden="true" className="size-3.5 text-muted-foreground" />
              <select
                aria-label="When"
                value={windowHours}
                onChange={(e) => setWindowHours(Number(e.target.value))}
                className="absolute inset-0 cursor-pointer opacity-0"
              >
                {WINDOWS.map((w) => (
                  <option key={w.label} value={w.hours}>
                    {w.label}
                  </option>
                ))}
              </select>
            </label>
          </div>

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
              <AuditTable rows={rows} />
            )}
          </div>

          {!firstLoad ? (
            <div className="flex flex-wrap items-center justify-between gap-3 px-1 text-[13px] text-muted-foreground">
              <span>
                Showing {rows.length.toLocaleString()}
                {more ? "+" : ""} {rows.length === 1 ? "entry" : "entries"} ·{" "}
                {windowLabel.toLowerCase()}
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
      icon: <AlertTriangle aria-hidden="true" />,
      tileTone: "orange",
      valueLabel: "Not checked",
      label: "the chain check failed",
      hint: `Could not verify: ${error}`,
    };
  }
  if (!state) {
    return {
      key: "chain",
      icon: <ShieldCheck aria-hidden="true" />,
      tileTone: "sky",
      valueLabel: "Checking…",
      label: "hash chain",
    };
  }
  if (!state.verified) {
    return {
      key: "chain",
      icon: <AlertTriangle aria-hidden="true" />,
      tileTone: "orange",
      valueLabel: "Broken",
      label: `after ${entries}`,
      hint: "The hash chain does not verify; see the notice below the summary.",
    };
  }
  if (n === 0) {
    return {
      key: "chain",
      icon: <ShieldCheck aria-hidden="true" />,
      tileTone: "sky",
      valueLabel: "Nothing yet",
      label: "no chain to verify",
      hint: "Nothing has been recorded yet, so there is no chain to verify.",
    };
  }
  return {
    key: "chain",
    icon: <CircleCheck aria-hidden="true" />,
    tileTone: "emerald",
    valueLabel: "Verified",
    label: `${entries} checked`,
    hint: `Hash chain verified — ${entries}, each one covering the hash of the one before it.`,
  };
}

/**
 * A filter shaped like the data table's facet button (dashed until a value
 * is chosen, then solid teal with the value inside), over a native select,
 * so it keeps the select's keyboard and screen-reader behaviour.
 */
function SelectFacet({
  label,
  value,
  shown,
  onChange,
  children,
}: {
  label: string;
  value: string;
  shown?: string;
  onChange: (value: string) => void;
  children: ReactNode;
}) {
  const applied = Boolean(shown);
  return (
    <label
      data-facet={label.toLowerCase()}
      data-applied={applied || undefined}
      className={cn(
        "relative inline-flex h-[34px] max-w-full items-center gap-1.5 rounded-md border px-2.5 text-[13px] focus-within:ring-2 focus-within:ring-ring",
        applied
          ? "border-primary bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))]"
          : "border-dashed border-input bg-card hover:bg-muted/40",
      )}
    >
      <CirclePlus aria-hidden="true" className="size-3.5 text-muted-foreground" />
      <span className={cn("font-medium", applied ? "text-foreground" : "text-foreground-secondary")}>
        {label}
      </span>
      {applied ? (
        <span className="max-w-[220px] truncate rounded-[6px] bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] px-1.5 py-0.5 text-[12px] text-foreground">
          {shown}
        </span>
      ) : null}
      <ChevronDown aria-hidden="true" className="size-3 text-muted-foreground" />
      <select
        aria-label={label}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="absolute inset-0 cursor-pointer opacity-0"
      >
        {children}
      </select>
    </label>
  );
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

const TH =
  "h-[42px] px-3 text-left align-middle font-sans text-xs font-semibold tracking-normal normal-case text-foreground-secondary";

/** Every loaded entry, newest first, grouped under a row per day. */
function AuditTable({ rows }: { rows: AuditEntry[] }) {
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
      <ul aria-label="Audit entries">
        {groups.map((g) => (
          <li key={g.day + g.entries[0]!.seq}>
            <div className="sticky top-0 border-b border-border bg-head px-4 py-2 text-xs font-semibold text-foreground-secondary">
              {g.day}
            </div>
            <ul>
              {g.entries.map((e) => (
                <li
                  key={e.seq}
                  className="flex flex-col gap-1 border-b border-border/60 px-4 py-3 last:border-0"
                >
                  <div className="flex items-baseline justify-between gap-3">
                    <span className="font-medium text-foreground">{e.action}</span>
                    <span
                      className="shrink-0 font-mono text-[11.5px] text-muted-foreground"
                      title={`row hash ${e.row_hash}`}
                    >
                      #{e.seq}
                    </span>
                  </div>
                  <div className="text-[13px] text-foreground-secondary">
                    {e.actor || "system"} ·{" "}
                    <span title={absoluteTime(e.occurred_at)}>
                      {relativeTime(e.occurred_at)}
                    </span>{" "}
                    · <Target entry={e} />
                  </div>
                  {describeDetail(e.detail) ? (
                    <div className="text-[12.5px] [overflow-wrap:anywhere] text-muted-foreground">
                      {describeDetail(e.detail)}
                    </div>
                  ) : null}
                </li>
              ))}
            </ul>
          </li>
        ))}
      </ul>
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[860px] border-collapse text-sm">
        <thead>
          <tr className="bg-head">
            <th scope="col" className={cn(TH, "w-16 pl-4")}>#</th>
            <th scope="col" className={cn(TH, "w-28")}>When</th>
            <th scope="col" className={TH}>Who</th>
            <th scope="col" className={TH}>Action and detail</th>
            <th scope="col" className={cn(TH, "pr-4")}>Target</th>
          </tr>
        </thead>
        {groups.map((g) => (
          <tbody key={g.day + g.entries[0]!.seq}>
            <tr>
              <th
                scope="colgroup"
                colSpan={5}
                className="h-[34px] border-y border-border bg-head px-4 text-left font-sans text-xs font-semibold tracking-normal normal-case text-foreground-secondary"
              >
                {g.day}
              </th>
            </tr>
            {g.entries.map((e) => (
              <tr
                key={e.seq}
                className="h-[54px] border-b border-border/60 transition-colors last:border-0 hover:bg-muted/60"
              >
                <td
                  className="px-3 pl-4 font-mono text-[12px] tabular-nums text-muted-foreground"
                  title={`row hash ${e.row_hash}`}
                >
                  {e.seq}
                </td>
                <td
                  className="whitespace-nowrap px-3 text-[13px] tabular-nums text-foreground"
                  title={`${absoluteTime(e.occurred_at)} · ${relativeTime(e.occurred_at)}`}
                >
                  {clockTime(e.occurred_at)}
                </td>
                <td className="w-[210px] max-w-[240px] px-3">
                  <Actor actor={e.actor} />
                </td>
                <td className="px-3 py-2">
                  <div className="text-[13.5px] font-medium text-foreground">
                    {e.action}
                  </div>
                  {describeDetail(e.detail) ? (
                    <div className="mt-0.5 text-[12.5px] [overflow-wrap:anywhere] text-muted-foreground">
                      {describeDetail(e.detail)}
                    </div>
                  ) : null}
                </td>
                <td className="w-[220px] max-w-[220px] px-3 pr-4 text-[13px] text-foreground-secondary">
                  <Target entry={e} block />
                </td>
              </tr>
            ))}
          </tbody>
        ))}
      </table>
    </div>
  );
}

function Target({ entry: e, block }: { entry: AuditEntry; block?: boolean }) {
  if (!e.target_type) return <>—</>;
  return (
    <>
      {e.target_type}
      {e.target_id ? (
        block ? (
          <div
            className="truncate font-mono text-[11.5px] text-muted-foreground"
            title={e.target_id}
          >
            {e.target_id}
          </div>
        ) : (
          <span className="font-mono text-[11.5px]" title={e.target_id}>
            {" "}
            {e.target_id}
          </span>
        )
      ) : null}
    </>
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
