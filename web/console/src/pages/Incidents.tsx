import { useEffect, useMemo, useRef, useState } from "react";
import { Navigate, Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  ArrowDown,
  ChevronRight,
  ChevronsUpDown,
  CircleCheck,
  ClockExclamationPoint,
  Download,
  Keyboard,
  ListChecks,
  Search,
  ShieldAlert,
  SlidersHorizontal,
  Trash2,
  UserX,
  X,
} from "lucide-react";
import {
  api,
  INCIDENT_CHANGED,
  isIncidentChanged,
  type Incident,
  type SessionInfo,
} from "../lib/api";
import { incidentRef } from "../lib/api-p2";
import {
  absoluteTime,
  bandOf,
  channelLabel,
  relativeTime,
  shortPath,
} from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { OrgFilter, hasOrgFilter } from "../components/OrgFilter";
import type { OrgAssignment } from "../lib/platformGaps";
import {
  BulkBar,
  NeedsDecisionStrip,
  TrustedActivityView,
  TuningView,
} from "../components/inbox";
import { Badge } from "@/components/ui/badge";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
} from "@/components/ui/select";
import { Notice, RiskBadge, Segmented, StatusBadge } from "../components/ui";
import { usePlanIncludes } from "../components/PlanNotice";
import { LegalHoldBanner } from "../components/LegalHold";
import { autoTicketPossible } from "../lib/autoTicket";
import {
  INBOX_TABS,
  allVisibleSelected,
  filterQueue,
  QUEUE_PAGE,
  inboxApi,
  isOverdue,
  pruneSelection,
  serverStatus,
  statusCounts,
  tagCounts,
  tagsInSelection,
  toggleAllVisible,
  toggleSelected,
  type InboxTab,
} from "../lib/inbox";
import { displayUser, userContext } from "../lib/people";
import { UserName } from "../components/UserName";
import { RepeatBadge } from "../components/RepeatBadge";
import { AttributedUnverifiedMailbox } from "../components/UnverifiedMailbox";
import { Button, buttonVariants } from "@/components/ui/button";
import { StatusChip } from "@/components/ui/status-chip";
import { PageHeader } from "../components/PageHeader";
import { StatBand } from "../components/StatBand";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { ChannelIcon } from "../components/ChannelIcon";
import { cn } from "@/lib/utils";
import { useMediaQuery } from "@/lib/useMediaQuery";
import { saveText } from "../lib/reportPacks";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Input } from "@/components/ui/input";
import { InfoTooltip } from "../components/InfoTooltip";
import {
  incidentPath,
  incidentSentence,
  matchesQueueSearch,
  moveCursor,
  queueCsv,
  rememberQueue,
  queueSort,
  readQueueUrl,
  readSavedViews,
  riskFloor,
  slaCell,
  upsertSavedView,
  viewToUrlState,
  writeQueueUrl,
  writeSavedViews,
  type QueueRisk,
  type QueueSort,
  type QueueTab,
  type QueueUrlState,
  type SavedView,
} from "../lib/incidentQueue";
import {
  OPEN_INCIDENT_STATUSES,
  incidentIsOpen,
} from "../lib/incidentLifecycle";

type View = "queue" | "tuning" | "trusted";

const VIEWS: readonly { value: View; label: string }[] = [
  { value: "queue", label: "Queue" },
  { value: "tuning", label: "Tuning" },
  { value: "trusted", label: "Trusted activity" },
];

/**
 * The triage inbox: one page an analyst clears a day's queue from.
 *
 * Status tabs with counts for the whole tenant, a strip of requests waiting
 * on a decision, multi-select with bulk assign, resolve and tag, and a
 * slide-out preview of one incident with its policy events and one-click
 * actions (the same actions the full page at /incidents/:id offers). Two
 * more views sit beside the queue: Tuning, which turns false positives into
 * concrete policy changes, and Trusted activity, the destinations whose
 * events are recorded but open no incident.
 */
export function Incidents({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [params, setParams] = useSearchParams();
  // The old deep link, /incidents?id=<id> (the command palette, notification
  // e-mails, bookmarks), opens the incident's own page; the rest of the
  // address is kept as the way back to the queue.
  const linkedId = params.get("id");
  if (linkedId) {
    const rest = new URLSearchParams(params);
    rest.delete("id");
    rememberQueue(rest.toString() ? `?${rest.toString()}` : "");
    return <Navigate to={incidentPath(linkedId)} replace />;
  }
  const view: View =
    params.get("view") === "tuning"
      ? "tuning"
      : params.get("view") === "trusted"
        ? "trusted"
        : "queue";
  const setView = (v: View) => {
    const next = new URLSearchParams(params);
    if (v === "queue") next.delete("view");
    else next.set("view", v);
    setParams(next, { replace: true });
  };
  return (
    <IncidentsPage
      session={session}
      onUnauthenticated={onUnauthenticated}
      view={view}
      setView={setView}
    />
  );
}

function IncidentsPage({
  session,
  onUnauthenticated,
  view,
  setView,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
  view: View;
  setView: (v: View) => void;
}) {
  // Bumped when an entry is trusted from another view, so the list reloads.
  const [trustedVersion, setTrustedVersion] = useState(0);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title="Incidents"
        description="Grouped by person, channel and policy within an hour: one burst is one incident."
        actions={
          <>
            {view === "queue" ? (
              <>
                <InfoTooltip text="The keys that move through the queue and act on the highlighted incident.">
                  <Button
                    type="button"
                    variant="outline"
                    intent="help"
                    className="[@media(pointer:coarse)]:hidden"
                    onClick={() => setShortcutsOpen(true)}
                  >
                    <Keyboard aria-hidden="true" />
                    Shortcuts
                  </Button>
                </InfoTooltip>
                <SavedViews session={session} />
              </>
            ) : null}
            <Segmented
              label="Incidents view"
              value={view}
              onChange={setView}
              options={VIEWS}
            />
          </>
        }
      />
      <ShortcutsDialog
        open={shortcutsOpen}
        onOpenChange={setShortcutsOpen}
        canTriage={session.role !== "auditor"}
      />
      <LegalHoldBanner onUnauthenticated={onUnauthenticated} />
      {view === "queue" ? (
        <Queue
          session={session}
          onUnauthenticated={onUnauthenticated}
          onShortcuts={() => setShortcutsOpen(true)}
        />
      ) : view === "tuning" ? (
        <TuningView
          session={session}
          onTrusted={() => setTrustedVersion((n) => n + 1)}
        />
      ) : (
        <TrustedActivityView session={session} version={trustedVersion} />
      )}
    </div>
  );
}

/** Loads the first `pages` pages of one status tab, in order, as one list,
 *  with the server's counts from the first page. */
async function loadQueuePages(
  tab: QueueTab,
  pages: number,
  org: OrgAssignment = {},
) {
  const status = serverStatus(tab);
  const scoped = hasOrgFilter(org) ? { org } : {};
  const first = await inboxApi.incidents({ status, ...scoped });
  const incidents = [...first.incidents];
  for (
    let p = 1;
    p < pages && incidents.length < (first.queue?.matching ?? 0);
    p++
  ) {
    const next = await inboxApi.incidents({
      status,
      offset: incidents.length,
      ...scoped,
    });
    if (next.incidents.length === 0) break;
    incidents.push(...next.incidents);
  }
  return { tab, pages, incidents, counts: first.counts, queue: first.queue };
}

/** The bordered 34 px filter control of the mockup's filter row. */
const FSEL =
  "relative inline-flex h-[34px] items-center gap-1.5 rounded-md border border-input bg-card px-2.5 text-[13px] text-foreground-secondary";

/** The status segments: Open (every status but resolved) first, as the
 *  mockup opens on it, then each status. */
const QUEUE_SEGMENTS: readonly { value: QueueTab; label: string }[] = [
  { value: "open", label: "Open" },
  ...INBOX_TABS,
];

/** The Risk select's floors, the mockup's Any / Critical / High / Medium /
 *  Low as "at least" steps (lib/incidentQueue RISK_MIN). */
const RISK_CHOICES: readonly {
  value: QueueRisk;
  label: string;
  short: string;
}[] = [
  { value: "critical", label: "Critical (80+)", short: "Critical" },
  { value: "high", label: "High and above (60+)", short: "≥ High" },
  { value: "medium", label: "Medium and above (40+)", short: "≥ Medium" },
  { value: "low", label: "Low and above (20+)", short: "≥ Low" },
];

/** True when a key press is typing, not a shortcut. */
function typingTarget(t: EventTarget | null): boolean {
  if (!(t instanceof HTMLElement)) return false;
  return (
    t.isContentEditable ||
    ["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName) ||
    !!t.closest("[role=dialog], [role=menu], [role=listbox]")
  );
}

function Queue({
  session,
  onUnauthenticated,
  onShortcuts,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
  onShortcuts: () => void;
}) {
  // Every filter lives in the address (FUNCTIONAL: useSearchParams), so a
  // link or a reload opens the same view. ?overdue=1 with no ?status= is
  // the Overview's link: All, overdue only.
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const filters = readQueueUrl(params);
  const {
    status: tab,
    overdue: overdueOnly,
    tag,
    assignee,
    channel,
    sort,
  } = filters;
  const floor = riskFloor(filters.risk);
  const user = filters.user ?? "";
  const search = filters.q ?? "";
  const setFilters = (patch: Partial<QueueUrlState>) =>
    setParams(writeQueueUrl(params, { ...filters, ...patch }), {
      replace: true,
    });

  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [error, setError] = useState<string | undefined>();
  const [done, setDone] = useState<string | undefined>();
  // The J / K highlight, an index into the rows shown.
  const [cursor, setCursor] = useState(-1);
  // Below 900 px rows are cards; the checkboxes come out in Select mode.
  const cards = useMediaQuery("(max-width: 899.98px)");
  const [selecting, setSelecting] = useState(false);

  // How many 500-row pages of this status are loaded: "Load more" adds one.
  // The server pages the queue per status, so the Open tab is never cut
  // short by a backlog of resolved cases.
  const [pages, setPages] = useState(1);
  // The tenant structure as filter dimensions (PRD 15).
  const [org, setOrg] = useState<OrgAssignment>({});
  const incidents = useAsync(
    () => loadQueuePages(tab, pages, org),
    [tab, pages, org],
    {
      onUnauthenticated,
      refreshMs: 30_000,
    },
  );
  // "A" on an incident someone else owns asks first (I-2).
  const [takeOver, setTakeOver] = useState<Incident | undefined>();
  const ticketing = useAsync(
    () => api.ticketing().catch(() => ({ destinations: [] })),
    [],
  );
  const ticketingIncluded = usePlanIncludes("ticketing");
  const autoTicket = autoTicketPossible(
    ticketing.data?.destinations ?? [],
    ticketingIncluded,
  );

  // An auditor reads everything and changes nothing.
  const canTriage = session.role !== "auditor";

  // Rows loaded for another tab are not this tab's: until the new tab's
  // page arrives the table shows the skeleton, not a misleading empty state.
  const fresh = incidents.data?.tab === tab;
  const all = useMemo(
    () => (fresh ? (incidents.data?.incidents ?? []) : []),
    [incidents.data, fresh],
  );
  const counts = statusCounts(all, incidents.data?.counts);
  const matching = incidents.data?.queue?.matching;
  const capped = fresh && matching !== undefined && all.length < matching;
  const tags = useMemo(() => tagCounts(all), [all]);
  // The assignee and channel choices come from the incidents loaded: the
  // people who own one, and the channels that opened one.
  const assignees = useMemo(() => {
    const m = new Map<string, string>();
    for (const i of all) {
      if (i.assigned_to && i.assigned_to !== session.user_id)
        m.set(i.assigned_to, i.assigned_email || i.assigned_to.slice(0, 8));
    }
    return [...m.entries()].sort((a, b) => a[1].localeCompare(b[1]));
  }, [all, session.user_id]);
  const channels = useMemo(
    () =>
      [
        ...new Set(all.map((i) => i.channel).filter((c): c is string => !!c)),
      ].sort(),
    [all],
  );
  const rows = queueSort(
    filterQueue(all, {
      tab,
      highOnly: false,
      overdueOnly,
      tag,
      assignee,
      selfId: session.user_id,
      channel,
      user,
    }).filter(
      (i) =>
        (floor === undefined || i.risk_score >= floor) &&
        matchesQueueSearch(i, search),
    ),
    sort,
  );
  const visibleIds = rows.map((r) => r.id);
  // A bulk action acts on what is on screen: a row that left the view is
  // dropped from the selection rather than acted on unseen.
  const selection = pruneSelection(checked, visibleIds);

  const reload = () => incidents.reload();
  // The person filter counts: "People with the most risk" links here with
  // only ?user= set, and then the empty state must say a filter hid the rows
  // and "Clear filters" must be offered.
  const anyFilter =
    !!filters.risk ||
    overdueOnly ||
    !!tag ||
    !!assignee ||
    !!channel ||
    !!user ||
    !!search.trim();

  /** Assigns to me, naming the owner this page last saw, so a stale queue
   *  cannot take a case from someone who picked it up meanwhile. */
  const assignToMe = (row: Incident) => {
    setError(undefined);
    api
      .assignIncident(row.id, session.user_id, {
        assigned_to: row.assigned_to ?? null,
      })
      .then(
        () => {
          setDone(`Assigned ${incidentRef(row)} to you.`);
          incidents.reload();
        },
        (err: unknown) => {
          if (isIncidentChanged(err)) {
            setError(
              `${INCIDENT_CHANGED}: ${incidentRef(row)} was not reassigned. The queue has been reloaded; check it and try again.`,
            );
            incidents.reload();
            return;
          }
          setError(err instanceof Error ? err.message : "Could not assign");
        },
      );
  };

  const exportCsv = () => {
    const stamp = new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-");
    saveText(`incidents-${tab}-${stamp}.csv`, queueCsv(rows), "text/csv");
  };

  /** Opens an incident's page, remembering this view for the way back. */
  const open = (id: string, state?: { resolve?: boolean }) => {
    rememberQueue(params.toString() ? `?${params.toString()}` : "");
    navigate(incidentPath(id), { state });
  };

  // J / K move the highlight, X ticks it, Enter or O opens it, A assigns it
  // to you, R opens it at the resolve dialog, ? lists the keys. Never while
  // typing or while a dialog or menu is open.
  const keyState = useRef({
    rows,
    cursor,
    canTriage: false,
    selection,
    assignToMe,
  });
  keyState.current = { rows, cursor, canTriage, selection, assignToMe };
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey || typingTarget(e.target)) return;
      const k = keyState.current;
      const key = e.key.toLowerCase();
      const row = k.rows[k.cursor];
      if (key === "j" || key === "k") {
        e.preventDefault();
        const next = moveCursor(k.cursor, key, k.rows.length);
        setCursor(next);
        const id = k.rows[next]?.id;
        if (id)
          document
            .querySelector(`[data-incident-row="${CSS.escape(id)}"]`)
            ?.scrollIntoView?.({ block: "nearest" });
      } else if ((key === "enter" || key === "o") && row) {
        e.preventDefault();
        open(row.id);
      } else if (key === "x" && row && k.canTriage) {
        e.preventDefault();
        setChecked(toggleSelected(k.selection, row.id));
      } else if (key === "a" && row && k.canTriage) {
        e.preventDefault();
        if (row.assigned_to === session.user_id) {
          setError(undefined);
          setDone(`${incidentRef(row)} is already yours.`);
        } else if (row.assigned_to) {
          // Someone else owns it: a stray key must not take it from them.
          setTakeOver(row);
        } else {
          k.assignToMe(row);
        }
      } else if (key === "r" && row && k.canTriage) {
        e.preventDefault();
        open(row.id, { resolve: true });
      } else if (e.key === "?") {
        e.preventDefault();
        onShortcuts();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.user_id, params]);

  // The band: the server's own whole-workspace counts (status counts, and
  // the open incidents past SLA or unowned), never just the page loaded.
  const openCount = OPEN_INCIDENT_STATUSES.reduce((n, s) => n + counts[s], 0);
  const queueCounts = incidents.data?.queue;
  const overdue =
    queueCounts?.overdue ?? all.filter((i) => isOverdue(i)).length;
  const unassigned =
    queueCounts?.unassigned ??
    all.filter((i) => incidentIsOpen(i.status) && !i.assigned_to).length;
  const bandLoading = incidents.loading && !incidents.data;
  // A failed load has no figures: the band and the tabs show "—", never a
  // reassuring 0 (I-5).
  const failed = !!incidents.error && !incidents.data;
  const figure = (n: number) => (failed ? { valueLabel: "—" } : { value: n });
  const activeRow = rows[cursor];
  // The footer counts what is on screen: a filtered, empty view must not
  // read "4 open · 4 overdue" (I-6 low); the band keeps the workspace's.
  const overdueInView = rows.filter((i) => isOverdue(i)).length;

  /** A sortable header: the default order, or this column's, toggled. */
  const sortHeader = (label: string, key: QueueSort, hint: string) => (
    <button
      type="button"
      className="inline-flex items-center gap-1 font-semibold hover:text-foreground"
      aria-label={`${label}: ${sort === key ? "sorted, click for the default order" : "sort by this column"}`}
      title={hint}
      onClick={() => setFilters({ sort: sort === key ? "default" : key })}
    >
      {label}
      {sort === key ? (
        <ArrowDown size={13} aria-hidden="true" className="text-primary" />
      ) : (
        <ChevronsUpDown size={13} aria-hidden="true" className="opacity-60" />
      )}
    </button>
  );

  return (
    <>
      <OrgFilter value={org} onChange={setOrg} />
      <StatBand
        className="mb-1"
        loading={bandLoading}
        cells={[
          {
            key: "open",
            icon: <ShieldAlert size={18} />,
            tileTone: "high",
            ...figure(openCount),
            label: "open",
            hint: "Incidents still being worked: new, triaged, investigating, waiting on someone and escalated, across the whole workspace.",
            to: "/incidents?status=open",
          },
          {
            key: "overdue",
            icon: <ClockExclamationPoint size={18} />,
            tileTone: "danger",
            ...figure(overdue),
            label: "past SLA",
            hint: "Open incidents whose SLA deadline has passed, across the whole workspace.",
            to: "/incidents?overdue=1",
          },
          {
            key: "unassigned",
            icon: <UserX size={18} />,
            tileTone: "amber",
            ...figure(unassigned),
            label: "unassigned",
            hint: "Open incidents nobody owns yet, across the whole workspace.",
            to: "/incidents?status=open&assignee=none",
          },
          {
            key: "resolved",
            icon: <CircleCheck size={18} />,
            tileTone: "c2",
            ...figure(counts.resolved + counts.closed),
            label: "resolved",
            hint: "Incidents resolved with a verdict, including those since closed, across the whole workspace.",
          },
        ]}
      />

      <NeedsDecisionStrip session={session} />

      {error ? <Notice>{error}</Notice> : null}
      {done ? (
        <div
          className="flex flex-wrap items-center gap-2 rounded-md border border-tone-success-dot/40 bg-tone-success-bg px-3 py-2 text-sm text-tone-success-fg"
          role="status"
        >
          {done}{" "}
          <button
            type="button"
            className={buttonVariants({ variant: "link" })}
            onClick={() => setDone(undefined)}
          >
            dismiss
          </button>
        </div>
      ) : null}

      <div className="-mb-1 flex flex-wrap items-center gap-2">
        <Segmented
          kind="tabs"
          label="Filter by status"
          value={tab}
          onChange={(t) => {
            setFilters({ status: t });
            setChecked(new Set());
            setCursor(-1);
            setPages(1);
          }}
          options={QUEUE_SEGMENTS.map((t) => ({
            ...t,
            label: t.value === "waiting" ? "Waiting" : t.label,
            count: failed
              ? undefined
              : t.value === "open"
                ? openCount
                : counts[t.value as InboxTab],
          }))}
        />
        <InfoTooltip text="Finds incidents among those loaded by INC number, person as shown, device, file, policy, channel, owner or tag; every word must match.">
          <label className={cn(FSEL, "w-[220px] max-sm:w-full")}>
            <Search size={14} aria-hidden="true" />
            <input
              type="search"
              aria-label="Search incidents"
              placeholder="Search INC, person, device…"
              className="min-w-0 flex-1 bg-transparent text-foreground outline-none placeholder:text-muted-foreground"
              value={search}
              maxLength={200}
              onChange={(e) => {
                setFilters({ q: e.target.value });
                setCursor(-1);
              }}
            />
          </label>
        </InfoTooltip>
        <Select
          value={filters.risk || "__all__"}
          onValueChange={(v) =>
            setFilters({ risk: (v === "__all__" ? "" : v) as QueueRisk })
          }
        >
          <SelectTrigger
            size="sm"
            aria-label="Filter by risk"
            className={FSEL}
          >
            <span>Risk</span>
            <b className="font-medium text-foreground">
              {RISK_CHOICES.find((r) => r.value === filters.risk)?.short ?? "Any"}
            </b>
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="__all__">Any</SelectItem>
            {RISK_CHOICES.map((r) => (
              <SelectItem key={r.value} value={r.value}>
                {r.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select
          value={assignee || "__all__"}
          onValueChange={(v) =>
            setFilters({ assignee: v === "__all__" ? "" : v })
          }
        >
          <SelectTrigger
            size="sm"
            aria-label="Filter by assignee"
            className={FSEL}
          >
            <span>Assignee</span>
            <b className="max-w-[140px] truncate font-medium text-foreground">
              {assignee === "me"
                ? "Me"
                : assignee === "none"
                  ? "Unassigned"
                  : assignee
                    ? (assignees.find(([id]) => id === assignee)?.[1] ??
                      "Someone")
                    : "Anyone"}
            </b>
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="__all__">Anyone</SelectItem>
            <SelectItem value="me">Assigned to me</SelectItem>
            <SelectItem value="none">Unassigned</SelectItem>
            {assignees.map(([id, label]) => (
              <SelectItem key={id} value={id}>
                {label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select
          value={channel || "__all__"}
          onValueChange={(v) =>
            setFilters({ channel: v === "__all__" ? "" : v })
          }
        >
          <SelectTrigger
            size="sm"
            aria-label="Filter by channel"
            className={FSEL}
          >
            <span>Channel</span>
            <b className="font-medium text-foreground">
              {channel ? channelLabel(channel) : "Any"}
            </b>
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="__all__">Any</SelectItem>
            {(channel && !channels.includes(channel)
              ? [...channels, channel]
              : channels
            ).map((c) => (
              <SelectItem key={c} value={c}>
                {channelLabel(c)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {tags.length > 0 || tag ? (
          <Select
            value={tag || "__all__"}
            onValueChange={(v) => setFilters({ tag: v === "__all__" ? "" : v })}
          >
            <SelectTrigger
              size="sm"
              aria-label="Filter by tag"
              className={FSEL}
            >
              <span>Tag</span>
              <b className="font-medium text-foreground">{tag || "Any"}</b>
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__all__">Any tag</SelectItem>
              {tags.map((t) => (
                <SelectItem key={t.tag} value={t.tag}>
                  {t.tag} ({t.count})
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        ) : null}
        <InfoTooltip
          text={
            overdueOnly
              ? "Showing only open incidents past their SLA; click to show all again."
              : "Show only open incidents past their SLA deadline."
          }
        >
          <button
            type="button"
            aria-pressed={overdueOnly}
            onClick={() => setFilters({ overdue: !overdueOnly })}
            className={cn(
              "inline-flex h-[30px] items-center gap-1.5 rounded-full border px-2.5 text-xs font-medium",
              overdueOnly
                ? "border-ring bg-selection text-selection-foreground"
                : "border-dashed border-input bg-card text-foreground-secondary hover:bg-muted",
            )}
          >
            <ClockExclamationPoint size={13} aria-hidden="true" />
            Overdue only
            {overdueOnly ? <X size={13} aria-hidden="true" /> : null}
          </button>
        </InfoTooltip>
        {user ? (
          // From the Overview's "People with the most risk": the incidents
          // of the one person a row named, matched on the name as shown.
          <button
            type="button"
            aria-pressed="true"
            title="Showing this person's incidents only. Click to show everyone."
            onClick={() => setFilters({ user: "" })}
            className="inline-flex items-center gap-1.5 rounded-full border border-ring bg-selection px-2.5 py-1 text-xs font-medium text-selection-foreground"
          >
            Person: {user}
            <X size={13} aria-hidden="true" />
          </button>
        ) : null}
        {anyFilter ? (
          <button
            type="button"
            className={buttonVariants({ variant: "link", size: "sm" })}
            onClick={() =>
              setFilters({
                risk: "",
                overdue: false,
                tag: "",
                assignee: "",
                channel: "",
                user: "",
                q: "",
              })
            }
          >
            Clear filters
          </button>
        ) : null}
        <span className="ml-auto flex items-center gap-3">
          <span className="hidden text-[13px] text-muted-foreground xl:inline [@media(pointer:coarse)]:hidden">
            J / K to move · A assign · R resolve
          </span>
          {fresh && rows.length > 0 ? (
            <InfoTooltip text="Downloads the incidents shown, with these filters, search and order, as a CSV file. Times are in UTC.">
              <Button
                type="button"
                variant="outline"
                size="sm"
                intent="neutral"
                onClick={exportCsv}
              >
                <Download aria-hidden="true" />
                Export
              </Button>
            </InfoTooltip>
          ) : null}
          {cards && canTriage && rows.length > 0 ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              intent="neutral"
              aria-pressed={selecting}
              onClick={() => {
                setSelecting(!selecting);
                if (selecting) setChecked(new Set());
              }}
            >
              <ListChecks aria-hidden="true" />
              {selecting ? "Done" : "Select"}
            </Button>
          ) : null}
        </span>
      </div>

      {capped ? (
        <div
          role="note"
          className="flex flex-wrap items-center gap-2 rounded-md border border-tone-warning-dot/40 bg-tone-warning-bg px-3 py-2 text-[13px] text-tone-warning-fg"
        >
          <span>
            Showing the first {all.length.toLocaleString()} of{" "}
            {matching!.toLocaleString()}{" "}
            {tab === "all"
              ? ""
              : `${QUEUE_SEGMENTS.find((s) => s.value === tab)?.label.toLowerCase()} `}
            incidents, highest risk first. Search, filters, sorting and export
            cover only these; narrow the status tab or load more.
          </span>
          <Button
            type="button"
            variant="outline"
            size="sm"
            intent="neutral"
            className="ml-auto"
            disabled={incidents.loading}
            onClick={() => setPages((n) => n + 1)}
          >
            Load {Math.min(QUEUE_PAGE, matching! - all.length).toLocaleString()}{" "}
            more
          </Button>
        </div>
      ) : null}

      {(incidents.loading && !incidents.data) || (incidents.data && !fresh) ? (
        <BlockSkeleton label="Loading incidents" rows={6} />
      ) : incidents.error && !incidents.data ? (
        <div className="rounded-lg border border-border bg-card shadow-sm">
          <ErrorState
            what="incidents"
            hint={incidents.error}
            onRetry={reload}
          />
        </div>
      ) : (
        <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
          {rows.length === 0 ? (
            <EmptyState
              title={
                anyFilter
                  ? "No incidents match. Widen the status tab or clear a filter."
                  : tab === "open" || tab === "new"
                    ? "No open incidents. Policies in Monitor mode create incidents when they match."
                    : "No incidents with this status."
              }
            />
          ) : (
            <table
              className="table-cards incident-queue w-full table-fixed border-collapse text-sm"
              data-cards="lines"
              data-selecting={selecting || undefined}
              aria-activedescendant={
                activeRow ? `incident-row-${activeRow.id}` : undefined
              }
            >
              <colgroup>
                {canTriage ? <col className="w-[44px]" /> : null}
                <col className="w-[118px]" />
                <col />
                <col className="w-[200px] max-[1279.98px]:w-[160px]" />
                <col className="w-[150px] max-[1279.98px]:w-[120px]" />
                <col className="w-[150px]" />
                <col className="w-[140px]" />
                <col className="w-[40px]" />
              </colgroup>
              <thead>
                <tr className="bg-head">
                  {canTriage ? (
                    <th className="h-[44px] border-b border-border py-0 pr-0 pl-4">
                      <input
                        type="checkbox"
                        aria-label="Select every incident shown"
                        checked={allVisibleSelected(selection, visibleIds)}
                        onChange={() =>
                          setChecked(toggleAllVisible(selection, visibleIds))
                        }
                      />
                    </th>
                  ) : null}
                  <Th>{sortHeader("Risk", "risk", "Highest risk first.")}</Th>
                  <Th>
                    {sortHeader(
                      "What happened",
                      "time",
                      "Newest first. The default order is overdue, then risk, then the oldest.",
                    )}
                  </Th>
                  <Th>Person · device</Th>
                  <Th>Owner</Th>
                  <Th>Status</Th>
                  <Th>
                    {sortHeader(
                      "SLA",
                      "sla",
                      "Most overdue first, then the nearest deadline.",
                    )}
                  </Th>
                  <Th>
                    <span className="sr-only">Open</span>
                  </Th>
                </tr>
              </thead>
              <tbody>
                {rows.map((incident, i) => (
                  <IncidentRow
                    key={incident.id}
                    incident={incident}
                    cursor={cursor === i}
                    checkable={canTriage}
                    checked={selection.has(incident.id)}
                    onCheck={() =>
                      setChecked(toggleSelected(selection, incident.id))
                    }
                    onOpen={() => {
                      // In Select mode a tap on the card ticks it.
                      if (cards && selecting && canTriage)
                        setChecked(toggleSelected(selection, incident.id));
                      else {
                        setCursor(i);
                        open(incident.id);
                      }
                    }}
                    onRemember={() =>
                      rememberQueue(
                        params.toString() ? `?${params.toString()}` : "",
                      )
                    }
                    autoTicket={autoTicket}
                  />
                ))}
              </tbody>
            </table>
          )}
          <div
            className={cn(
              "flex min-h-[50px] flex-wrap items-center justify-between gap-2 border-t border-border px-4 py-2.5 text-[13px] text-muted-foreground tabular-nums",
              // The phone's bulk actions stick to the bottom once chosen.
              cards &&
                selection.size > 0 &&
                "sticky bottom-0 z-10 bg-card pb-[max(10px,env(safe-area-inset-bottom))] shadow-[0_-4px_12px_rgb(0_0_0/0.06)]",
            )}
          >
            <span
              data-testid="queue-footer-counts"
              title="Counts the rows on screen after the status tab, filters and search; the figures above count the whole workspace."
            >
              {rows.length} in this view · {overdueInView} overdue
              {selection.size > 0
                ? ` · ${selection.size} of ${rows.length} row${rows.length === 1 ? "" : "s"} selected`
                : ""}
            </span>
            {canTriage ? (
              <BulkBar
                session={session}
                selected={[...selection]}
                tagsInSelection={tagsInSelection(all, selection)}
                onClear={() => setChecked(new Set())}
                onDone={(summary) => {
                  setDone(summary);
                  setChecked(new Set());
                  reload();
                }}
              />
            ) : null}
          </div>
        </div>
      )}

      <Dialog
        open={!!takeOver}
        onOpenChange={(o) => (o ? undefined : setTakeOver(undefined))}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>
              Take {takeOver ? incidentRef(takeOver) : "this incident"} from{" "}
              {takeOver?.assigned_email?.split("@")[0] ?? "its owner"}?
            </DialogTitle>
            <DialogDescription>
              {takeOver?.assigned_email ?? "Someone else"} owns this incident
              now. Taking it over makes you the owner; they stop seeing it under
              "Assigned to me". You or they can reassign it afterwards.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => setTakeOver(undefined)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              onClick={() => {
                const row = takeOver;
                setTakeOver(undefined);
                if (row) assignToMe(row);
              }}
            >
              Take over
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}

function Th({
  className,
  children,
}: {
  className?: string;
  children?: React.ReactNode;
}) {
  return (
    <th
      scope="col"
      className={cn(
        "h-[44px] border-b border-border px-3 py-0 text-left align-middle text-xs font-semibold text-foreground-secondary",
        className,
      )}
    >
      {children}
    </th>
  );
}

/** The 3 px left edge of a row: its risk band's colour. */
const BAND_EDGE: Record<string, string> = {
  low: "min-[900px]:shadow-[inset_3px_0_0_0_var(--band-low)]",
  medium: "min-[900px]:shadow-[inset_3px_0_0_0_var(--band-medium)]",
  high: "min-[900px]:shadow-[inset_3px_0_0_0_var(--band-high)]",
  critical: "min-[900px]:shadow-[inset_3px_0_0_0_var(--band-critical)]",
};

/** Below 900 px the table is a list of cards; the edge goes on the card. */
const CARD_EDGE: Record<string, string> = {
  low: "max-[899.98px]:shadow-[inset_3px_0_0_0_var(--band-low)]",
  medium: "max-[899.98px]:shadow-[inset_3px_0_0_0_var(--band-medium)]",
  high: "max-[899.98px]:shadow-[inset_3px_0_0_0_var(--band-high)]",
  critical: "max-[899.98px]:shadow-[inset_3px_0_0_0_var(--band-critical)]",
};

/** Two letters for the person's avatar, from the name the page shows: the
 *  first letters of two name parts ("sanjay.b" → SB), as the Overview and
 *  the mockup draw them, else the first two letters. */
function initials(text: string): string {
  const local = text.split("@")[0] ?? text;
  const parts = local
    .split(/[\s._-]+/)
    .map((p) => p.replace(/[^A-Za-z0-9]/g, ""))
    .filter(Boolean);
  if (parts.length >= 2)
    return (parts[0]!.charAt(0) + parts[1]!.charAt(0)).toUpperCase();
  const letters = local.replace(/[^A-Za-z0-9]/g, "");
  return (letters.slice(0, 2) || "?").toUpperCase();
}

/**
 * One queue row. The whole row opens the incident's page, as the mockup's
 * row is one link; the sentence is a real link too (a middle-click or a
 * screen reader's link list reaches it), and the checkbox never opens it.
 */
function IncidentRow({
  incident,
  cursor,
  checkable,
  checked,
  onCheck,
  onOpen,
  onRemember,
  autoTicket,
}: {
  /** The J / K keyboard highlight. */
  cursor: boolean;
  incident: Incident;
  checkable: boolean;
  checked: boolean;
  onCheck: () => void;
  onOpen: () => void;
  /** Remembers the queue's filters before a link opens the incident. */
  onRemember: () => void;
  /** Whether escalation could have filed a ticket in this workspace. */
  autoTicket: boolean;
}) {
  const shown = displayUser(incident.user_ref, userContext(incident));
  const td = "border-b border-border/60 px-3 py-3.5 align-middle";
  const host =
    incident.hostname ||
    (incident.device_id ? `ID ${shortPath(incident.device_id, 20)}` : "—");
  const band = bandOf(incident.risk_score);
  const what = incidentSentence(incident);
  const ref = incidentRef(incident);
  return (
    <tr
      id={`incident-row-${incident.id}`}
      data-incident-row={incident.id}
      className={cn(
        "clickable cursor-pointer transition-colors hover:bg-muted/60",
        CARD_EDGE[band],
        checked && "bg-[color-mix(in_srgb,var(--primary)_7%,var(--card))]",
        cursor && "outline-2 -outline-offset-2 outline-ring",
      )}
      aria-current={cursor || undefined}
      onClick={(e) => {
        // A click on the link itself is the link's; anything else opens.
        if ((e.target as HTMLElement).closest("a,button,input,label")) return;
        onOpen();
      }}
    >
      {checkable ? (
        <td
          data-card="select"
          className={cn(td, "pr-0 pl-4", BAND_EDGE[band])}
          onClick={(e) => e.stopPropagation()}
        >
          <label className="-m-3 inline-grid size-10 cursor-pointer place-items-center">
            <input
              type="checkbox"
              aria-label={`Select incident ${ref}`}
              checked={checked}
              onChange={onCheck}
            />
          </label>
        </td>
      ) : null}
      <td
        data-label="Risk"
        data-card="chips"
        className={cn(td, !checkable && BAND_EDGE[band], !checkable && "pl-4")}
      >
        <RiskBadge score={incident.risk_score} />
      </td>
      <td data-label="What happened" data-wide data-card="title" className={td}>
        <Link
          to={incidentPath(incident.id)}
          onClick={onRemember}
          className="block font-semibold text-foreground hover:text-link hover:no-underline"
          title={`${ref}: ${what}`}
        >
          {what}
        </Link>
        <div className="mt-0.5 flex min-w-0 flex-wrap items-center gap-x-1 text-xs text-muted-foreground max-[899.98px]:hidden">
          <span className="inline-flex items-center gap-1">
            <ChannelIcon channel={incident.channel} />
            {channelLabel(incident.channel)}
          </span>
          <span>·</span>
          <span className="min-w-0 truncate">
            {incident.policy_name || "a deleted policy"}
          </span>
          <span>·</span>
          <span title={absoluteTime(incident.last_seen)}>
            {relativeTime(incident.last_seen)}
          </span>
        </div>
      </td>
      {/* The card's second line (below 900 px): person, device, channel and
          when, in place of the cells a card has no room for. */}
      <td data-card="meta" className="min-[900px]:hidden">
        <UserName
          user={incident.user_ref}
          pseudonymous={incident.user_pseudonymous}
          max={22}
        />
        {" · "}
        {channelLabel(incident.channel)}
        {" · "}
        <span title={absoluteTime(incident.last_seen)}>
          {relativeTime(incident.last_seen)}
        </span>
      </td>
      <td data-label="Person · device" data-card="hide" className={td}>
        <div className="flex min-w-0 items-center gap-2.5">
          <span
            aria-hidden="true"
            className="grid size-8 shrink-0 place-items-center rounded-full bg-tone-info-bg text-xs font-semibold text-tone-info-fg"
          >
            {initials(shown.text)}
          </span>
          <div className="min-w-0">
            <UserName
              className="block truncate font-medium text-foreground"
              user={incident.user_ref}
              pseudonymous={incident.user_pseudonymous}
              max={28}
            />
            <RepeatBadge
              repeat={incident.repeat_offender}
              count={incident.repeat_incidents}
            />
            <div className="flex min-w-0 items-center gap-1.5 text-xs text-muted-foreground max-[1279.98px]:min-[900px]:hidden">
              <span className="truncate" title={incident.device_id}>
                {host}
              </span>
              {(incident.tags ?? []).slice(0, 2).map((t) => (
                <Badge
                  key={t}
                  className="badge h-[18px] shrink-0 px-1.5 text-[11px]"
                  data-tone="neutral"
                >
                  {t}
                </Badge>
              ))}
            </div>
          </div>
        </div>
        <AttributedUnverifiedMailbox
          attributed={incident.attributed_unverified_mailbox}
        />
      </td>
      <td data-label="Owner" data-card="hide" className={td}>
        <OwnerCell incident={incident} />
      </td>
      <td data-label="Status" data-card="badge" className={td}>
        <StatusBadge status={incident.status} />
        {incident.resolution ? (
          <div className="mt-1 text-xs text-muted-foreground">
            {incident.resolution.replace("_", " ")}
            {incident.fp_detector ? ` · ${incident.fp_detector}` : ""}
          </div>
        ) : null}
        {autoTicket &&
        (incident.escalated_at || incident.risk_threshold_breached_at) ? (
          <div
            className="mt-1 text-xs text-muted-foreground"
            title="An automatic ticket was attempted to any destination with auto-file enabled. The Ticketing page shows each destination's health, not a record of this specific attempt."
          >
            auto-ticket may already exist
          </div>
        ) : null}
        {incident.secret_ticket_at ? (
          <div
            className="mt-1 text-xs text-muted-foreground"
            title="A secret-shaped detector matched. The matched text is not on this page. Whether the key is still live is unknown."
          >
            secret-shaped match recorded
          </div>
        ) : null}
      </td>
      <td data-label="SLA" data-card="chips" className={td}>
        <SlaCell incident={incident} />
      </td>
      <td data-card="hide" className={cn(td, "pr-3 pl-0 text-right")}>
        <ChevronRight
          size={16}
          aria-hidden="true"
          className="inline text-muted-foreground"
        />
      </td>
    </tr>
  );
}

/** Who owns the incident: their initials and name, or "Unassigned". */
function OwnerCell({ incident }: { incident: Incident }) {
  const email = incident.assigned_email;
  if (!incident.assigned_to) {
    return <span className="text-muted-foreground">Unassigned</span>;
  }
  const name = email ? email.split("@")[0]! : "a member";
  return (
    <div className="flex min-w-0 items-center gap-2" title={email || undefined}>
      <span
        aria-hidden="true"
        className="grid size-6 shrink-0 place-items-center rounded-full bg-muted text-[10.5px] font-semibold text-foreground-secondary"
      >
        {initials(name)}
      </span>
      <span className="min-w-0 truncate text-foreground">{name}</span>
    </div>
  );
}

/** How far the SLA deadline is from now, as the mockup's short span ("4 h",
 *  "2 d"), from the same rule the SLA cell uses. */
function slaSpan(incident: Incident): string {
  return slaCell(incident)
    .label.replace(/^Overdue /, "")
    .replace(/ left$/, "");
}

/**
 * The SLA cell: past the deadline, the Overdue badge and a full red bar;
 * before it, the time left with the window's used share as the bar (amber
 * under 24 h, green otherwise); "—" for a resolved incident or one with no
 * deadline recorded.
 */
function SlaCell({ incident }: { incident: Incident }) {
  if (isOverdue(incident)) {
    return (
      <div className="flex flex-col gap-1">
        <StatusChip
          tone="danger"
          title={`Past its SLA: it was due ${absoluteTime(incident.sla_due_at)}`}
        >
          Overdue {slaSpan(incident)}
        </StatusChip>
        <span
          aria-hidden="true"
          className="block h-1 w-full max-w-[120px] rounded-full bg-tone-danger-dot max-[899.98px]:hidden"
        />
      </div>
    );
  }
  if (incidentIsOpen(incident.status) && incident.sla_due_at) {
    const cell = slaCell(incident);
    return (
      <div className="flex flex-col gap-1">
        <StatusChip
          tone={cell.tone === "warning" ? "warning" : "success"}
          title={`SLA due ${absoluteTime(incident.sla_due_at)}`}
        >
          {cell.label}
        </StatusChip>
        <span
          aria-hidden="true"
          data-slot="sla-bar"
          className="block h-1 w-full max-w-[120px] overflow-hidden rounded-full bg-muted max-[899.98px]:hidden"
        >
          <span
            className={cn(
              "block h-full rounded-full",
              cell.tone === "warning"
                ? "bg-tone-warning-dot"
                : "bg-tone-success-dot",
            )}
            style={{ width: `${cell.fill ?? 0}%` }}
          />
        </span>
      </div>
    );
  }
  return <span className="text-muted-foreground">—</span>;
}

/** The keys the queue answers to, listed for the Shortcuts button and "?". */
function ShortcutsDialog({
  open,
  onOpenChange,
  canTriage,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  canTriage: boolean;
}) {
  const keys: [string, string][] = [
    ["J", "Move down the list"],
    ["K", "Move up the list"],
    ["Enter or O", "Open the highlighted incident"],
    ...(canTriage
      ? ([
          ["X", "Select or unselect the highlighted incident"],
          [
            "A",
            "Assign the highlighted incident to you (asks first if someone else owns it)",
          ],
          ["R", "Open it with the resolve dialog"],
        ] as [string, string][])
      : []),
    ["?", "Show these shortcuts"],
  ];
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Keyboard shortcuts</DialogTitle>
          <DialogDescription>
            On the queue, when you are not typing in a field.
          </DialogDescription>
        </DialogHeader>
        <dl className="m-0 grid grid-cols-[auto_1fr] items-center gap-x-4 gap-y-2 text-sm">
          {keys.map(([k, what]) => (
            <div key={k} className="contents">
              <dt>
                <kbd className="inline-flex h-6 min-w-6 items-center justify-center rounded border border-border bg-muted px-1.5 font-mono text-xs text-foreground">
                  {k}
                </kbd>
              </dt>
              <dd className="m-0 text-foreground-secondary">{what}</dd>
            </div>
          ))}
        </dl>
      </DialogContent>
    </Dialog>
  );
}

/**
 * Saved views: named sets of the queue's filters, kept in this browser for
 * this person only (lib/incidentQueue.ts; there is no server-side store).
 * Opening one writes its filters to the address, like any filter change.
 */
function SavedViews({ session }: { session: SessionInfo }) {
  const [params, setParams] = useSearchParams();
  const [views, setViews] = useState<SavedView[]>(() =>
    readSavedViews(session.user_id),
  );
  const [name, setName] = useState("");
  const [open, setOpen] = useState(false);
  const save = (next: SavedView[]) => {
    setViews(next);
    writeSavedViews(session.user_id, next);
  };
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <InfoTooltip text="Named sets of these filters, saved in this browser for you only.">
        <PopoverTrigger asChild>
          <Button type="button" variant="outline" intent="neutral">
            <SlidersHorizontal aria-hidden="true" />
            Saved views
          </Button>
        </PopoverTrigger>
      </InfoTooltip>
      <PopoverContent align="end" className="w-80" aria-label="Saved views">
        {views.length === 0 ? (
          <p className="m-0 text-[13px] text-muted-foreground">
            No saved views yet. Set the filters, then save them here.
          </p>
        ) : (
          <ul className="m-0 flex list-none flex-col gap-1 p-0">
            {views.map((v) => (
              <li key={v.name} className="flex items-center gap-1">
                <button
                  type="button"
                  className="min-w-0 flex-1 truncate rounded-md px-2 py-1.5 text-left text-sm hover:bg-muted"
                  onClick={() => {
                    setParams(writeQueueUrl(params, viewToUrlState(v)), {
                      replace: true,
                    });
                    setOpen(false);
                  }}
                >
                  {v.name}
                </button>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  aria-label={`Delete saved view ${v.name}`}
                  onClick={() => save(views.filter((x) => x.name !== v.name))}
                >
                  <Trash2 aria-hidden="true" />
                </Button>
              </li>
            ))}
          </ul>
        )}
        <form
          className="mt-3 flex gap-2 border-t border-border pt-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (!name.trim()) return;
            save(upsertSavedView(views, name, readQueueUrl(params)));
            setName("");
          }}
        >
          <Input
            aria-label="Name for the current filters"
            placeholder="Save current filters as…"
            value={name}
            maxLength={60}
            onChange={(e) => setName(e.target.value)}
          />
          <Button
            type="submit"
            variant="outline"
            className="h-9"
            disabled={!name.trim()}
          >
            Save
          </Button>
        </form>
      </PopoverContent>
    </Popover>
  );
}
