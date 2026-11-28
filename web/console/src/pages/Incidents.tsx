import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  ChevronDown,
  ChevronRight,
  CircleCheck,
  ClockExclamationPoint,
  Keyboard,
  ListChecks,
  Maximize2,
  RefreshCw,
  ShieldAlert,
  SlidersHorizontal,
  Trash2,
  UserX,
  X,
} from "lucide-react";
import { api, type Incident, type SessionInfo } from "../lib/api";
import {
  absoluteTime,
  bandLabel,
  bandOf,
  channelLabel,
  relativeTime,
  shortPath,
} from "../lib/format";
import { withoutRecordLink } from "../lib/palette";
import { useAsync } from "../lib/useAsync";
import { TriagePanel } from "../components/triage";
import { FileRetrievals } from "../components/FileRetrievals";
import {
  BulkBar,
  NeedsDecisionStrip,
  TagEditor,
  TrustedActivityView,
  TuningView,
} from "../components/inbox";
import { Badge } from "@/components/ui/badge";
import {
  Notice,
  RiskBadge,
  Segmented,
  Sheet,
  StatusBadge,
} from "../components/ui";
import { usePlanIncludes } from "../components/PlanNotice";
import { LegalHoldBanner } from "../components/LegalHold";
import {
  autoTicketPossible,
  ticketDestinationChoices,
  type TicketChoice,
} from "../lib/autoTicket";
import {
  INBOX_TABS,
  allVisibleSelected,
  filterQueue,
  inboxApi,
  isOverdue,
  policyEditorLink,
  pruneSelection,
  statusCounts,
  tagCounts,
  tagsInSelection,
  toggleAllVisible,
  toggleSelected,
  type FPCause,
  type InboxTab,
  type ResolutionValue,
} from "../lib/inbox";
import { displayUser, userContext } from "../lib/people";
import { UserName } from "../components/UserName";
import { AttributedUnverifiedMailbox } from "../components/UnverifiedMailbox";
import { RevealButton } from "../components/RevealButton";
import { Button, buttonVariants } from "@/components/ui/button";
import { StatusChip } from "@/components/ui/status-chip";
import { PageHeader } from "../components/PageHeader";
import { StatBand } from "../components/StatBand";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { ChannelIcon } from "../components/ChannelIcon";
import {
  IncidentActions,
  IncidentTimeline,
  useIncidentEvents,
} from "../components/IncidentWork";
import { cn } from "@/lib/utils";
import { useMediaQuery } from "@/lib/useMediaQuery";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Input } from "@/components/ui/input";
import { InfoTooltip } from "../components/InfoTooltip";
import {
  moveCursor,
  readQueueUrl,
  readSavedViews,
  slaCell,
  upsertSavedView,
  viewToUrlState,
  writeQueueUrl,
  writeSavedViews,
  type QueueTab,
  type QueueUrlState,
  type SavedView,
} from "../lib/incidentQueue";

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
          onTrusted={() => setTrustedVersion((n) => n + 1)}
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

/** The bordered 34 px filter control of the mockup's filter row. */
const FSEL =
  "relative inline-flex h-[34px] items-center gap-1.5 rounded-lg border border-input bg-card px-2.5 text-[13px] text-foreground-secondary";

/** The status segments: Open (every status but resolved) ahead of the
 *  queue's own tabs, which still open on New. */
const QUEUE_SEGMENTS: readonly { value: QueueTab; label: string }[] = [
  { value: "open", label: "Open" },
  ...INBOX_TABS,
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
  onTrusted,
  onShortcuts,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
  onTrusted: () => void;
  onShortcuts: () => void;
}) {
  // Every filter lives in the address (FUNCTIONAL: useSearchParams), so a
  // link or a reload opens the same view. ?overdue=1 with no ?status= is
  // the Overview's link: All, overdue only.
  const [params, setParams] = useSearchParams();
  const filters = readQueueUrl(params);
  const { status: tab, overdue: overdueOnly, tag, assignee, channel } = filters;
  const user = filters.user ?? "";
  const highOnly = filters.risk === "high";
  const setFilters = (patch: Partial<QueueUrlState>) =>
    setParams(writeQueueUrl(params, { ...filters, ...patch }), { replace: true });

  const [selectedId, setSelectedId] = useState<string | undefined>();
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [error, setError] = useState<string | undefined>();
  const [done, setDone] = useState<string | undefined>();
  // The J / K highlight, an index into the rows shown.
  const [cursor, setCursor] = useState(-1);
  // R opens the panel with the focus on its resolve choices.
  const [focusResolve, setFocusResolve] = useState(false);
  // Below 900 px rows are cards; the checkboxes come out in Select mode.
  const cards = useMediaQuery("(max-width: 899.98px)");
  const [selecting, setSelecting] = useState(false);

  // ?id= selects an incident on arrival -- how the command palette and the
  // notification links open one. An effect rather than the initial state,
  // because the page is keyed on the path alone.
  const linkedId = params.get("id");
  useEffect(() => {
    if (linkedId) setSelectedId(linkedId);
  }, [linkedId]);
  const closePanel = () => {
    setSelectedId(undefined);
    if (linkedId) {
      setParams(withoutRecordLink(params.toString()), { replace: true });
    }
  };

  const incidents = useAsync(() => inboxApi.incidents(), [], {
    onUnauthenticated,
  });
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

  const all = useMemo(() => incidents.data?.incidents ?? [], [incidents.data]);
  const counts = statusCounts(all, incidents.data?.counts);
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
      [...new Set(all.map((i) => i.channel).filter((c): c is string => !!c))].sort(),
    [all],
  );
  const rows = filterQueue(all, {
    tab,
    highOnly,
    overdueOnly,
    tag,
    assignee,
    selfId: session.user_id,
    channel,
    user,
  });
  const visibleIds = rows.map((r) => r.id);
  // A bulk action acts on what is on screen: a row that left the view is
  // dropped from the selection rather than acted on unseen.
  const selection = pruneSelection(checked, visibleIds);

  const selected = selectedId
    ? all.find((i) => i.id === selectedId)
    : undefined;

  const reload = () => incidents.reload();

  const resolve = async (
    id: string,
    resolution: ResolutionValue,
    fp?: { fp_detector?: string; fp_cause?: FPCause },
  ) => {
    setError(undefined);
    try {
      await inboxApi.resolve(id, resolution, fp);
      reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not resolve");
    }
  };

  const anyFilter =
    highOnly || overdueOnly || !!tag || !!assignee || !!channel || !!user;

  // J / K move the highlight, Enter or O opens it, A assigns it to you, R
  // opens it at the resolve choices, ? lists the keys. Never while typing
  // or while a dialog, menu or the panel is open.
  const keyState = useRef({ rows, cursor, canTriage: false, selectedId });
  keyState.current = { rows, cursor, canTriage: session.role !== "auditor", selectedId };
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey || typingTarget(e.target)) return;
      const k = keyState.current;
      if (k.selectedId) return;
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
        setSelectedId(row.id);
      } else if (key === "a" && row && k.canTriage) {
        e.preventDefault();
        setError(undefined);
        api.assignIncident(row.id, session.user_id).then(
          () => {
            setDone(`Assigned ${row.id.slice(0, 8)} to you.`);
            incidents.reload();
          },
          (err: unknown) =>
            setError(err instanceof Error ? err.message : "Could not assign"),
        );
      } else if (key === "r" && row && k.canTriage) {
        e.preventDefault();
        setFocusResolve(true);
        setSelectedId(row.id);
      } else if (e.key === "?") {
        e.preventDefault();
        onShortcuts();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.user_id]);
  const total = incidents.data?.incidents.length ?? 0;

  // The band. "open" is the server's own count over every incident; the
  // other three are counted over the incidents this page loaded (up to 500,
  // highest risk first), and their tooltips say so.
  const open = counts.new + counts.investigating + counts.waiting;
  const overdue = all.filter((i) => isOverdue(i)).length;
  const unassigned = all.filter(
    (i) => i.status !== "resolved" && !i.assigned_to,
  ).length;
  const bandLoading = incidents.loading && !incidents.data;

  return (
    <>
      <StatBand
        className="mb-1"
        loading={bandLoading}
        cells={[
          {
            key: "open",
            icon: <ShieldAlert size={18} />,
            tileTone: "high",
            value: open,
            label: "open",
            hint: "Incidents not yet resolved: new, investigating and waiting on someone, across the whole workspace.",
          },
          {
            key: "overdue",
            icon: <ClockExclamationPoint size={18} />,
            tileTone: "danger",
            value: overdue,
            label: "past SLA",
            hint: "Open incidents whose SLA deadline has passed, among the incidents loaded on this page.",
            to: "/incidents?overdue=1",
          },
          {
            key: "unassigned",
            icon: <UserX size={18} />,
            tileTone: "amber",
            value: unassigned,
            label: "unassigned",
            hint: "Open incidents nobody owns yet, among the incidents loaded on this page.",
          },
          {
            key: "resolved",
            icon: <CircleCheck size={18} />,
            tileTone: "c2",
            value: counts.resolved,
            label: "resolved",
            hint: "Incidents closed with a resolution, across the whole workspace.",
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
          }}
          options={QUEUE_SEGMENTS.map((t) => ({
            ...t,
            count:
              t.value === "open"
                ? counts.new + counts.investigating + counts.waiting
                : counts[t.value as InboxTab],
          }))}
        />
        <label className={FSEL}>
          Risk
          <b className="font-medium text-foreground">
            {highOnly ? "≥ High" : "Any"}
          </b>
          <ChevronDown size={14} aria-hidden="true" />
          <select
            aria-label="Filter by risk"
            className="absolute inset-0 cursor-pointer opacity-0"
            value={highOnly ? "high" : ""}
            onChange={(e) =>
              setFilters({ risk: e.target.value === "high" ? "high" : "" })
            }
          >
            <option value="">Any</option>
            <option value="high">≥ High (60+)</option>
          </select>
        </label>
        <label className={FSEL}>
          Assignee
          <b className="max-w-[140px] truncate font-medium text-foreground">
            {assignee === "me"
              ? "Me"
              : assignee === "none"
                ? "Unassigned"
                : assignee
                  ? (assignees.find(([id]) => id === assignee)?.[1] ?? "Someone")
                  : "Anyone"}
          </b>
          <ChevronDown size={14} aria-hidden="true" />
          <select
            aria-label="Filter by assignee"
            className="absolute inset-0 cursor-pointer opacity-0"
            value={assignee}
            onChange={(e) => setFilters({ assignee: e.target.value })}
          >
            <option value="">Anyone</option>
            <option value="me">Assigned to me</option>
            <option value="none">Unassigned</option>
            {assignees.map(([id, label]) => (
              <option key={id} value={id}>
                {label}
              </option>
            ))}
          </select>
        </label>
        <label className={FSEL}>
          Channel
          <b className="font-medium text-foreground">
            {channel ? channelLabel(channel) : "Any"}
          </b>
          <ChevronDown size={14} aria-hidden="true" />
          <select
            aria-label="Filter by channel"
            className="absolute inset-0 cursor-pointer opacity-0"
            value={channel}
            onChange={(e) => setFilters({ channel: e.target.value })}
          >
            <option value="">Any</option>
            {(channel && !channels.includes(channel)
              ? [...channels, channel]
              : channels
            ).map((c) => (
              <option key={c} value={c}>
                {channelLabel(c)}
              </option>
            ))}
          </select>
        </label>
        {tags.length > 0 || tag ? (
          <label className={FSEL}>
            Tag
            <b className="font-medium text-foreground">{tag || "Any"}</b>
            <ChevronDown size={14} aria-hidden="true" />
            <select
              aria-label="Filter by tag"
              className="absolute inset-0 cursor-pointer opacity-0"
              value={tag}
              onChange={(e) => setFilters({ tag: e.target.value })}
            >
              <option value="">Any tag</option>
              {tags.map((t) => (
                <option key={t.tag} value={t.tag}>
                  {t.tag} ({t.count})
                </option>
              ))}
            </select>
          </label>
        ) : null}
        <button
          type="button"
          aria-pressed={overdueOnly}
          onClick={() => setFilters({ overdue: !overdueOnly })}
          className={cn(
            "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium",
            overdueOnly
              ? "border-ring bg-selection text-selection-foreground"
              : "border-dashed border-input bg-card text-foreground-secondary hover:bg-muted",
          )}
        >
          <ClockExclamationPoint size={13} aria-hidden="true" />
          Overdue only
          {overdueOnly ? <X size={13} aria-hidden="true" /> : null}
        </button>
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
              })
            }
          >
            clear
          </button>
        ) : null}
        <span className="ml-auto flex items-center gap-3">
          <span className="hidden text-[13px] text-muted-foreground xl:inline">
            J / K to move · A assign · R resolve
          </span>
          <span className="text-[13px] text-muted-foreground tabular-nums">
            Showing {rows.length} of {total}
          </span>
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
          <Button
            type="button"
            variant="outline"
            size="sm"
            intent="refresh"
            onClick={reload}
          >
            <RefreshCw aria-hidden="true" />
            Refresh
          </Button>
        </span>
      </div>

      {incidents.loading && !incidents.data ? (
        <BlockSkeleton label="Loading incidents" rows={6} />
      ) : incidents.error ? (
        <div className="rounded-lg border border-border bg-card shadow-sm">
          <ErrorState
            what="incidents"
            hint={incidents.error}
            onRetry={reload}
          />
        </div>
      ) : (
        <>
          <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
            {rows.length === 0 ? (
              <EmptyState
                title={
                  anyFilter
                    ? "No incidents match. Widen the status tab or clear a filter."
                    : tab === "new"
                      ? "The queue is clear. Nothing new is waiting."
                      : "No incidents with this status."
                }
              />
            ) : (
              <div className="overflow-x-auto">
                <table
                  className="table-cards w-full border-collapse text-sm"
                  data-cards="lines"
                  data-selecting={selecting || undefined}
                >
                  <thead>
                    <tr className="bg-head">
                      {canTriage ? (
                        <th className="h-[50px] w-[44px] border-b border-border py-0 pr-0 pl-4">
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
                      <Th className="w-[118px]">Risk</Th>
                      <Th>What happened</Th>
                      <Th className="w-[224px]">Person · device</Th>
                      <Th className="w-[164px]">Status</Th>
                      <Th className="w-[144px]">SLA</Th>
                      <Th className="w-[44px]">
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
                        selected={selectedId === incident.id}
                        checkable={canTriage}
                        checked={selection.has(incident.id)}
                        onCheck={() =>
                          setChecked(toggleSelected(selection, incident.id))
                        }
                        onSelect={() => {
                          // In Select mode a tap on the card ticks it.
                          if (cards && selecting && canTriage)
                            setChecked(toggleSelected(selection, incident.id));
                          else {
                            setCursor(i);
                            setSelectedId(incident.id);
                          }
                        }}
                        autoTicket={autoTicket}
                      />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <div className="flex min-h-[50px] flex-wrap items-center justify-between gap-2 border-t border-border px-3 py-2.5 text-[13px] text-muted-foreground tabular-nums">
              <span>
                {open} open · {overdue} overdue
              </span>
              {canTriage && selection.size > 0 ? (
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
              ) : canTriage ? (
                <span aria-live="polite">
                  Select incidents to assign, resolve or tag them together.
                </span>
              ) : null}
            </div>
          </div>

          {selected ? (
            <IncidentPanel
              key={selected.id}
              incident={selected}
              session={session}
              canTriage={canTriage}
              focusResolve={focusResolve}
              ticketChoices={ticketDestinationChoices(
                ticketing.data?.destinations ?? [],
              )}
              onResolve={resolve}
              onChanged={reload}
              onTrusted={onTrusted}
              onClose={() => {
                setFocusResolve(false);
                closePanel();
              }}
            />
          ) : null}
        </>
      )}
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
        "h-[50px] border-b border-border px-3 py-0 text-left align-middle text-xs font-semibold text-foreground-secondary",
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

/** Two letters for the person's avatar, from the name the page shows. */
function initials(text: string): string {
  const letters = text.replace(/[^A-Za-z0-9]/g, "");
  return (letters.slice(0, 2) || "?").toUpperCase();
}

function IncidentRow({
  incident,
  cursor,
  selected,
  checkable,
  checked,
  onCheck,
  onSelect,
  autoTicket,
}: {
  /** The J / K keyboard highlight. */
  cursor: boolean;
  incident: Incident;
  selected: boolean;
  checkable: boolean;
  checked: boolean;
  onCheck: () => void;
  onSelect: () => void;
  /** Whether escalation could have filed a ticket in this workspace. */
  autoTicket: boolean;
}) {
  const shown = displayUser(incident.user_ref, userContext(incident));
  const n = incident.event_count;
  const td = "border-b border-border/60 px-3 py-3.5 align-middle";
  const host = incident.hostname || shortPath(incident.device_id, 20) || "—";
  return (
    <tr
      data-incident-row={incident.id}
      className={cn(
        "clickable cursor-pointer transition-colors hover:bg-muted/60",
        CARD_EDGE[bandOf(incident.risk_score)],
        (selected || checked) &&
          "bg-[color-mix(in_srgb,var(--primary)_7%,var(--card))]",
        cursor && "outline-2 -outline-offset-2 outline-ring",
      )}
      aria-selected={selected}
      aria-current={cursor || undefined}
      onClick={onSelect}
    >
      {checkable ? (
        <td
          data-card="select"
          className={cn(td, "pr-0 pl-4", BAND_EDGE[bandOf(incident.risk_score)])}
          onClick={(e) => e.stopPropagation()}
        >
          <input
            type="checkbox"
            aria-label={`Select incident ${incident.id.slice(0, 8)}`}
            checked={checked}
            onChange={onCheck}
          />
        </td>
      ) : null}
      <td
        data-label="Risk"
        data-card="chips"
        className={cn(
          td,
          !checkable && BAND_EDGE[bandOf(incident.risk_score)],
          !checkable && "pl-4",
        )}
      >
        <RiskBadge score={incident.risk_score} />
      </td>
      <td data-label="What happened" data-wide data-card="title" className={td}>
        <b className="block font-semibold text-foreground">
          {n} {n === 1 ? "event" : "events"}
          {incident.policy_name ? ` matched “${incident.policy_name}”` : ""}
        </b>
        <div className="mt-0.5 flex flex-wrap items-center gap-x-1 text-xs text-muted-foreground max-[899.98px]:hidden">
          <span className="inline-flex items-center gap-1">
            <ChannelIcon channel={incident.channel} />
            {channelLabel(incident.channel)}
          </span>
          {incident.policy_version ? <span>· v{incident.policy_version}</span> : null}
          <span>·</span>
          <span title={absoluteTime(incident.last_seen)}>
            last seen {relativeTime(incident.last_seen)}
          </span>
        </div>
      </td>
      {/* The card's second line (below 900 px): person, device, channel and
          when, in place of the two cells a card has no room for. */}
      <td data-card="meta" className="min-[900px]:hidden">
        <UserName
          user={incident.user_ref}
          pseudonymous={incident.user_pseudonymous}
          max={22}
        />
        {" · "}
        {host}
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
            <div className="flex min-w-0 items-center gap-1.5 text-xs text-muted-foreground">
              <span className="truncate" title={incident.device_id}>
                {host}
              </span>
              {(incident.tags ?? []).map((t) => (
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
      </td>
      <td data-label="SLA" data-card="chips" className={td}>
        <SlaCell incident={incident} />
      </td>
      <td data-card="hide" className={cn(td, "pr-3 pl-0 text-right")}>
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          aria-label={selected ? "Open" : "View"}
          aria-pressed={selected}
          className="text-muted-foreground"
          onClick={(e) => {
            e.stopPropagation();
            onSelect();
          }}
        >
          <ChevronRight aria-hidden="true" />
        </Button>
      </td>
    </tr>
  );
}

/** How far the SLA deadline is from now, as the mockup's short span ("4h",
 *  "2d"); empty when the deadline is too far off for a short form. */
function slaSpan(iso: string | null | undefined): string {
  const m = /^(?:in )?(\d+[smhd])(?: ago)?$/.exec(relativeTime(iso));
  return m?.[1] ?? "";
}

/**
 * The SLA cell: past the deadline, the Overdue badge and a full red bar;
 * before it, when the deadline is due; "—" for a resolved incident or one
 * with no deadline recorded.
 */
function SlaCell({ incident }: { incident: Incident }) {
  if (isOverdue(incident)) {
    return (
      <div className="flex flex-col gap-1">
        <StatusChip
          tone="danger"
          title={`Past its SLA: it was due ${absoluteTime(incident.sla_due_at)}`}
        >
          Overdue
          {slaSpan(incident.sla_due_at) ? <span> {slaSpan(incident.sla_due_at)}</span> : null}
        </StatusChip>
        <span
          aria-hidden="true"
          className="block h-1 w-full max-w-[130px] rounded-full bg-tone-danger-dot max-[899.98px]:hidden"
        />
      </div>
    );
  }
  if (incident.status !== "resolved" && incident.sla_due_at) {
    const hoursLeft =
      (new Date(incident.sla_due_at).getTime() - Date.now()) / 3_600_000;
    // The bar is the share of the SLA window already used (first seen to
    // the deadline), as the mockup draws it under the chip.
    const fill = slaCell(incident).fill ?? 0;
    return (
      <div className="flex flex-col gap-1">
        <StatusChip
          tone={hoursLeft < 24 ? "warning" : "success"}
          title={`SLA due ${absoluteTime(incident.sla_due_at)}`}
        >
          {slaSpan(incident.sla_due_at) ? `${slaSpan(incident.sla_due_at)} left` : `Due ${relativeTime(incident.sla_due_at)}`}
        </StatusChip>
        <span
          aria-hidden="true"
          data-slot="sla-bar"
          className="block h-1 w-full max-w-[130px] overflow-hidden rounded-full bg-muted max-[899.98px]:hidden"
        >
          <span
            className={cn(
              "block h-full rounded-full",
              hoursLeft < 24 ? "bg-tone-warning-dot" : "bg-tone-success-dot",
            )}
            style={{ width: `${fill}%` }}
          />
        </span>
      </div>
    );
  }
  return <span className="text-muted-foreground">—</span>;
}

/**
 * One incident as a slide-out preview: who and where, the policy, a timeline
 * of the policy events that matched (never other activity), the masked match
 * text behind the evidence grant, and the one-click actions at a fixed foot.
 */
function IncidentPanel({
  incident,
  session,
  canTriage,
  focusResolve = false,
  ticketChoices = [],
  onResolve,
  onChanged,
  onTrusted,
  onClose,
}: {
  incident: Incident;
  session: SessionInfo;
  canTriage: boolean;
  /** Opened with the R key: move the focus to the resolve choices. */
  focusResolve?: boolean;
  /** Enabled ticketing destinations; with several, the analyst picks one. */
  ticketChoices?: TicketChoice[];
  onResolve: (
    id: string,
    resolution: ResolutionValue,
    fp?: { fp_detector?: string; fp_cause?: FPCause },
  ) => void;
  onChanged: () => void;
  onTrusted: () => void;
  onClose: () => void;
}) {
  // Ten is enough to see the shape of an incident; the full page and All
  // events hold the rest.
  const events = useIncidentEvents(incident.id);
  const band = bandOf(incident.risk_score);
  useEffect(() => {
    if (!focusResolve) return;
    // After the Sheet has moved the focus into itself.
    const t = window.setTimeout(() => {
      const first = document.querySelector<HTMLElement>(
        ".triage-aside .inbox-resolve button",
      );
      first?.scrollIntoView?.({ block: "nearest" });
      first?.focus();
    }, 120);
    return () => window.clearTimeout(t);
  }, [focusResolve]);

  return (
    <Sheet
      label={`Incident: ${displayUser(incident.user_ref, userContext(incident)).text} on ${channelLabel(incident.channel)}`}
      panelClassName="triage-aside sm:max-w-[640px] sm:w-[640px]"
      onClose={onClose}
    >
      <div className="triage-aside-head">
        <div className="triage-aside-topline">
          <span className="mono">
            {incident.id.slice(0, 12)} · opened{" "}
            <span title={absoluteTime(incident.first_seen)}>
              {relativeTime(incident.first_seen)}
            </span>
          </span>
          <span className="flex items-center gap-2">
            <Button asChild variant="outline" size="sm" intent="neutral">
              <Link to={`/incidents/${encodeURIComponent(incident.id)}`}>
                <Maximize2 aria-hidden="true" />
                Open full page
              </Link>
            </Button>
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              onClick={onClose}
              aria-label="Close incident panel"
            >
              <X size={14} strokeWidth={2.25} aria-hidden="true" />
            </Button>
          </span>
        </div>
        <div className="triage-score-row">
          <span className="triage-score" data-band={band}>
            {incident.risk_score}
          </span>
          <div className="triage-score-meta">
            <RiskBadge score={incident.risk_score} />
            <span className="text-foreground-secondary">
              {bandLabel(band)} risk · severity {incident.severity}
            </span>
          </div>
          <span style={{ marginLeft: "auto" }}>
            <StatusBadge status={incident.status} />
          </span>
        </div>
        <dl className="triage-meta">
          <div>
            <dt>User</dt>
            <dd>
              <UserName
                user={incident.user_ref}
                pseudonymous={incident.user_pseudonymous}
                max={32}
              />
              <RevealButton incident={incident} />
              <AttributedUnverifiedMailbox
                attributed={incident.attributed_unverified_mailbox}
              />
            </dd>
          </div>
          {incident.employee_fp_reports ? (
            <div>
              <dt>Employee reports</dt>
              <dd>
                {incident.employee_fp_reports === 1
                  ? "1 event reported as a false positive"
                  : `${incident.employee_fp_reports} events reported as false positives`}
              </dd>
            </div>
          ) : null}
          <div>
            <dt>Device</dt>
            <dd
              className={incident.hostname ? undefined : "mono"}
              title={incident.device_id}
            >
              {incident.hostname || shortPath(incident.device_id, 20) || "—"}
            </dd>
          </div>
          <div>
            <dt>Channel</dt>
            <dd>{channelLabel(incident.channel)}</dd>
          </div>
          <div>
            <dt>Policy</dt>
            <dd>
              {incident.policy_id ? (
                <Link
                  to={policyEditorLink(incident.policy_id)}
                  className="text-link hover:underline"
                >
                  {incident.policy_name || "Deleted policy"}
                  {incident.policy_version
                    ? ` · v${incident.policy_version}`
                    : ""}
                </Link>
              ) : (
                "—"
              )}
            </dd>
          </div>
        </dl>
        {isOverdue(incident) ? (
          <Notice>Overdue: SLA was due {relativeTime(incident.sla_due_at)}.</Notice>
        ) : null}
      </div>

      <div className="triage-aside-body">
        <section>
          <h3 className="eyebrow">Tags</h3>
          <TagEditor
            incident={incident}
            canTriage={canTriage}
            onChanged={onChanged}
          />
        </section>
        <TriagePanel
          incident={incident}
          session={session}
          canTriage={canTriage}
          onChanged={onChanged}
        />
        <section>
          <h3 className="eyebrow">
            Timeline · {incident.event_count} policy events
          </h3>
          <p className="mt-0 mb-3 text-[12.5px] text-foreground-secondary">
            Only the events this incident&apos;s policy matched. Nothing else
            the person did is recorded here.
          </p>
          <IncidentTimeline
            incident={incident}
            session={session}
            events={events}
          />
        </section>
        <FileRetrievals
          incidentId={incident.id}
          resolved={incident.status === "resolved"}
        />
      </div>

      <div className="triage-aside-foot">
        <IncidentActions
          incident={incident}
          session={session}
          canTriage={canTriage}
          ticketChoices={ticketChoices}
          events={events}
          onResolve={onResolve}
          onChanged={onChanged}
          onTrusted={onTrusted}
        />
      </div>
    </Sheet>
  );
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
          ["A", "Assign the highlighted incident to you"],
          ["R", "Open it at the resolve choices"],
        ] as [string, string][])
      : []),
    ["?", "Show these shortcuts"],
    ["Esc", "Close the incident panel"],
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
          <Button type="submit" variant="outline" className="h-9" disabled={!name.trim()}>
            Save
          </Button>
        </form>
      </PopoverContent>
    </Popover>
  );
}
