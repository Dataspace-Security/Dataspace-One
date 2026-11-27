import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  AlarmClock,
  ChevronDown,
  ChevronRight,
  CircleCheck,
  Maximize2,
  RefreshCw,
  ShieldAlert,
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

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title="Incidents"
        description="Grouped by person, channel and policy within an hour: one burst is one incident."
        actions={
          <Segmented
            label="Incidents view"
            value={view}
            onChange={setView}
            options={VIEWS}
          />
        }
      />
      <LegalHoldBanner onUnauthenticated={onUnauthenticated} />
      {view === "queue" ? (
        <Queue
          session={session}
          onUnauthenticated={onUnauthenticated}
          onTrusted={() => setTrustedVersion((n) => n + 1)}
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

function Queue({
  session,
  onUnauthenticated,
  onTrusted,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
  onTrusted: () => void;
}) {
  const [tab, setTab] = useState<InboxTab>("new");
  const [highOnly, setHighOnly] = useState(false);
  const [overdueOnly, setOverdueOnly] = useState(false);
  const [tag, setTag] = useState("");
  const [selectedId, setSelectedId] = useState<string | undefined>();
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [error, setError] = useState<string | undefined>();
  const [done, setDone] = useState<string | undefined>();

  // ?id= selects an incident on arrival -- how the command palette and the
  // notification links open one. An effect rather than the initial state,
  // because the page is keyed on the path alone.
  const [params, setParams] = useSearchParams();
  const linkedId = params.get("id");
  useEffect(() => {
    if (linkedId) setSelectedId(linkedId);
  }, [linkedId]);
  // ?overdue=1 is how the dashboard's "Overdue" row arrives.
  const arrivedForOverdue = params.get("overdue") === "1";
  useEffect(() => {
    if (!arrivedForOverdue) return;
    setTab("all");
    setOverdueOnly(true);
  }, [arrivedForOverdue]);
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
  const rows = filterQueue(all, { tab, highOnly, overdueOnly, tag });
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

  const anyFilter = highOnly || overdueOnly || !!tag;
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
            tileTone: "orange",
            value: open,
            label: "open",
            hint: "Incidents not yet resolved: new, investigating and waiting on someone, across the whole workspace.",
          },
          {
            key: "overdue",
            icon: <AlarmClock size={18} />,
            tileTone: "orange",
            value: overdue,
            label: "past SLA",
            hint: "Open incidents whose SLA deadline has passed, among the incidents loaded on this page.",
            to: "/incidents?overdue=1",
          },
          {
            key: "unassigned",
            icon: <UserX size={18} />,
            tileTone: "orange",
            value: unassigned,
            label: "unassigned",
            hint: "Open incidents nobody owns yet, among the incidents loaded on this page.",
          },
          {
            key: "resolved",
            icon: <CircleCheck size={18} />,
            tileTone: "indigo",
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
            setTab(t);
            setChecked(new Set());
          }}
          options={INBOX_TABS.map((t) => ({ ...t, count: counts[t.value] }))}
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
            onChange={(e) => setHighOnly(e.target.value === "high")}
          >
            <option value="">Any</option>
            <option value="high">≥ High (60+)</option>
          </select>
        </label>
        {tags.length > 0 ? (
          <label className={FSEL}>
            Tag
            <b className="font-medium text-foreground">{tag || "Any"}</b>
            <ChevronDown size={14} aria-hidden="true" />
            <select
              aria-label="Filter by tag"
              className="absolute inset-0 cursor-pointer opacity-0"
              value={tag}
              onChange={(e) => setTag(e.target.value)}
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
          onClick={() => setOverdueOnly(!overdueOnly)}
          className={cn(
            "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium",
            overdueOnly
              ? "border-ring bg-selection text-selection-foreground"
              : "border-dashed border-input bg-card text-foreground-secondary hover:bg-muted",
          )}
        >
          <AlarmClock size={13} aria-hidden="true" />
          Overdue only
          {overdueOnly ? <X size={13} aria-hidden="true" /> : null}
        </button>
        {anyFilter ? (
          <button
            type="button"
            className={buttonVariants({ variant: "link", size: "sm" })}
            onClick={() => {
              setHighOnly(false);
              setOverdueOnly(false);
              setTag("");
            }}
          >
            clear
          </button>
        ) : null}
        <span className="ml-auto flex items-center gap-3">
          <span className="text-[13px] text-muted-foreground tabular-nums">
            Showing {rows.length} of {total}
          </span>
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
      ) : null}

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
                <table className="table-cards w-full border-collapse text-sm">
                  <thead>
                    <tr className="bg-head">
                      {canTriage ? (
                        <th className="h-[50px] w-[44px] border-b border-border py-0 pr-0 pl-4 normal-case tracking-normal">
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
                    {rows.map((incident) => (
                      <IncidentRow
                        key={incident.id}
                        incident={incident}
                        selected={selectedId === incident.id}
                        checkable={canTriage}
                        checked={selection.has(incident.id)}
                        onCheck={() =>
                          setChecked(toggleSelected(selection, incident.id))
                        }
                        onSelect={() => setSelectedId(incident.id)}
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
              {canTriage ? (
                <span aria-live="polite">
                  {selection.size > 0
                    ? `${selection.size} of ${rows.length} selected`
                    : "Select incidents to assign, resolve or tag them together."}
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
              ticketChoices={ticketDestinationChoices(
                ticketing.data?.destinations ?? [],
              )}
              onResolve={resolve}
              onChanged={reload}
              onTrusted={onTrusted}
              onClose={closePanel}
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
        "h-[50px] border-b border-border px-3 py-0 text-left align-middle text-xs font-semibold normal-case tracking-normal text-foreground-secondary",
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
  selected,
  checkable,
  checked,
  onCheck,
  onSelect,
  autoTicket,
}: {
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
  return (
    <tr
      className={cn(
        "clickable cursor-pointer transition-colors hover:bg-muted/60",
        CARD_EDGE[bandOf(incident.risk_score)],
        (selected || checked) &&
          "bg-[color-mix(in_srgb,var(--primary)_7%,var(--card))]",
      )}
      aria-selected={selected}
      onClick={onSelect}
    >
      {checkable ? (
        <td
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
        className={cn(
          td,
          !checkable && BAND_EDGE[bandOf(incident.risk_score)],
          !checkable && "pl-4",
        )}
      >
        <RiskBadge score={incident.risk_score} />
      </td>
      <td data-label="What happened" data-wide className={td}>
        <b className="block font-semibold text-foreground">
          {n} {n === 1 ? "event" : "events"}
          {incident.policy_name ? ` matched “${incident.policy_name}”` : ""}
        </b>
        <div className="mt-0.5 flex flex-wrap items-center gap-x-1 text-xs text-muted-foreground">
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
      <td data-label="Person · device" className={td}>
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
                {incident.hostname || shortPath(incident.device_id, 20) || "—"}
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
      <td data-label="Status" className={td}>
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
      <td data-label="SLA" className={td}>
        <SlaCell incident={incident} />
      </td>
      <td className={cn(td, "pr-3 pl-0 text-right")}>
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
  return m ? m[1] : "";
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
          className="block h-1 w-full max-w-[130px] rounded-full bg-tone-danger-dot"
        />
      </div>
    );
  }
  if (incident.status !== "resolved" && incident.sla_due_at) {
    const hoursLeft =
      (new Date(incident.sla_due_at).getTime() - Date.now()) / 3_600_000;
    return (
      <StatusChip
        tone={hoursLeft < 24 ? "warning" : "success"}
        title={`SLA due ${absoluteTime(incident.sla_due_at)}`}
      >
        {slaSpan(incident.sla_due_at) ? `${slaSpan(incident.sla_due_at)} left` : `Due ${relativeTime(incident.sla_due_at)}`}
      </StatusChip>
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
  ticketChoices = [],
  onResolve,
  onChanged,
  onTrusted,
  onClose,
}: {
  incident: Incident;
  session: SessionInfo;
  canTriage: boolean;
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
