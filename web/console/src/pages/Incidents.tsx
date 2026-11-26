import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { X } from "lucide-react";
import {
  api,
  type EventRow,
  type Incident,
  type SessionInfo,
} from "../lib/api";
import {
  absoluteTime,
  bandLabel,
  bandOf,
  channelLabel,
  describeMatches,
  relativeTime,
  shortPath,
} from "../lib/format";
import { withoutRecordLink } from "../lib/palette";
import { useAsync, type AsyncState } from "../lib/useAsync";
import { EvidencePanel, TriagePanel } from "../components/triage";
import { FileRetrievals } from "../components/FileRetrievals";
import {
  BulkBar,
  EscalateControl,
  NeedsDecisionStrip,
  ResolveButtons,
  TagEditor,
  TrustedActivityView,
  TuningView,
} from "../components/inbox";
import { Badge } from "@/components/ui/badge";
import {
  Chip,
  Destination,
  EmptyState,
  Loading,
  Notice,
  PageHead,
  RiskBadge,
  Segmented,
  Sheet,
  StatusBadge,
  ChannelTag,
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
  detectorsIn,
  filterQueue,
  inboxApi,
  isOverdue,
  likelyDetector,
  policyEditorLink,
  pruneSelection,
  statusCounts,
  tagCounts,
  tagsInSelection,
  toggleAllVisible,
  toggleSelected,
  trustableHost,
  type FPCause,
  type InboxTab,
  type ResolutionValue,
} from "../lib/inbox";
import { displayUser, userContext } from "../lib/people";
import { UserName } from "../components/UserName";
import {
  AttributedUnverifiedMailbox,
  UnverifiedMailbox,
} from "../components/UnverifiedMailbox";
import { RevealButton } from "../components/RevealButton";
import { EmployeeReportNote } from "../components/EmployeeReport";
import { AllowDeviceLink } from "../components/AllowDevice";
import { buttonVariants } from "@/components/ui/button";
import { StatusChip } from "@/components/ui/status-chip";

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
 * actions. Two more views sit beside the queue: Tuning, which turns false
 * positives into concrete policy changes, and Trusted activity, the
 * destinations whose events are recorded but open no incident.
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
    <>
      <PageHead
        title="Incidents"
        subtitle="Grouped by user, channel, and policy within an hour — one burst is one incident."
      />
      <LegalHoldBanner onUnauthenticated={onUnauthenticated} />
      <div className="filters">
        <Segmented
          label="Incidents view"
          value={view}
          onChange={setView}
          options={VIEWS}
        />
      </div>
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
    </>
  );
}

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

  return (
    <>
      <NeedsDecisionStrip session={session} />

      {error ? <Notice>{error}</Notice> : null}
      {done ? (
        <div className="notice notice-success" role="status">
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

      <div className="filters">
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
        <span className="filters-divider" aria-hidden="true" />
        <Chip on={highOnly} onClick={() => setHighOnly(!highOnly)}>
          Risk ≥ High
        </Chip>
        <Chip on={overdueOnly} onClick={() => setOverdueOnly(!overdueOnly)}>
          Overdue
        </Chip>
        {tags.length > 0 ? (
          <select
            className="select"
            aria-label="Filter by tag"
            value={tag}
            onChange={(e) => setTag(e.target.value)}
            style={{ width: "auto", minHeight: 30, fontSize: 12.5 }}
          >
            <option value="">Any tag</option>
            {tags.map((t) => (
              <option key={t.tag} value={t.tag}>
                {t.tag} ({t.count})
              </option>
            ))}
          </select>
        ) : null}
        {anyFilter ? (
          <button
            type="button"
            className={buttonVariants({ variant: "link" })}
            onClick={() => {
              setHighOnly(false);
              setOverdueOnly(false);
              setTag("");
            }}
          >
            clear
          </button>
        ) : null}
        <span className="muted filters-status">
          Showing {rows.length} of {total}
        </span>
        <button
          className={buttonVariants({ variant: "outline", size: "sm" })}
          onClick={reload}
        >
          Refresh
        </button>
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
        <Loading />
      ) : incidents.error ? (
        <Notice>{incidents.error}</Notice>
      ) : (
        <>
          <div className="table-wrap">
            {rows.length === 0 ? (
              <EmptyState>
                {anyFilter
                  ? "No incidents match. Widen the status tab or clear a filter."
                  : tab === "new"
                    ? "The queue is clear. Nothing new is waiting."
                    : "No incidents with this status."}
              </EmptyState>
            ) : (
              <table className="table-cards">
                <thead>
                  <tr>
                    {canTriage ? (
                      <th className="inbox-check">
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
                    <th>Risk</th>
                    <th>Status</th>
                    <th>User</th>
                    <th>Channel</th>
                    <th className="num">Events</th>
                    <th>Last seen</th>
                    <th />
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
            )}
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
  return (
    <tr className="clickable" aria-selected={selected} onClick={onSelect}>
      {checkable ? (
        <td className="inbox-check" onClick={(e) => e.stopPropagation()}>
          <input
            type="checkbox"
            aria-label={`Select incident ${incident.id.slice(0, 8)}`}
            checked={checked}
            onChange={onCheck}
          />
        </td>
      ) : null}
      <td data-label="Risk">
        <RiskBadge score={incident.risk_score} />
      </td>
      <td data-label="Status">
        {/* Status and Overdue side by side, both chips (C11): overdue is a
            state, not a footnote in red text. */}
        <div className="flex flex-wrap items-center gap-1.5">
          <StatusBadge status={incident.status} />
          {isOverdue(incident) ? (
            <StatusChip
              tone="danger"
              title={`Past its SLA: it was due ${absoluteTime(incident.sla_due_at)}`}
            >
              Overdue
            </StatusChip>
          ) : null}
        </div>
        {incident.resolution ? (
          <div className="tile-note">
            {incident.resolution.replace("_", " ")}
            {incident.fp_detector ? ` · ${incident.fp_detector}` : ""}
          </div>
        ) : null}
        {autoTicket &&
        (incident.escalated_at || incident.risk_threshold_breached_at) ? (
          <div
            className="tile-note"
            title="An automatic ticket was attempted to any destination with auto-file enabled. The Ticketing page shows each destination's health, not a record of this specific attempt."
          >
            auto-ticket may already exist
          </div>
        ) : null}
      </td>
      <td data-label="User">
        <UserName
          className="path font-sans"
          user={incident.user_ref}
          pseudonymous={incident.user_pseudonymous}
          max={28}
        />
        <AttributedUnverifiedMailbox
          attributed={incident.attributed_unverified_mailbox}
        />
        {(incident.tags ?? []).length > 0 ? (
          <div className="inbox-row-tags">
            {(incident.tags ?? []).map((t) => (
              <Badge key={t} className="badge" data-tone="neutral">
                {t}
              </Badge>
            ))}
          </div>
        ) : null}
      </td>
      <td data-label="Channel" className="muted">
        <ChannelTag channel={incident.channel} />
      </td>
      <td data-label="Events" className="num">
        {incident.event_count}
      </td>
      <td
        data-label="Last seen"
        className="muted"
        title={absoluteTime(incident.last_seen)}
      >
        {relativeTime(incident.last_seen)}
      </td>
      <td data-wide>
        <button
          type="button"
          className={buttonVariants({ variant: "outline", size: "sm" })}
          onClick={(e) => {
            e.stopPropagation();
            onSelect();
          }}
          aria-pressed={selected}
        >
          {selected ? "Open" : "View"}
        </button>
      </td>
    </tr>
  );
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
  const [ticketBusy, setTicketBusy] = useState(false);
  const [ticketResult, setTicketResult] = useState<string | undefined>();
  // With more than one destination the server will not guess which one a
  // click meant, so the analyst chooses; with one, it is used as before.
  const pickDestination = ticketChoices.length > 1;
  const [ticketDestination, setTicketDestination] = useState("");
  const [busy, setBusy] = useState(false);
  const [actionNote, setActionNote] = useState<string | undefined>();
  const isAdmin = session.role === "owner" || session.role === "admin";

  // Ten is enough to see the shape of an incident; the full set is a click
  // away on All events, filtered to this incident.
  const events = useAsync(
    () =>
      api.events({ incident_id: incident.id, limit: 10 }).then((r) => r.events),
    [incident.id],
  );
  const loaded = events.data ?? [];
  const detectors = detectorsIn(loaded);
  const defaultDetector = likelyDetector(loaded);
  const host = loaded.map(trustableHost).find(Boolean) ?? "";

  const createTicket = async () => {
    setTicketBusy(true);
    setTicketResult(undefined);
    try {
      const outcome = await api.createTicket(
        incident.id,
        pickDestination ? ticketDestination : undefined,
      );
      setTicketResult(
        !outcome.ok
          ? `Failed: ${outcome.error}`
          : outcome.external_key
            ? `Ticket sent to ${outcome.destination}: ${outcome.external_key}${outcome.existing ? " (already open)" : ""}.`
            : `Ticket sent to ${outcome.destination}.`,
      );
      if (outcome.ok && outcome.external_key) onChanged();
    } catch (err) {
      setTicketResult(
        err instanceof Error ? err.message : "Could not create a ticket",
      );
    } finally {
      setTicketBusy(false);
    }
  };

  const act = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true);
    setActionNote(undefined);
    try {
      await fn();
      setActionNote(ok);
      onChanged();
    } catch (err) {
      setActionNote(err instanceof Error ? err.message : "Could not do that");
    } finally {
      setBusy(false);
    }
  };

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
          <button
            type="button"
            className={buttonVariants({ variant: "outline", size: "icon-sm" })}
            onClick={onClose}
            aria-label="Close incident panel"
          >
            <X size={14} strokeWidth={2.25} aria-hidden="true" />
          </button>
        </div>
        <div className="triage-score-row">
          <span className="triage-score" data-band={band}>
            {incident.risk_score}
          </span>
          <div className="triage-score-meta">
            <RiskBadge score={incident.risk_score} />
            <span className="muted">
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
                <Link to={policyEditorLink(incident.policy_id)}>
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
          <div className="notice notice-error" style={{ margin: 0 }}>
            Overdue: SLA was due {relativeTime(incident.sla_due_at)}.
          </div>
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
          <p className="tile-note" style={{ marginTop: 0 }}>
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
        {canTriage && incident.status !== "resolved" ? (
          <ResolveButtons
            key={defaultDetector}
            detectors={detectors}
            defaultDetector={defaultDetector}
            busy={busy}
            onResolve={(resolution, fp) =>
              onResolve(incident.id, resolution, fp)
            }
          />
        ) : null}
        {canTriage ? (
          <div className="triage-actions">
            {incident.status !== "waiting" && incident.status !== "resolved" ? (
              <button
                type="button"
                className={buttonVariants({ variant: "outline", size: "sm" })}
                disabled={busy}
                title="Parked on someone outside the security team. Still open, still on the SLA clock."
                onClick={() =>
                  act(
                    () => api.setIncidentStatus(incident.id, "waiting"),
                    "Marked as waiting on someone.",
                  )
                }
              >
                Waiting on someone
              </button>
            ) : null}
            {incident.status === "waiting" ? (
              <button
                type="button"
                className={buttonVariants({ variant: "outline", size: "sm" })}
                disabled={busy}
                onClick={() =>
                  act(
                    () => api.setIncidentStatus(incident.id, "investigating"),
                    "Back to investigating.",
                  )
                }
              >
                Back to investigating
              </button>
            ) : null}
            {isAdmin && host && incident.policy_id ? (
              <button
                type="button"
                className={buttonVariants({ variant: "outline", size: "sm" })}
                disabled={busy}
                title={`Events to ${host} under this policy will still be recorded but will no longer open incidents. Reversible under Trusted activity.`}
                onClick={() =>
                  act(async () => {
                    await inboxApi.trust({
                      destination: host,
                      policy_id: incident.policy_id,
                      note: `From incident ${incident.id.slice(0, 8)}`,
                    });
                    onTrusted();
                  }, `${host} is now trusted for this policy.`)
                }
              >
                Trust {host}
              </button>
            ) : null}
          </div>
        ) : null}
        <EscalateControl
          incident={incident}
          canTriage={canTriage}
          onChanged={onChanged}
        />
        {incident.tickets && incident.tickets.length > 0 ? (
          <div className="tile-note" style={{ margin: "0 0 8px" }}>
            Tickets:{" "}
            {incident.tickets.map((t, i) => (
              <span key={t.id}>
                {i > 0 ? ", " : ""}
                {t.external_key && t.external_url ? (
                  <a href={t.external_url} target="_blank" rel="noreferrer">
                    {t.external_key}
                  </a>
                ) : (
                  <span title={t.last_error}>
                    {t.state === "failed"
                      ? `${t.destination}: failed`
                      : `${t.destination}: creating…`}
                  </span>
                )}
                {t.external_status ? ` (${t.external_status})` : ""}
              </span>
            ))}
          </div>
        ) : null}
        <div className="triage-actions">
          {session.role === "owner" ||
          session.role === "admin" ||
          session.role === "auditor" ? (
            <a
              className={buttonVariants({ variant: "outline", size: "sm" })}
              href={`/api/v1/incidents/${incident.id}/breach-notification`}
              title="A starting point for the regulator-facing report a severe incident may require -- review with counsel before sending anything."
            >
              Breach notification draft
            </a>
          ) : null}
          {canTriage && pickDestination ? (
            <select
              className="select"
              aria-label="Ticketing destination"
              value={ticketDestination}
              onChange={(e) => setTicketDestination(e.target.value)}
            >
              <option value="">Send ticket to…</option>
              {ticketChoices.map((c) => (
                <option key={c.name} value={c.name}>
                  {c.label}
                </option>
              ))}
            </select>
          ) : null}
          {canTriage ? (
            <button
              type="button"
              className={buttonVariants({ variant: "outline", size: "sm" })}
              onClick={createTicket}
              disabled={ticketBusy || (pickDestination && !ticketDestination)}
              title="Open a ServiceNow or Jira record for this incident, or send it to your ticketing webhook (see Settings › Ticketing)."
            >
              {ticketBusy ? "Sending…" : "Create ticket"}
            </button>
          ) : null}
        </div>
        {actionNote ? <p className="tile-note">{actionNote}</p> : null}
        {ticketResult ? (
          <div
            className={
              ticketResult.startsWith("Ticket sent")
                ? "notice notice-success"
                : "notice notice-error"
            }
            style={{ margin: 0 }}
          >
            {ticketResult}
          </div>
        ) : null}
      </div>
    </Sheet>
  );
}

/** The policy events behind an incident, oldest last. */
function IncidentTimeline({
  incident,
  session,
  events,
}: {
  incident: Incident;
  session: SessionInfo;
  events: AsyncState<EventRow[]>;
}) {
  if (events.loading && !events.data)
    return <div className="empty">Loading events…</div>;
  if (events.error) return <Notice>{events.error}</Notice>;

  const rows = events.data ?? [];
  if (rows.length === 0)
    return <div className="empty">No events recorded.</div>;

  return (
    <>
      <ol className="timeline">
        {rows.map((event) => (
          <li key={event.id} className="timeline-item">
            <span
              className="timeline-when mono"
              title={absoluteTime(event.occurred_at)}
            >
              {relativeTime(event.occurred_at)}
            </span>
            <span
              className="timeline-dot"
              data-tone={
                event.verdict === "block" || event.verdict === "quarantine"
                  ? "critical"
                  : event.verdict === "warn" || event.verdict === "justify"
                    ? "warning"
                    : "neutral"
              }
              aria-hidden="true"
            />
            <div className="timeline-body">
              <div>
                <strong>{event.operation}</strong>{" "}
                <span className="path" title={event.object_path}>
                  {shortPath(event.object_path)}
                </span>
              </div>
              <UnverifiedMailbox mailbox={event.unverified_mailbox} />
              <EmployeeReportNote report={event.employee_fp_report} />
              <div className="muted timeline-dest">
                <Destination event={event} />
                <AllowDeviceLink event={event} session={session} />
              </div>
              <div className="muted">
                {describeMatches(event.matches) || "nothing specific"} ·{" "}
                {event.verdict}
                {event.enforced ? "" : " (monitored)"}
                {event.redacted ? " · content redacted" : ""}
                {event.sanitized ? " · attachment sanitized" : ""}
                {event.justification
                  ? ` · reason given: “${event.justification}”`
                  : ""}
                {event.justification_declined
                  ? " · declined to give a reason"
                  : ""}
              </div>
              <EvidencePanel eventID={event.id} session={session} />
            </div>
          </li>
        ))}
      </ol>
      {incident.event_count > rows.length ? (
        <p className="tile-note">
          Showing the latest {rows.length} of {incident.event_count}.
        </p>
      ) : null}
    </>
  );
}
