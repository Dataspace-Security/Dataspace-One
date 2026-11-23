import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { X } from "lucide-react";
import { api, type Incident, type SessionInfo } from "../lib/api";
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
import { useAsync } from "../lib/useAsync";
import { EvidencePanel, TriagePanel } from "../components/triage";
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
import { autoTicketPossible } from "../lib/autoTicket";
import { displayUser, userContext } from "../lib/people";
import { UserName } from "../components/UserName";
import { RevealButton } from "../components/RevealButton";
import { EmployeeReportNote } from "../components/EmployeeReport";

const RESOLUTIONS = [
  { value: "true_positive", label: "True positive" },
  { value: "false_positive", label: "False positive" },
  { value: "accepted_risk", label: "Accepted risk" },
] as const;

type Tab = "new" | "investigating" | "resolved" | "all";

const TABS: readonly { value: Tab; label: string }[] = [
  { value: "new", label: "Open" },
  { value: "investigating", label: "Investigating" },
  { value: "resolved", label: "Resolved" },
  { value: "all", label: "All" },
];

// Computed client-side from sla_due_at rather than trusting escalated_at
// alone: the escalation sweep runs on its own interval (see
// internal/server/maintenance/escalation.go), so an incident can be
// genuinely overdue for a few minutes before the sweep has caught it, and
// the row should say so without waiting.
function isOverdue(incident: Incident): boolean {
  return (
    incident.status !== "resolved" &&
    !!incident.sla_due_at &&
    new Date(incident.sla_due_at).getTime() < Date.now()
  );
}

/**
 * The incident list and, beside it, the one incident being worked.
 *
 * One request for every status rather than one per tab: the tabs then carry
 * live counts, switching between them costs nothing, and the selected incident
 * survives a tab change instead of vanishing with the row that opened it.
 */
export function Incidents({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [tab, setTab] = useState<Tab>("new");
  const [highOnly, setHighOnly] = useState(false);
  const [overdueOnly, setOverdueOnly] = useState(false);
  const [selectedId, setSelectedId] = useState<string | undefined>();
  const [error, setError] = useState<string | undefined>();

  // ?id= selects an incident on arrival -- how the command palette opens
  // one. An effect rather than the initial state, because the page is keyed
  // on the path alone and does not remount for a new query string.
  const [params, setParams] = useSearchParams();
  const linkedId = params.get("id");
  useEffect(() => {
    if (linkedId) setSelectedId(linkedId);
  }, [linkedId]);
  // ?overdue=1 is how the dashboard's "Overdue" row arrives: every status,
  // narrowed to what is past its SLA. Applied on arrival only; the chips
  // and tabs are the person's from then on.
  const arrivedForOverdue = params.get("overdue") === "1";
  useEffect(() => {
    if (!arrivedForOverdue) return;
    setTab("all");
    setOverdueOnly(true);
  }, [arrivedForOverdue]);
  // Closing takes the link out of the address as well, so a reload does not
  // reopen what was just closed and the same link can open it again.
  const closePanel = () => {
    setSelectedId(undefined);
    if (linkedId) {
      setParams(withoutRecordLink(params.toString()), { replace: true });
    }
  };

  const incidents = useAsync(() => api.incidents(""), [], {
    onUnauthenticated,
  });
  // Whether escalation could have auto-filed a ticket at all; a failure to
  // read the destinations just leaves the hint off.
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
  const canResolve = session.role !== "auditor";

  const all = useMemo(() => incidents.data ?? [], [incidents.data]);
  const counts = useMemo(
    () => ({
      new: all.filter((i) => i.status === "new").length,
      investigating: all.filter((i) => i.status === "investigating").length,
      resolved: all.filter((i) => i.status === "resolved").length,
      all: all.length,
    }),
    [all],
  );

  const rows = all.filter(
    (i) =>
      (tab === "all" || i.status === tab) &&
      (!highOnly || i.risk_score >= 60) &&
      (!overdueOnly || isOverdue(i)),
  );

  // The selected incident is looked up from the latest load, so a resolve or
  // an assignment shows in the panel as soon as the list has reloaded.
  const selected = selectedId
    ? all.find((i) => i.id === selectedId)
    : undefined;

  const resolve = async (id: string, resolution: string) => {
    setError(undefined);
    try {
      await api.resolveIncident(id, resolution);
      incidents.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not resolve");
    }
  };

  const anyFilter = highOnly || overdueOnly;

  return (
    <>
      <PageHead
        title="Incidents"
        subtitle="Grouped by user, channel, and policy within an hour — one burst is one incident."
        actions={
          <button className="button button-small" onClick={incidents.reload}>
            Refresh
          </button>
        }
      />

      {error ? <Notice>{error}</Notice> : null}

      <div className="filters">
        <Segmented
          kind="tabs"
          label="Filter by status"
          value={tab}
          onChange={setTab}
          options={TABS.map((t) => ({ ...t, count: counts[t.value] }))}
        />
        <span className="filters-divider" aria-hidden="true" />
        <Chip on={highOnly} onClick={() => setHighOnly(!highOnly)}>
          Risk ≥ High
        </Chip>
        <Chip on={overdueOnly} onClick={() => setOverdueOnly(!overdueOnly)}>
          Overdue
        </Chip>
        {anyFilter ? (
          <button
            type="button"
            className="link-button"
            onClick={() => {
              setHighOnly(false);
              setOverdueOnly(false);
            }}
          >
            clear
          </button>
        ) : null}
        <span className="muted filters-status">
          Showing {rows.length} of {all.length}
        </span>
      </div>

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
                  : "No incidents with this status."}
              </EmptyState>
            ) : (
              <table className="table-cards">
                <thead>
                  <tr>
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
                      onSelect={() => setSelectedId(incident.id)}
                      autoTicket={autoTicket}
                    />
                  ))}
                </tbody>
              </table>
            )}
          </div>

          {/* The selected incident is a slide-over sheet over the list, not a
              second column: the table stays full width and scannable behind a
              dimmed backdrop, and the actions live at a fixed foot. */}
          {selected ? (
            <IncidentPanel
              key={selected.id}
              incident={selected}
              session={session}
              canResolve={canResolve}
              onResolve={resolve}
              onChanged={incidents.reload}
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
  onSelect,
  autoTicket,
}: {
  incident: Incident;
  selected: boolean;
  onSelect: () => void;
  /** Whether escalation could have filed a ticket in this workspace. */
  autoTicket: boolean;
}) {
  return (
    <tr className="clickable" aria-selected={selected} onClick={onSelect}>
      <td data-label="Risk">
        <RiskBadge score={incident.risk_score} />
      </td>
      <td data-label="Status">
        <StatusBadge status={incident.status} />
        {incident.resolution ? (
          <div className="tile-note">
            {incident.resolution.replace("_", " ")}
          </div>
        ) : null}
        {isOverdue(incident) ? (
          <div
            className="tile-note attention"
            title={`SLA was due ${absoluteTime(incident.sla_due_at)}`}
          >
            overdue
          </div>
        ) : null}
        {autoTicket &&
        (incident.escalated_at || incident.risk_threshold_breached_at) ? (
          <div
            className="tile-note"
            title={
              [
                incident.escalated_at
                  ? `SLA breach noticed ${absoluteTime(incident.escalated_at)}`
                  : null,
                incident.risk_threshold_breached_at
                  ? `risk score crossed the tenant's threshold ${absoluteTime(incident.risk_threshold_breached_at)}`
                  : null,
              ]
                .filter(Boolean)
                .join(" · ") +
              " -- an automatic ticket was attempted then to any destination with auto-file enabled. The Ticketing page shows each destination's health, not a record of this specific attempt."
            }
          >
            auto-ticket may already exist
          </div>
        ) : null}
      </td>
      <td data-label="User">
        <UserName
          className="path"
          user={incident.user_ref}
          pseudonymous={incident.user_pseudonymous}
          max={28}
        />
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
        {/* The whole row selects, but a real button is what the keyboard and
            a screen reader reach. */}
        <button
          type="button"
          className="button button-small"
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
 * Everything about one incident, as a slide-over sheet over the list.
 *
 * An expanded table row pushed every incident below it down the page and
 * disappeared the moment the list refreshed under a status change. A sheet
 * keeps the list full-width and scannable behind a dimmed backdrop, keeps the
 * actions at a fixed foot, and lets an analyst step through rows without the
 * page jumping. It is a real dialog: the focus moves into it, Escape closes
 * it, and a click on the backdrop closes it too.
 */
function IncidentPanel({
  incident,
  session,
  canResolve,
  onResolve,
  onChanged,
  onClose,
}: {
  incident: Incident;
  session: SessionInfo;
  canResolve: boolean;
  onResolve: (id: string, resolution: string) => void;
  onChanged: () => void;
  onClose: () => void;
}) {
  const [resolving, setResolving] = useState(false);
  const [ticketBusy, setTicketBusy] = useState(false);
  const [ticketResult, setTicketResult] = useState<string | undefined>();

  const createTicket = async () => {
    setTicketBusy(true);
    setTicketResult(undefined);
    try {
      const outcome = await api.createTicket(incident.id);
      setTicketResult(
        outcome.ok
          ? `Ticket sent to ${outcome.destination}.`
          : `Failed: ${outcome.error}`,
      );
    } catch (err) {
      setTicketResult(
        err instanceof Error ? err.message : "Could not create a ticket",
      );
    } finally {
      setTicketBusy(false);
    }
  };

  const band = bandOf(incident.risk_score);

  return (
    <Sheet
      label={`Incident: ${displayUser(incident.user_ref, userContext(incident)).text} on ${channelLabel(incident.channel)}`}
      panelClassName="triage-aside"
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
            className="button button-small button-icon"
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
            <dd className="mono">
              <UserName
                user={incident.user_ref}
                pseudonymous={incident.user_pseudonymous}
                max={32}
              />
              <RevealButton incident={incident} />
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
            <dt>Last seen</dt>
            <dd title={absoluteTime(incident.last_seen)}>
              {relativeTime(incident.last_seen)}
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
        <TriagePanel
          incident={incident}
          session={session}
          canTriage={canResolve}
          onChanged={onChanged}
        />
        <section>
          <h3 className="eyebrow">Events · {incident.event_count}</h3>
          <IncidentDetail incident={incident} session={session} />
        </section>
      </div>

      <div className="triage-aside-foot">
        {canResolve && incident.status !== "resolved" ? (
          resolving ? (
            <div className="triage-actions">
              <span className="eyebrow">Resolve as</span>
              {RESOLUTIONS.map((r) => (
                <button
                  key={r.value}
                  type="button"
                  className="button button-small"
                  onClick={() => {
                    setResolving(false);
                    onResolve(incident.id, r.value);
                  }}
                >
                  {r.label}
                </button>
              ))}
              <button
                type="button"
                className="button button-small"
                onClick={() => setResolving(false)}
              >
                Cancel
              </button>
            </div>
          ) : (
            <div className="triage-actions">
              <button
                type="button"
                className="button button-primary"
                onClick={() => setResolving(true)}
              >
                Resolve…
              </button>
            </div>
          )
        ) : null}
        <div className="triage-actions">
          {session.role === "owner" ||
          session.role === "admin" ||
          session.role === "auditor" ? (
            <a
              className="button button-small"
              href={`/api/v1/incidents/${incident.id}/breach-notification`}
              title="A starting point for the regulator-facing report a severe incident may require -- review with counsel before sending anything."
            >
              Breach notification draft
            </a>
          ) : null}
          {canResolve ? (
            <button
              type="button"
              className="button button-small"
              onClick={createTicket}
              disabled={ticketBusy}
              title="Send this incident to your configured ticketing webhook (see the Ticketing page)."
            >
              {ticketBusy ? "Sending…" : "Create ticket"}
            </button>
          ) : null}
        </div>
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

/** The events behind an incident, loaded only when the incident is opened. */
function IncidentDetail({
  incident,
  session,
}: {
  incident: Incident;
  session: SessionInfo;
}) {
  // Ten is enough to see the shape of an incident. The full set is a click away
  // on the events page, filtered to this incident.
  const events = useAsync(
    () =>
      api.events({ incident_id: incident.id, limit: 10 }).then((r) => r.events),
    [incident.id],
  );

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
                {/* Paths come from the endpoint and can contain anything a
                    user can name a file. React escapes it; the title carries
                    the full value for inspection. */}
                <span className="path" title={event.object_path}>
                  {shortPath(event.object_path)}
                </span>
              </div>
              <EmployeeReportNote report={event.employee_fp_report} />
              <div className="muted timeline-dest">
                <Destination event={event} />
              </div>
              <div className="muted">
                {describeMatches(event.matches) || "nothing specific"} ·{" "}
                {event.verdict}
                {event.enforced ? "" : " (monitored)"}
                {event.redacted ? " · content redacted" : ""}
                {event.sanitized ? " · attachment sanitized" : ""}
              </div>
              <EvidencePanel eventID={event.id} session={session} />
            </div>
          </li>
        ))}
      </ol>
      {incident.event_count > rows.length ? (
        <p className="tile-note">
          Showing {rows.length} of {incident.event_count}.
        </p>
      ) : null}
    </>
  );
}
