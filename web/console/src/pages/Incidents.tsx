import { useState } from "react";
import { api, type Incident, type SessionInfo } from "../lib/api";
import {
  absoluteTime,
  describeMatches,
  relativeTime,
  shortPath,
} from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { EvidencePanel, TriagePanel } from "../components/triage";
import {
  Destination,
  EmptyState,
  Loading,
  Notice,
  PageHead,
  RiskBadge,
  StatusBadge,
} from "../components/ui";

const RESOLUTIONS = [
  { value: "true_positive", label: "True positive" },
  { value: "false_positive", label: "False positive" },
  { value: "accepted_risk", label: "Accepted risk" },
] as const;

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

export function Incidents({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [status, setStatus] = useState("new");
  const [expanded, setExpanded] = useState<string | undefined>();
  const [error, setError] = useState<string | undefined>();

  const incidents = useAsync(() => api.incidents(status), [status], {
    onUnauthenticated,
  });

  // An auditor reads everything and changes nothing.
  const canResolve = session.role !== "auditor";

  const resolve = async (id: string, resolution: string) => {
    setError(undefined);
    try {
      await api.resolveIncident(id, resolution);
      incidents.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not resolve");
    }
  };

  const rows = incidents.data ?? [];

  return (
    <>
      <PageHead
        title="Incidents"
        subtitle="Grouped by user, channel, and policy within an hour — one burst is one incident."
      />

      {error ? <Notice>{error}</Notice> : null}

      <div className="filters">
        <select
          className="select"
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          aria-label="Filter by status"
        >
          <option value="new">Open</option>
          <option value="investigating">Investigating</option>
          <option value="resolved">Resolved</option>
          <option value="">All</option>
        </select>
        <button className="button button-small" onClick={incidents.reload}>
          Refresh
        </button>
      </div>

      {incidents.loading && !incidents.data ? (
        <Loading />
      ) : incidents.error ? (
        <Notice>{incidents.error}</Notice>
      ) : (
        <div className="table-wrap">
          {rows.length === 0 ? (
            <EmptyState>No incidents with this status.</EmptyState>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Risk</th>
                  <th>Status</th>
                  <th>User</th>
                  <th>Channel</th>
                  <th className="num">Events</th>
                  <th>First seen</th>
                  <th>Last seen</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {rows.map((incident) => (
                  <IncidentRow
                    key={incident.id}
                    incident={incident}
                    expanded={expanded === incident.id}
                    onToggle={() =>
                      setExpanded(
                        expanded === incident.id ? undefined : incident.id,
                      )
                    }
                    canResolve={canResolve}
                    onResolve={resolve}
                    session={session}
                    onChanged={incidents.reload}
                  />
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </>
  );
}

function IncidentRow({
  incident,
  expanded,
  onToggle,
  canResolve,
  onResolve,
  session,
  onChanged,
}: {
  incident: Incident;
  expanded: boolean;
  onToggle: () => void;
  canResolve: boolean;
  onResolve: (id: string, resolution: string) => void;
  session: SessionInfo;
  onChanged: () => void;
}) {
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

  return (
    <>
      <tr>
        <td>
          <RiskBadge score={incident.risk_score} />
        </td>
        <td>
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
          {incident.escalated_at || incident.risk_threshold_breached_at ? (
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
        <td>
          <span className="path">{shortPath(incident.user_ref, 28)}</span>
        </td>
        <td className="muted">{incident.channel ?? "—"}</td>
        <td className="num">{incident.event_count}</td>
        <td className="muted" title={absoluteTime(incident.first_seen)}>
          {relativeTime(incident.first_seen)}
        </td>
        <td className="muted" title={absoluteTime(incident.last_seen)}>
          {relativeTime(incident.last_seen)}
        </td>
        <td>
          <button className="button button-small" onClick={onToggle}>
            {expanded ? "Hide" : "Events"}
          </button>
        </td>
      </tr>

      {expanded ? (
        <tr>
          <td colSpan={8} style={{ background: "var(--wash)" }}>
            {/* Resolve sits above the event list, not below it. An incident
                with forty events would otherwise bury the only action on the
                page under a scroll. */}
            {canResolve && incident.status !== "resolved" ? (
              <div
                className="filters"
                style={{ marginTop: 10, marginBottom: 6 }}
              >
                <span className="muted" style={{ fontSize: 12.5 }}>
                  Resolve as:
                </span>
                {RESOLUTIONS.map((r) => (
                  <button
                    key={r.value}
                    className="button button-small"
                    onClick={() => onResolve(incident.id, r.value)}
                  >
                    {r.label}
                  </button>
                ))}
              </div>
            ) : null}
            {session.role === "admin" || session.role === "auditor" ? (
              <p style={{ margin: "8px 0" }}>
                <a
                  className="button button-small"
                  href={`/api/v1/incidents/${incident.id}/breach-notification`}
                  title="A starting point for the regulator-facing report a severe incident may require -- review with counsel before sending anything."
                >
                  Draft breach notification
                </a>
              </p>
            ) : null}
            {canResolve ? (
              <p style={{ margin: "8px 0" }}>
                <button
                  className="button button-small"
                  onClick={createTicket}
                  disabled={ticketBusy}
                  title="Send this incident to your configured ticketing webhook (see the Ticketing page)."
                >
                  {ticketBusy ? "Sending…" : "Create ticket"}
                </button>
                {ticketResult ? (
                  <span className="tile-note" style={{ marginLeft: 8 }}>
                    {ticketResult}
                  </span>
                ) : null}
              </p>
            ) : null}
            <TriagePanel
              incident={incident}
              session={session}
              canTriage={canResolve}
              onChanged={onChanged}
            />
            <IncidentDetail incident={incident} session={session} />
          </td>
        </tr>
      ) : null}
    </>
  );
}

/** The events behind an incident, loaded only when the row is opened. */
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
      <table style={{ margin: "8px 0" }}>
        <thead>
          <tr>
            <th>When</th>
            <th>Operation</th>
            <th>Object</th>
            <th>Destination</th>
            <th>Detected</th>
            <th>Verdict</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((event) => (
            <tr key={event.id}>
              <td className="muted" title={absoluteTime(event.occurred_at)}>
                {relativeTime(event.occurred_at)}
              </td>
              <td className="muted">{event.operation}</td>
              <td>
                {/* Paths come from the endpoint and can contain anything a user
                  can name a file. React escapes it; the title carries the full
                  value for inspection. */}
                <span className="path" title={event.object_path}>
                  {shortPath(event.object_path)}
                </span>
              </td>
              <td className="muted">
                <Destination event={event} />
              </td>
              <td className="muted">{describeMatches(event.matches) || "—"}</td>
              <td>
                {event.verdict}
                {event.enforced ? "" : " (monitored)"}
                <div style={{ marginTop: 4 }}>
                  <EvidencePanel eventID={event.id} session={session} />
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {incident.event_count > rows.length ? (
        <p className="tile-note" style={{ paddingBottom: 8 }}>
          Showing {rows.length} of {incident.event_count}.
        </p>
      ) : null}
    </>
  );
}
