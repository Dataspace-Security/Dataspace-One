import { useState } from "react";
import { FileText, Hourglass, ShieldCheck, Ticket, Undo2 } from "lucide-react";
import {
  api,
  type EventRow,
  type Incident,
  type SessionInfo,
} from "../lib/api";
import {
  absoluteTime,
  describeMatches,
  relativeTime,
  shortPath,
} from "../lib/format";
import { useAsync, type AsyncState } from "../lib/useAsync";
import {
  detectorsIn,
  inboxApi,
  likelyDetector,
  trustableHost,
  type FPCause,
  type ResolutionValue,
} from "../lib/inbox";
import type { TicketChoice } from "../lib/autoTicket";
import { EvidencePanel } from "./triage";
import { EscalateControl, ResolveButtons } from "./inbox";
import { Destination, Notice } from "./ui";
import { UnverifiedMailbox } from "./UnverifiedMailbox";
import { EmployeeReportNote } from "./EmployeeReport";
import { AllowDeviceLink } from "./AllowDevice";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/*
 * The working parts of one incident, shared by the queue's slide-out panel
 * (pages/Incidents.tsx) and the full page (pages/IncidentDetail.tsx), so the
 * two views offer exactly the same actions, from the same calls, behind the
 * same role gates. Used by those two pages only.
 */

/**
 * The policy events behind an incident. Ten is enough to see the shape of
 * an incident; the timeline says how many more there are.
 */
export function useIncidentEvents(incidentId: string): AsyncState<EventRow[]> {
  return useAsync(
    () =>
      api.events({ incident_id: incidentId, limit: 10 }).then((r) => r.events),
    [incidentId],
  );
}

export type ResolveIncident = (
  id: string,
  resolution: ResolutionValue,
  fp?: { fp_detector?: string; fp_cause?: FPCause },
) => void;

/**
 * Resolve, park, trust, escalate, ticket and the breach draft: every action
 * of the incident, with its gates (an auditor reads and changes nothing; only
 * an owner or admin trusts a destination; the breach draft is for owners,
 * admins and auditors).
 */
export function IncidentActions({
  incident,
  session,
  canTriage,
  ticketChoices = [],
  events,
  onResolve,
  onChanged,
  onTrusted,
  className,
}: {
  incident: Incident;
  session: SessionInfo;
  canTriage: boolean;
  /** Enabled ticketing destinations; with several, the analyst picks one. */
  ticketChoices?: TicketChoice[];
  events: AsyncState<EventRow[]>;
  onResolve: ResolveIncident;
  onChanged: () => void;
  onTrusted: () => void;
  className?: string;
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

  const mayDraftBreach =
    session.role === "owner" ||
    session.role === "admin" ||
    session.role === "auditor";

  return (
    <div className={cn("flex flex-col gap-3", className)}>
      {canTriage && incident.status !== "resolved" ? (
        <ResolveButtons
          key={defaultDetector}
          detectors={detectors}
          defaultDetector={defaultDetector}
          busy={busy}
          onResolve={(resolution, fp) => onResolve(incident.id, resolution, fp)}
        />
      ) : null}
      {canTriage ? (
        <div className="flex flex-wrap items-center gap-2 empty:hidden">
          {incident.status !== "waiting" && incident.status !== "resolved" ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              intent="undo"
              disabled={busy}
              title="Parked on someone outside the security team. Still open, still on the SLA clock."
              onClick={() =>
                act(
                  () => api.setIncidentStatus(incident.id, "waiting"),
                  "Marked as waiting on someone.",
                )
              }
            >
              <Hourglass aria-hidden="true" />
              Waiting on someone
            </Button>
          ) : null}
          {incident.status === "waiting" ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              intent="undo"
              disabled={busy}
              onClick={() =>
                act(
                  () => api.setIncidentStatus(incident.id, "investigating"),
                  "Back to investigating.",
                )
              }
            >
              <Undo2 aria-hidden="true" />
              Back to investigating
            </Button>
          ) : null}
          {isAdmin && host && incident.policy_id ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              intent="configure"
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
              <ShieldCheck aria-hidden="true" />
              Trust {host}
            </Button>
          ) : null}
        </div>
      ) : null}
      <EscalateControl
        incident={incident}
        canTriage={canTriage}
        onChanged={onChanged}
      />
      {incident.tickets && incident.tickets.length > 0 ? (
        <p className="m-0 text-[12.5px] text-foreground-secondary">
          Tickets:{" "}
          {incident.tickets.map((t, i) => (
            <span key={t.id}>
              {i > 0 ? ", " : ""}
              {t.external_key && t.external_url ? (
                <a
                  href={t.external_url}
                  target="_blank"
                  rel="noreferrer"
                  className="text-link hover:underline"
                >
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
        </p>
      ) : null}
      {mayDraftBreach || canTriage ? (
        <div className="flex flex-wrap items-center gap-2">
          {mayDraftBreach ? (
            <Button asChild variant="outline" size="sm" intent="export">
              <a
                href={`/api/v1/incidents/${incident.id}/breach-notification`}
                title="A starting point for the regulator-facing report a severe incident may require -- review with counsel before sending anything."
              >
                <FileText aria-hidden="true" />
                Breach notification draft
              </a>
            </Button>
          ) : null}
          {canTriage && pickDestination ? (
            <select
              className="h-8 rounded-md border border-input bg-card px-2 text-[13px] text-foreground"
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
            <Button
              type="button"
              variant="outline"
              size="sm"
              intent="share"
              onClick={createTicket}
              disabled={ticketBusy || (pickDestination && !ticketDestination)}
              title="Open a ServiceNow or Jira record for this incident, or send it to your ticketing webhook (see Settings › Ticketing)."
            >
              <Ticket aria-hidden="true" />
              {ticketBusy ? "Sending…" : "Create ticket"}
            </Button>
          ) : null}
        </div>
      ) : null}
      {actionNote ? (
        <p className="m-0 text-[12.5px] text-foreground-secondary">
          {actionNote}
        </p>
      ) : null}
      {ticketResult ? (
        <Notice
          tone={ticketResult.startsWith("Ticket sent") ? "success" : "error"}
        >
          {ticketResult}
        </Notice>
      ) : null}
    </div>
  );
}

/** The ring colour of a timeline item, from what the device did. */
function verdictTone(verdict: string): "critical" | "warning" | "neutral" {
  if (verdict === "block" || verdict === "quarantine") return "critical";
  if (verdict === "warn" || verdict === "justify") return "warning";
  return "neutral";
}

const RING: Record<ReturnType<typeof verdictTone>, string> = {
  critical: "border-tone-danger-dot",
  warning: "border-tone-warning-dot",
  neutral: "border-muted-foreground",
};

/**
 * The policy events behind an incident, newest first: a vertical rail, a
 * ring per event in its verdict's colour, the time on the right. Only the
 * events the incident's policy matched -- nothing else the person did.
 */
export function IncidentTimeline({
  incident,
  session,
  events,
}: {
  incident: Incident;
  session: SessionInfo;
  events: AsyncState<EventRow[]>;
}) {
  if (events.loading && !events.data)
    return (
      <p className="py-4 text-center text-[13px] text-foreground-secondary">
        Loading events…
      </p>
    );
  if (events.error) return <Notice>{events.error}</Notice>;

  const rows = events.data ?? [];
  if (rows.length === 0)
    return (
      <p className="py-4 text-center text-[13px] text-foreground-secondary">
        No events recorded.
      </p>
    );

  return (
    <>
      <ol className="relative m-0 list-none p-0 before:absolute before:top-2 before:bottom-2 before:left-[7px] before:w-0.5 before:bg-border">
        {rows.map((event) => (
          <li
            key={event.id}
            className="relative grid grid-cols-[16px_minmax(0,1fr)] gap-x-3 pb-4 last:pb-0"
          >
            <span
              className={cn(
                "relative z-[1] mt-0.5 size-4 rounded-full border-[3px] bg-card",
                RING[verdictTone(event.verdict)],
              )}
              data-tone={verdictTone(event.verdict)}
              aria-hidden="true"
            />
            <div className="min-w-0 text-[13px]">
              <div className="flex items-start gap-3">
                <div className="min-w-0 grow">
                  <strong className="font-semibold text-foreground">
                    {event.operation}
                  </strong>{" "}
                  <span
                    className="break-all text-foreground-secondary"
                    title={event.object_path}
                  >
                    {shortPath(event.object_path)}
                  </span>
                </div>
                <span
                  className="shrink-0 whitespace-nowrap text-xs text-muted-foreground tabular-nums"
                  title={absoluteTime(event.occurred_at)}
                >
                  {relativeTime(event.occurred_at)}
                </span>
              </div>
              <UnverifiedMailbox mailbox={event.unverified_mailbox} />
              <EmployeeReportNote report={event.employee_fp_report} />
              <div className="mt-0.5 text-xs text-foreground-secondary">
                <Destination event={event} />
                <AllowDeviceLink event={event} session={session} />
              </div>
              <div className="mt-0.5 text-xs text-foreground-secondary">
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
        <p className="mt-3 mb-0 text-[12.5px] text-foreground-secondary">
          Showing the latest {rows.length} of {incident.event_count}.
        </p>
      ) : null}
    </>
  );
}
