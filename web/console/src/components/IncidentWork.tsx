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
  describeDestination,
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
import { Notice } from "./ui";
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
  stacked = false,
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
  /** Full-width rows, one action per line (the detail page's Next steps). */
  stacked?: boolean;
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

  // The detail page lists the actions as full-width rows, one per line, as
  // the mockup's Next steps card does; the queue's panel keeps them in rows.
  const btn = stacked ? "w-full justify-start" : undefined;
  const size = stacked ? "default" : "sm";

  const resolveBlock =
    canTriage && incident.status !== "resolved" ? (
      <ResolveButtons
        key={defaultDetector}
        detectors={detectors}
        defaultDetector={defaultDetector}
        busy={busy}
        onResolve={(resolution, fp) => onResolve(incident.id, resolution, fp)}
      />
    ) : null;

  const waiting =
    canTriage &&
    incident.status !== "waiting" &&
    incident.status !== "resolved" ? (
      <Button
        type="button"
        variant="outline"
        size={size}
        intent="undo"
        className={btn}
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
    ) : null;

  const backToInvestigating =
    canTriage && incident.status === "waiting" ? (
      <Button
        type="button"
        variant="outline"
        size={size}
        intent="undo"
        className={btn}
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
    ) : null;

  const trust =
    canTriage && isAdmin && host && incident.policy_id ? (
      <Button
        type="button"
        variant="outline"
        size={size}
        intent="configure"
        className={btn}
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
    ) : null;

  const escalate = (
    <EscalateControl
      incident={incident}
      canTriage={canTriage}
      onChanged={onChanged}
      stacked={stacked}
    />
  );

  const tickets =
    incident.tickets && incident.tickets.length > 0 ? (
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
    ) : null;

  const breach = mayDraftBreach ? (
    <Button asChild variant="outline" size={size} intent="export" className={btn}>
      <a
        href={`/api/v1/incidents/${incident.id}/breach-notification`}
        title="A starting point for the regulator-facing report a severe incident may require -- review with counsel before sending anything."
      >
        <FileText aria-hidden="true" />
        Breach notification draft
      </a>
    </Button>
  ) : null;

  const destination =
    canTriage && pickDestination ? (
      <select
        className={cn(
          "rounded-md border border-input bg-card px-2 text-[13px] text-foreground",
          stacked ? "h-9 w-full" : "h-8",
        )}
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
    ) : null;

  const ticket = canTriage ? (
    <Button
      type="button"
      variant="outline"
      size={size}
      intent="share"
      className={btn}
      onClick={createTicket}
      disabled={ticketBusy || (pickDestination && !ticketDestination)}
      title="Open a ServiceNow or Jira record for this incident, or send it to your ticketing webhook (see Settings › Ticketing)."
    >
      <Ticket aria-hidden="true" />
      {ticketBusy ? "Sending…" : "Create ticket"}
    </Button>
  ) : null;

  const notes = (
    <>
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
    </>
  );

  if (stacked) {
    return (
      <div className={cn("flex flex-col gap-2", className)}>
        {destination}
        {ticket}
        {breach}
        {escalate}
        {waiting}
        {backToInvestigating}
        {trust}
        {tickets}
        {notes}
        {resolveBlock ? (
          <div className="mt-2 border-t border-border pt-3">{resolveBlock}</div>
        ) : null}
      </div>
    );
  }

  return (
    <div className={cn("flex flex-col gap-3", className)}>
      {resolveBlock}
      {canTriage ? (
        <div className="flex flex-wrap items-center gap-2 empty:hidden">
          {waiting}
          {backToInvestigating}
          {trust}
        </div>
      ) : null}
      {escalate}
      {tickets}
      {mayDraftBreach || canTriage ? (
        <div className="flex flex-wrap items-center gap-2">
          {breach}
          {destination}
          {ticket}
        </div>
      ) : null}
      {notes}
    </div>
  );
}

/** The last segment of a path: the file a person would recognise. */
function fileName(path: string | undefined): string {
  return path?.split(/[\\/]/).pop() ?? "";
}

/** The folder a file sat in, without the file's own name. */
function folderOf(path: string | undefined): string {
  if (!path) return "";
  const name = fileName(path);
  return path.slice(0, path.length - name.length).replace(/[\\/]$/, "");
}

/** Where the event's data went, on one line ("removable · SanDisk 64GB"). */
function destinationLine(event: EventRow): string {
  const { device, detail } = describeDestination(event);
  return [device, detail].filter(Boolean).join(" · ") || "—";
}

/** The same, uncut, for the line's title: the shortened detail in full. */
function fullDestination(event: EventRow): string {
  const { device, detail } = describeDestination(event);
  return [device, event.destination_detail || detail].filter(Boolean).join(" · ");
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
            className="relative grid grid-cols-[16px_minmax(0,1fr)] gap-x-2.5 pb-[18px] last:pb-0"
          >
            <span
              className={cn(
                "relative z-[1] mx-0.5 mt-1 size-3 rounded-full border-[3px] bg-card",
                RING[verdictTone(event.verdict)],
              )}
              data-tone={verdictTone(event.verdict)}
              aria-hidden="true"
            />
            <div className="min-w-0 text-[13px]">
              <div className="flex items-start gap-3">
                <div className="min-w-0 grow">
                  <strong className="text-sm font-semibold text-foreground">
                    {event.operation}
                  </strong>
                  <div
                    className="break-all text-[13px] text-foreground-secondary"
                    title={event.object_path}
                  >
                    {fileName(event.object_path) || "—"}
                    {folderOf(event.object_path) ? (
                      <span className="text-muted-foreground">
                        {" "}
                        · {shortPath(folderOf(event.object_path), 40)}
                      </span>
                    ) : null}
                  </div>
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
              <div className="text-xs text-muted-foreground">
                <span title={fullDestination(event) || undefined}>
                  {destinationLine(event)}
                </span>{" "}
                ·{" "}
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
              <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 [&>button]:h-7 [&>button]:rounded-md [&>button]:border-0 [&>button]:bg-transparent [&>button]:px-0 [&>button]:text-[13px] [&>button]:font-semibold [&>button]:text-link [&>button]:shadow-none [&>button:hover]:underline [&_a]:mt-0">
                <EvidencePanel eventID={event.id} session={session} />
                <AllowDeviceLink event={event} session={session} />
              </div>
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
