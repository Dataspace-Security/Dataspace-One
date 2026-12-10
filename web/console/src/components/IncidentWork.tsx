import { useState } from "react";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { groupRepeats, type RepeatGroup } from "../lib/eventGroups";
import { FileText, Hourglass, ShieldCheck, Ticket, Undo2 } from "lucide-react";
import {
  api,
  isIncidentChanged,
  type EventRow,
  type Incident,
  type IncidentNote,
  type SessionInfo,
} from "../lib/api";
import {
  absoluteTime,
  describeDestination,
  describeMatches,
  eventHeadline,
  operationLabel,
  relativeTime,
  shortPath,
  verdictOutcome,
  clockTime,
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
import { incidentIsOpen } from "../lib/incidentLifecycle";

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
  /** Full-width rows, one action per line (the detail page's Next steps),
   *  without the inline resolve buttons: that page resolves via its dialog. */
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
      // A stale refusal is told by the incident page, which reloads.
      setActionNote(
        isIncidentChanged(err)
          ? undefined
          : err instanceof Error
            ? err.message
            : "Could not do that",
      );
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
    canTriage && incidentIsOpen(incident.status) ? (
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
    incidentIsOpen(incident.status) ? (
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
            () =>
              api.setIncidentStatus(incident.id, "waiting", {
                status: incident.status,
              }),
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
            () =>
              api.setIncidentStatus(incident.id, "investigating", {
                status: incident.status,
              }),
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
    <Button
      asChild
      variant="outline"
      size={size}
      intent="export"
      className={btn}
    >
      <a
        href={`/api/v1/incidents/${incident.id}/breach-notification`}
        title="A starting point for the regulator-facing report a severe incident may require -- review with counsel before sending anything."
      >
        <FileText aria-hidden="true" />
        Breach notification draft
      </a>
    </Button>
  ) : null;

  // PRD 49: the CERT-In report, due six hours after the incident was
  // noticed. The same people as the breach draft; a text file to e-mail.
  const certIn = mayDraftBreach ? (
    <Button
      asChild
      variant="outline"
      size={size}
      intent="export"
      className={btn}
    >
      <a
        href={`/api/v1/incidents/${incident.id}/cert-in?format=text`}
        title="The CERT-In incident report fields, filled from what was recorded. CERT-In expects the report within six hours of noticing the incident."
      >
        <FileText aria-hidden="true" />
        CERT-In report
      </a>
    </Button>
  ) : null;

  const destination =
    canTriage && pickDestination ? (
      <Select
        value={ticketDestination || "__default__"}
        onValueChange={(v) =>
          setTicketDestination(v === "__default__" ? "" : v)
        }
      >
        <SelectTrigger
          size={stacked ? "default" : "sm"}
          aria-label="Ticketing destination"
          className={stacked ? "w-full" : "w-fit"}
        >
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="__default__">Send ticket to…</SelectItem>
          {ticketChoices.map((c) => (
            <SelectItem key={c.name} value={c.name}>
              {c.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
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
        {certIn}
        {escalate}
        {waiting}
        {backToInvestigating}
        {trust}
        {tickets}
        {notes}
        {/* No one-click "Resolve as" here: the page's header has Resolve…
            and Next steps has Mark false positive…, both through the dialog
            with a note. A True-positive default beside a false-positive
            button read as a contradiction (I-7 low). */}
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
          {certIn}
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
  return [device, event.destination_detail || detail]
    .filter(Boolean)
    .join(" · ");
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

/** A path with a break opportunity after each separator, so a phone wraps
 *  it at a folder and never mid-word. */
function breakablePath(path: string): React.ReactNode {
  const parts = path.split(/(?<=[\\/])/);
  return parts.map((part, i) => (
    <span key={i}>
      {part}
      {i < parts.length - 1 ? <wbr /> : null}
    </span>
  ));
}

/** "Mon 10:02", or "Mon 10:02–10:09" for a run inside one day. */
function clockSpan(from: string, to?: string): string {
  const day = (d: Date) => d.toLocaleDateString("en-GB", { weekday: "short" });
  const hm = (d: Date) =>
    `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
  const a = new Date(from);
  if (!to) return `${day(a)} ${hm(a)}`;
  const b = new Date(to);
  return a.toDateString() === b.toDateString()
    ? `${day(a)} ${hm(a)}–${hm(b)}`
    : `${day(a)} ${hm(a)} – ${day(b)} ${hm(b)}`;
}

type StoryItem =
  | { kind: "events"; at: number; group: RepeatGroup }
  | { kind: "opened"; at: number }
  | { kind: "sla"; at: number }
  | { kind: "note"; at: number; note: IncidentNote };

/**
 * The timeline's items. Story folds repeats of the same file to the same
 * place within an hour ("×4") and adds the incident's own marks -- opened,
 * each note, SLA passed -- from the incident's fields; Raw lists every event
 * unfolded and nothing else. Newest first either way.
 */
export function storyItems(
  incident: Pick<
    Incident,
    "first_seen" | "sla_due_at" | "status" | "resolved_at"
  >,
  events: readonly EventRow[],
  notes: readonly IncidentNote[],
  mode: "story" | "raw",
  now = Date.now(),
): StoryItem[] {
  const groups =
    mode === "story"
      ? groupRepeats(events, { splitOutcome: true })
      : events.map((e) => ({ rep: e, events: [e] }));
  const items: StoryItem[] = groups.map((group) => ({
    kind: "events",
    at: new Date(group.rep.occurred_at).getTime(),
    group,
  }));
  if (mode === "story") {
    items.push({ kind: "opened", at: new Date(incident.first_seen).getTime() });
    for (const note of notes)
      items.push({
        kind: "note",
        at: new Date(note.created_at).getTime(),
        note,
      });
    if (incident.sla_due_at) {
      const due = new Date(incident.sla_due_at).getTime();
      const closed = incident.resolved_at
        ? new Date(incident.resolved_at).getTime()
        : undefined;
      // Passed: the deadline is behind us and the case was still open then.
      if (due < now && (closed === undefined || closed > due))
        items.push({ kind: "sla", at: due });
    }
  }
  return items.sort((a, b) => b.at - a.at);
}

/** The ring colour of a mark that is not an event. */
const MARK_RING = {
  opened: "border-muted-foreground",
  note: "border-(--tile-c2-fg)",
  sla: "border-tone-warning-dot",
} as const;

function Mark({
  ring,
  title,
  when,
  children,
}: {
  ring: string;
  title: React.ReactNode;
  when: string;
  children?: React.ReactNode;
}) {
  return (
    <li className="relative grid grid-cols-[16px_minmax(0,1fr)] gap-x-2.5 pb-[18px] last:pb-0">
      <span
        className={cn(
          "relative z-[1] mx-0.5 mt-1 size-3 rounded-full border-[3px] bg-card",
          ring,
        )}
        aria-hidden="true"
      />
      <div className="min-w-0 text-[13px]">
        <div className="flex items-start gap-3">
          <div className="min-w-0 grow">
            <strong className="text-sm font-semibold text-foreground">
              {title}
            </strong>
            {children}
          </div>
          <span className="shrink-0 whitespace-nowrap text-xs text-muted-foreground tabular-nums">
            {when}
          </span>
        </div>
      </div>
    </li>
  );
}

/**
 * The policy events behind an incident, newest first: a vertical rail, a
 * ring per event in its verdict's colour, the time on the right. Only the
 * events the incident's policy matched -- nothing else the person did. The
 * detail page passes mode "story" (repeats folded, with the incident's own
 * marks); the queue's panel lists the events as they are.
 */
export function IncidentTimeline({
  incident,
  session,
  events,
  mode = "raw",
  notes = [],
}: {
  incident: Incident;
  session: SessionInfo;
  events: AsyncState<EventRow[]>;
  mode?: "story" | "raw";
  /** The incident's notes, drawn as marks in Story mode. */
  notes?: readonly IncidentNote[];
}) {
  const [open, setOpen] = useState<Set<string>>(new Set());
  if (events.loading && !events.data)
    return (
      <p className="py-4 text-center text-[13px] text-foreground-secondary">
        Loading events…
      </p>
    );
  if (events.error) return <Notice>{events.error}</Notice>;

  const rows = events.data ?? [];
  if (rows.length === 0 && mode === "raw")
    return (
      <p className="py-4 text-center text-[13px] text-foreground-secondary">
        No events recorded.
      </p>
    );
  const items = storyItems(incident, rows, notes, mode);

  return (
    <>
      <ol className="relative m-0 list-none p-0 before:absolute before:top-2 before:bottom-2 before:left-[7px] before:w-0.5 before:bg-border">
        {items.map((item) => {
          if (item.kind === "opened")
            return (
              <Mark
                key="opened"
                ring={MARK_RING.opened}
                title="Incident opened"
                when={clockSpan(incident.first_seen)}
              >
                <div className="text-xs text-muted-foreground">
                  {incident.policy_version
                    ? `By policy v${incident.policy_version} · `
                    : ""}
                  same person, channel and policy within an hour
                </div>
              </Mark>
            );
          if (item.kind === "sla")
            return (
              <Mark
                key="sla"
                ring={MARK_RING.sla}
                title="SLA passed"
                when={clockSpan(incident.sla_due_at!)}
              >
                <div
                  className="text-xs text-muted-foreground"
                  title={absoluteTime(incident.sla_due_at)}
                >
                  Due {absoluteTime(incident.sla_due_at)}
                </div>
              </Mark>
            );
          if (item.kind === "note")
            return (
              <Mark
                key={`note-${item.note.id}`}
                ring={MARK_RING.note}
                title={`Note from ${item.note.author_email.split("@")[0]}`}
                when={clockSpan(item.note.created_at)}
              >
                <div className="mt-1 rounded-lg border border-border bg-background px-2.5 py-2 text-[13px] whitespace-pre-wrap text-foreground-secondary [overflow-wrap:anywhere]">
                  {item.note.body}
                </div>
              </Mark>
            );
          const { group } = item;
          const event = group.rep;
          const n = group.events.length;
          const expanded = open.has(event.id);
          const oldest = group.events[n - 1]!;
          return (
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
                    <strong
                      className="text-sm font-semibold text-foreground"
                      title={event.operation}
                    >
                      {eventHeadline(event)}
                    </strong>
                    {n > 1 ? (
                      <span
                        className="ml-1.5 inline-flex h-[18px] items-center rounded-full bg-tone-info-bg px-1.5 align-[1px] text-[11px] font-semibold text-tone-info-fg tabular-nums"
                        title={`${n} events of the same file to the same place within an hour`}
                      >
                        ×{n}
                      </span>
                    ) : null}
                    <div
                      className="text-[13px] text-foreground-secondary [overflow-wrap:break-word]"
                      title={event.object_path}
                    >
                      {fileName(event.object_path) || "—"}
                      {folderOf(event.object_path) ? (
                        <span className="text-muted-foreground">
                          {" "}
                          ·{" "}
                          {breakablePath(
                            shortPath(folderOf(event.object_path), 40),
                          )}
                        </span>
                      ) : null}
                    </div>
                  </div>
                  <span
                    className="shrink-0 whitespace-nowrap text-xs text-muted-foreground tabular-nums"
                    title={absoluteTime(event.occurred_at)}
                  >
                    {n > 1
                      ? clockSpan(oldest.occurred_at, event.occurred_at)
                      : relativeTime(event.occurred_at)}
                  </span>
                </div>
                <UnverifiedMailbox mailbox={event.unverified_mailbox} />
                <EmployeeReportNote report={event.employee_fp_report} />
                <div className="text-xs text-muted-foreground">
                  <span title={fullDestination(event) || undefined}>
                    {destinationLine(event)}
                  </span>{" "}
                  · {describeMatches(event.matches) || "nothing specific"}
                  {n > 1 ? " each time" : ""} · {event.verdict}
                  {event.enforced ? "" : " (monitored)"}
                  {event.redacted ? " · content redacted" : ""}
                  {event.sanitized ? " · attachment sanitized" : ""}
                  {event.channel === "print"
                    ? event.print_stamped
                      ? " · page stamped"
                      : " · page not stamped"
                    : ""}
                  {event.justification
                    ? ` · reason given: “${event.justification}”`
                    : ""}
                  {event.justification_declined
                    ? " · declined to give a reason"
                    : ""}
                </div>
                {n > 1 ? (
                  <>
                    <button
                      type="button"
                      className="mt-1 border-0 bg-transparent p-0 text-[13px] font-semibold text-link hover:underline"
                      aria-expanded={expanded}
                      onClick={() => {
                        const next = new Set(open);
                        if (expanded) next.delete(event.id);
                        else next.add(event.id);
                        setOpen(next);
                      }}
                    >
                      {expanded ? "Hide" : "Show"} {n} occurrences
                    </button>
                    {expanded ? (
                      <ul className="m-0 mt-2 list-none border-l-2 border-border py-0 pl-2.5">
                        {group.events.map((o) => (
                          <li
                            key={o.id}
                            className="text-xs text-muted-foreground tabular-nums"
                          >
                            <span title={absoluteTime(o.occurred_at)}>
                              {clockTime(o.occurred_at)}
                            </span>{" "}
                            · {operationLabel(o.operation)} ·{" "}
                            {verdictOutcome(o)}
                          </li>
                        ))}
                      </ul>
                    ) : null}
                  </>
                ) : null}
                <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1.5 [&>button]:h-7 [&>button]:rounded-md [&>button]:border-0 [&>button]:bg-transparent [&>button]:px-0 [&>button]:text-[13px] [&>button]:font-semibold [&>button]:text-link [&>button]:shadow-none [&>button:hover]:underline">
                  <EvidencePanel eventID={event.id} session={session} />
                  <AllowDeviceLink event={event} session={session} />
                </div>
              </div>
            </li>
          );
        })}
      </ol>
      {incident.event_count > rows.length ? (
        <p className="mt-3 mb-0 text-[12.5px] text-foreground-secondary">
          Showing the latest {rows.length} of {incident.event_count}.
        </p>
      ) : null}
    </>
  );
}
