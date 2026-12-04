import { useState } from "react";
import type { EventRow, Incident, SessionInfo } from "../lib/api";
import type { TimelineItem } from "../lib/api-p2";
import {
  absoluteTime,
  describeDestination,
  describeMatches,
  eventHeadline,
  formatBytes,
  humanize,
  operationLabel,
  clockTime,
} from "../lib/format";
import { EvidencePanel } from "./triage";
import { AllowDeviceLink } from "./AllowDevice";
import { UnverifiedMailbox } from "./UnverifiedMailbox";
import { EmployeeReportNote } from "./EmployeeReport";
import { cn } from "@/lib/utils";

/*
 * The incident's story (incident.md §4.3, chart C13), from the server's
 * timeline (GET /api/v1/incidents/:id, G6): every run of identical events
 * folded into one item ("×4", "Show 4 occurrences"), and the incident's own
 * marks -- opened, each assignment, status change, note, tag, ticket,
 * escalation, SLA passed and resolution -- oldest first, as the mockup reads.
 * One time format throughout: "Mon 10:02", or "Mon 10:02–10:09" for a run.
 */

/** "Mon 10:02", or "Mon 10:02–10:09" for a run inside one day. */
export function clockSpan(from: string, to?: string): string {
  const day = (d: Date) => d.toLocaleDateString("en-GB", { weekday: "short" });
  const hm = (d: Date) =>
    `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
  const a = new Date(from);
  if (!to || to === from) return `${day(a)} ${hm(a)}`;
  const b = new Date(to);
  return a.toDateString() === b.toDateString()
    ? `${day(a)} ${hm(a)}–${hm(b)}`
    : `${day(a)} ${hm(a)} – ${day(b)} ${hm(b)}`;
}

/** What the device did, as the end of a sentence: "would have been blocked". */
export function outcomePhrase(verdict: string, enforced: boolean): string {
  switch (verdict) {
    case "block":
      return enforced ? "blocked" : "would have been blocked";
    case "quarantine":
      return enforced ? "quarantined" : "would have been quarantined";
    case "warn":
      return enforced ? "warned" : "would have warned";
    case "justify":
      return enforced ? "asked for a reason" : "would have asked for a reason";
    case "approve":
      return enforced ? "asked for approval" : "would have asked for approval";
    case "encrypt":
      return enforced ? "encrypted" : "would have been encrypted";
    case "allow":
    case "log":
      return "logged";
    default:
      return humanize(verdict).toLowerCase();
  }
}

const RING: Record<string, string> = {
  danger: "border-tone-danger-dot",
  warning: "border-tone-warning-dot",
  neutral: "border-muted-foreground",
  teal: "border-primary",
  info: "border-(--tile-c2-fg)",
  ok: "border-tone-success-dot",
};

function eventRing(e: EventRow): string {
  if (e.verdict === "block" || e.verdict === "quarantine") return RING.danger!;
  if (e.verdict === "warn" || e.verdict === "justify") return RING.warning!;
  return RING.neutral!;
}

function fileName(path: string | undefined): string {
  return path?.split(/[\\/]/).pop() ?? "";
}

function folderOf(path: string | undefined): string {
  if (!path) return "";
  const name = fileName(path);
  return path.slice(0, path.length - name.length).replace(/[\\/]$/, "");
}

function short(email: string | undefined): string {
  return email ? email.split("@")[0]! : "someone";
}

const RESOLUTION_WORDS: Record<string, string> = {
  true_positive: "true positive",
  false_positive: "false positive",
  accepted_risk: "accepted risk",
};

const STATUS_WORDS: Record<string, string> = {
  new: "New",
  investigating: "Investigating",
  waiting: "Waiting on someone",
};

function Item({
  ring,
  title,
  chip,
  when,
  whenTitle,
  children,
}: {
  ring: string;
  title: React.ReactNode;
  chip?: React.ReactNode;
  when: string;
  whenTitle?: string;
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
        <div className="flex items-start gap-3 max-sm:flex-col max-sm:gap-0">
          <div className="min-w-0 grow">
            <strong className="text-sm font-semibold text-foreground">
              {title}
            </strong>
            {chip}
          </div>
          <span
            className="shrink-0 whitespace-nowrap text-xs text-muted-foreground tabular-nums"
            title={whenTitle}
          >
            {when}
          </span>
        </div>
        {children}
      </div>
    </li>
  );
}

function EventRun({
  item,
  session,
}: {
  item: TimelineItem;
  session: SessionInfo;
}) {
  const [open, setOpen] = useState(false);
  const event = item.event!;
  const n = item.count ?? 1;
  const occ = item.occurrences ?? [];
  const { device, detail } = describeDestination(event);
  const folder = folderOf(event.object_path);
  const found = describeMatches(event.matches).replace(/, /g, " · ");
  return (
    <Item
      ring={eventRing(event)}
      title={eventHeadline(event)}
      chip={
        n > 1 ? (
          <span
            className="ml-1.5 inline-flex h-[18px] items-center rounded-full bg-tone-info-bg px-1.5 align-[1px] text-[11px] font-semibold text-tone-info-fg tabular-nums"
            title={`${n} events of the same file to the same place, each within an hour of the last`}
          >
            ×{n}
          </span>
        ) : null
      }
      when={clockSpan(item.at, item.until)}
      whenTitle={
        item.until
          ? `${absoluteTime(item.at)} – ${absoluteTime(item.until)}`
          : absoluteTime(item.at)
      }
    >
      <div
        className="text-xs text-muted-foreground [overflow-wrap:anywhere]"
        title={event.object_path}
      >
        {fileName(event.object_path) || "—"}
        {folder ? ` · ${folder}` : ""}
        {[device, detail].filter(Boolean).length
          ? ` → ${[detail || device].join("")}`
          : ""}
      </div>
      <UnverifiedMailbox mailbox={event.unverified_mailbox} />
      <EmployeeReportNote report={event.employee_fp_report} />
      <div className="text-xs text-muted-foreground">
        {found || "nothing specific found"}
        {n > 1 ? " each time" : ""} ·{" "}
        {outcomePhrase(event.verdict, event.enforced)}
        {event.redacted ? " · content redacted" : ""}
        {event.sanitized ? " · attachment sanitized" : ""}
        {event.channel === "print"
          ? event.print_stamped
            ? " · page stamped"
            : " · page not stamped"
          : ""}
        {event.justification ? ` · reason given: “${event.justification}”` : ""}
        {event.justification_declined ? " · declined to give a reason" : ""}
      </div>
      {n > 1 ? (
        <>
          <button
            type="button"
            className="mt-1 border-0 bg-transparent p-0 text-[13px] font-semibold text-link hover:underline"
            aria-expanded={open}
            onClick={() => setOpen(!open)}
          >
            {open ? "Hide occurrences" : `Show ${n} occurrences`}
          </button>
          {open ? (
            <ul className="m-0 mt-2 list-none border-l-2 border-border py-0 pl-2.5">
              {[...occ].reverse().map((o) => (
                <li
                  key={o.id}
                  className="text-xs text-muted-foreground tabular-nums"
                >
                  <span title={absoluteTime(o.occurred_at)}>
                    {clockTime(o.occurred_at)}
                  </span>
                  {" · "}
                  {operationLabel(o.operation)}
                  {o.object_size ? ` · ${formatBytes(o.object_size)}` : ""}
                </li>
              ))}
              {occ.length < n ? (
                <li className="text-xs text-muted-foreground">
                  The newest {occ.length} of {n} are listed; Raw events has them
                  all.
                </li>
              ) : null}
            </ul>
          ) : null}
        </>
      ) : null}
      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1.5 [&>button]:h-7 [&>button]:rounded-md [&>button]:border-0 [&>button]:bg-transparent [&>button]:px-0 [&>button]:text-[13px] [&>button]:font-semibold [&>button]:text-link [&>button]:shadow-none [&>button:hover]:underline">
        <EvidencePanel eventID={event.id} session={session} />
        <AllowDeviceLink event={event} session={session} />
      </div>
    </Item>
  );
}

export function IncidentStory({
  incident,
  items,
  session,
}: {
  incident: Pick<Incident, "severity">;
  items: readonly TimelineItem[];
  session: SessionInfo;
}) {
  if (!items.some((i) => i.kind === "events") && items.length <= 1)
    return (
      <p className="py-4 text-center text-[13px] text-foreground-secondary">
        No events are attached to this incident yet.
      </p>
    );
  return (
    <ol className="relative m-0 list-none p-0 before:absolute before:top-2 before:bottom-2 before:left-[7px] before:w-0.5 before:bg-border">
      {items.map((item, idx) => {
        const key = `${item.kind}-${item.at}-${idx}`;
        const when = clockSpan(item.at);
        const whenTitle = absoluteTime(item.at);
        switch (item.kind) {
          case "events":
            return <EventRun key={key} item={item} session={session} />;
          case "opened":
            return (
              <Item
                key={key}
                ring={RING.neutral!}
                title="Incident opened"
                when={when}
                whenTitle={whenTitle}
              >
                <div className="text-xs text-muted-foreground">
                  {item.policy_version
                    ? `By policy v${item.policy_version} · `
                    : ""}
                  same person, channel and policy within an hour
                </div>
              </Item>
            );
          case "assigned":
            return (
              <Item
                key={key}
                ring={RING.teal!}
                title={
                  item.assignee
                    ? `Assigned to ${short(item.assignee)}`
                    : "Unassigned"
                }
                when={when}
                whenTitle={whenTitle}
              >
                <div className="text-xs text-muted-foreground">
                  by {item.actor || "someone"}
                </div>
              </Item>
            );
          case "status":
            return (
              <Item
                key={key}
                ring={RING.info!}
                title={`Status: ${STATUS_WORDS[item.status ?? ""] ?? humanize(item.status ?? "")}`}
                when={when}
                whenTitle={whenTitle}
              >
                <div className="text-xs text-muted-foreground">
                  by {item.actor || "someone"}
                </div>
              </Item>
            );
          case "note":
            return (
              <Item
                key={key}
                ring={RING.info!}
                title={`Note from ${short(item.note?.author_email ?? item.actor)}`}
                when={when}
                whenTitle={whenTitle}
              >
                <div className="mt-1 rounded-lg border border-border bg-background px-2.5 py-2 text-[13px] whitespace-pre-wrap text-foreground-secondary [overflow-wrap:anywhere]">
                  {item.note?.body}
                </div>
              </Item>
            );
          case "tagged":
            return (
              <Item
                key={key}
                ring={RING.neutral!}
                title={`${item.removed ? "Tag removed" : "Tagged"}: ${(item.tags ?? []).join(", ")}`}
                when={when}
                whenTitle={whenTitle}
              >
                <div className="text-xs text-muted-foreground">
                  by {item.actor || "someone"}
                </div>
              </Item>
            );
          case "ticket":
            return (
              <Item
                key={key}
                ring={item.ok === false ? RING.danger! : RING.teal!}
                title={
                  item.ok === false
                    ? `Ticket to ${item.detail} failed`
                    : `Ticket sent to ${item.detail}`
                }
                when={when}
                whenTitle={whenTitle}
              >
                <div className="text-xs text-muted-foreground">
                  by {item.actor || "someone"}
                </div>
              </Item>
            );
          case "escalated":
            return (
              <Item
                key={key}
                ring={RING.warning!}
                title="Escalated to the manager"
                when={when}
                whenTitle={whenTitle}
              >
                <div className="text-xs text-muted-foreground">
                  {item.detail ? `${item.detail} · ` : ""}by{" "}
                  {item.actor || "someone"}
                </div>
              </Item>
            );
          case "sla_passed":
            return (
              <Item
                key={key}
                ring={RING.warning!}
                title="SLA passed"
                when={when}
                whenTitle={whenTitle}
              >
                <div className="text-xs text-muted-foreground">
                  {item.sla_hours
                    ? `${humanize(incident.severity)} incidents are due within ${item.sla_hours} h`
                    : `Due ${absoluteTime(item.at)}`}
                </div>
              </Item>
            );
          case "resolved":
            return (
              <Item
                key={key}
                ring={RING.ok!}
                title={`Resolved as ${RESOLUTION_WORDS[item.resolution ?? ""] ?? humanize(item.resolution ?? "")}`}
                when={when}
                whenTitle={whenTitle}
              >
                <div className="text-xs text-muted-foreground">
                  by {item.actor || "someone"}
                </div>
              </Item>
            );
          default:
            return null;
        }
      })}
    </ol>
  );
}
