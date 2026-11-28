import { useState, type CSSProperties, type ReactNode } from "react";
import {
  Archive,
  Camera,
  CircleCheck,
  CircleHelp,
  Clipboard,
  Cloud,
  FileText,
  FolderOutput,
  Globe,
  Hourglass,
  Lightbulb,
  ListChecks,
  Mail,
  Megaphone,
  Printer,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  TriangleAlert,
  Usb,
  type LucideIcon,
} from "lucide-react";
import {
  api,
  type AuditEntry,
  type EventRow,
  type SessionInfo,
} from "../lib/api";
import {
  absoluteTime,
  channelColor,
  channelLabel,
  relativeTime,
  shortPath,
} from "../lib/format";
import { describeDetail } from "./Audit";
import { useAsync } from "../lib/useAsync";
import { useCountUp } from "../lib/motion";
import { Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import { UnverifiedMailbox } from "../components/UnverifiedMailbox";
import { Button, buttonVariants } from "@/components/ui/button";
import { StatusChip, type StatusTone } from "@/components/ui/status-chip";
import { cn } from "@/lib/utils";

/** Plain-language outcome, not the raw verdict vocabulary an analyst reads
 *  elsewhere on this console. The person reading this page did not choose
 *  to learn what "quarantine" means as a policy term. */
const OUTCOME_COPY: Record<string, string> = {
  allow: "Allowed",
  log: "Recorded, nothing else happened",
  warn: "You were shown a warning",
  justify: "You were asked for a reason",
  approve: "Approved by someone else before it went through",
  block: "Blocked",
  quarantine: "Quarantined",
  encrypt: "Encrypted before it left",
};

function outcomeFor(event: EventRow): string {
  const copy = OUTCOME_COPY[event.verdict] ?? event.verdict;
  if (
    !event.enforced &&
    ["block", "quarantine", "encrypt"].includes(event.verdict)
  ) {
    return `${copy} (monitor mode -- not actually stopped)`;
  }
  return copy;
}

/** The badge's dot: a colour cue beside the plain words, never instead of
 *  them. A block that was not enforced is not a stop, so it is not red. */
function outcomeTone(event: EventRow): StatusTone {
  if (event.approved) return "success";
  switch (event.verdict) {
    case "warn":
    case "justify":
      return "warning";
    case "block":
    case "quarantine":
      return event.enforced ? "danger" : "neutral";
    default:
      return "neutral";
  }
}

/** The row's decorative tile, by the channel the data moved through. */
const CHANNEL_ICON: Record<string, LucideIcon> = {
  browser_upload: Globe,
  email: Mail,
  ai_prompt: Sparkles,
  ai_response: Sparkles,
  usb: Usb,
  removable: Usb,
  print: Printer,
  clipboard: Clipboard,
  cloud_sync: Cloud,
  network_share: FolderOutput,
  screenshot: Camera,
  archive: Archive,
};

/** The person's own words or the decision on this event, when the event
 *  carries one: the row's "what happened next" box. Nothing is invented
 *  when it carries none. */
function followUp(event: EventRow): ReactNode {
  if (event.justification)
    return (
      <>
        <strong className="font-semibold">Your reason:</strong> &ldquo;
        {event.justification}&rdquo;
      </>
    );
  if (event.justification_declined)
    return (
      <>
        <strong className="font-semibold">No reason given.</strong> You were
        asked for one and did not give it.
      </>
    );
  if (event.approved)
    return (
      <>
        <strong className="font-semibold">Approved.</strong> Someone with the
        authority to decide approved this content on an earlier attempt.
      </>
    );
  return null;
}

/**
 * The person's own DLP verdicts and their console actions, side by side.
 *
 * Two different logs, labelled so they stay different: the events list is
 * agent telemetry about this account's own activity (what the DLP engine did
 * on files this user touched), and the audit table is what this user did in
 * this console (policy changes, evidence reads, device actions) -- the rows
 * the fleet-wide audit log already records, scoped to the caller. An analyst,
 * who has no access to the fleet log, has no self-history surface anywhere
 * else in the console.
 *
 * The layout is the employee view's (mockups-v2 my-activity): privacy
 * banner, a four-figure strip, the events card with an aside. The figures
 * are counted from the same rows the list shows; what the server cannot
 * tell this page yet (the person's own exception requests, the policies
 * that apply to them) keeps its place with an honest line instead of a
 * number.
 */
export function MyActivity({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [extraPages, setExtraPages] = useState<EventRow[]>([]);
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState<string | undefined>();
  const [exhausted, setExhausted] = useState(false);

  const activity = useAsync(() => api.myEvents(), [], { onUnauthenticated });

  const rows = [...(activity.data?.events ?? []), ...extraPages];
  const cursor = extraPages.at(-1)?.occurred_at ?? activity.data?.nextBefore;
  const canLoadMore = !exhausted && Boolean(cursor);

  const loadMore = async () => {
    if (!cursor) return;
    setLoadingMore(true);
    setMoreError(undefined);
    try {
      const next = await api.myEvents(cursor);
      setExtraPages((pages) => [...pages, ...next.events]);
      if (!next.nextBefore) setExhausted(true);
    } catch (err) {
      setMoreError(err instanceof Error ? err.message : "Could not load more");
    } finally {
      setLoadingMore(false);
    }
  };

  // The console-actions section: the caller's own audit rows, paged on seq.
  const [extraAuditPages, setExtraAuditPages] = useState<AuditEntry[]>([]);
  const [auditLoadingMore, setAuditLoadingMore] = useState(false);
  const [auditMoreError, setAuditMoreError] = useState<string | undefined>();
  const [auditExhausted, setAuditExhausted] = useState(false);

  const audit = useAsync(() => api.myAudit(), [], { onUnauthenticated });

  const auditRows = [...(audit.data?.entries ?? []), ...extraAuditPages];
  const auditCursor = extraAuditPages.at(-1)?.seq ?? audit.data?.nextBefore;
  const canLoadMoreAudit = !auditExhausted && Boolean(auditCursor);

  const loadMoreAudit = async () => {
    if (!auditCursor) return;
    setAuditLoadingMore(true);
    setAuditMoreError(undefined);
    try {
      const next = await api.myAudit({ before: auditCursor });
      setExtraAuditPages((pages) => [...pages, ...next.entries]);
      if (!next.nextBefore) setAuditExhausted(true);
    } catch (err) {
      setAuditMoreError(
        err instanceof Error ? err.message : "Could not load more",
      );
    } finally {
      setAuditLoadingMore(false);
    }
  };

  // The workspace's published employee notice and its contact address, for
  // the aside. GET /api/v1/notice answers every console role; anything else
  // (an older server, a failure) leaves both out rather than guessing.
  const notice = useAsync(async () => {
    try {
      return await api.notice();
    } catch {
      return undefined;
    }
  }, []);
  const contact = notice.data?.contact_email || undefined;

  // The strip's figures, from the same rows the list below shows, so the
  // two never disagree. Computed before any early return so the count-up
  // hooks run in the same order on every render.
  const warnings = rows.filter(
    (e) => e.verdict === "warn" || e.verdict === "justify",
  ).length;
  const approved = rows.filter((e) => e.approved).length;
  const loggedOnly = rows.filter(
    (e) =>
      e.verdict === "log" ||
      (e.verdict === "allow" && Object.keys(e.matches ?? {}).length > 0),
  ).length;
  const hold = !activity.data;
  const cWarnings = useCountUp(warnings, { hold });
  const cApproved = useCountUp(approved, { hold });
  const cLogged = useCountUp(loggedOnly, { hold });

  const description = `Everything this console has recorded about ${session.email}'s own actions, and why -- nothing about anyone else.`;
  const contactTitle = contact
    ? `Opens an email to your organisation's security team at ${contact}.`
    : "";

  const header = (
    <PageHeader
      title="My activity"
      description={description}
      actions={
        <>
          <InfoTooltip text="Asks the server for your own events and console actions again; nothing else changes.">
            <Button
              variant="secondary"
              size="sm"
              intent="refresh"
              onClick={() => {
                activity.reload();
                audit.reload();
              }}
            >
              <RefreshCw aria-hidden="true" />
              Refresh
            </Button>
          </InfoTooltip>
          {contact ? (
            <InfoTooltip text={contactTitle}>
              <a
                className={buttonVariants({
                  variant: "secondary",
                  size: "sm",
                  intent: "share",
                })}
                href={`mailto:${contact}`}
              >
                <Mail aria-hidden="true" />
                Contact security
              </a>
            </InfoTooltip>
          ) : null}
        </>
      }
    />
  );

  if ((activity.loading || audit.loading) && !(activity.data && audit.data))
    return (
      <div className="flex flex-col gap-4">
        {header}
        <BlockSkeleton size="sm" rows={2} />
        <BlockSkeleton size="sm" rows={1} className="h-[118px]" />
        <BlockSkeleton label="Loading your activity" rows={5} size="lg" />
      </div>
    );

  return (
    <div className="flex flex-col gap-4">
      {header}

      {/* Product copy, always true: this list is the caller's own, and the
          security team reads the same events in its console. */}
      <p
        className="m-0 flex items-start gap-2.5 rounded-[10px] bg-tone-info-bg px-3.5 py-[11px] text-[13px] leading-normal text-tone-info-fg"
        role="note"
      >
        <ShieldCheck size={16} aria-hidden="true" className="mt-0.5 shrink-0" />
        <span>
          <strong className="font-semibold">
            This page shows only your own activity.
          </strong>{" "}
          Your organisation&rsquo;s security team sees the same events in its
          console. Each one is what DSS ONE recorded: what happened, the file,
          what it found (counted, such as &ldquo;PAN ×12&rdquo;) and the
          outcome.
        </span>
      </p>

      <div
        role="group"
        aria-label="Your activity, counted"
        className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-border bg-border shadow-sm md:grid-cols-4"
      >
        <StripCell
          icon={TriangleAlert}
          label="Warnings"
          value={activity.data ? String(cWarnings) : "—"}
          caption="you were shown a warning or asked for a reason"
          hint="Counted from the events listed below: warnings and requests for a reason."
        />
        <StripCell
          icon={Hourglass}
          label="Waiting"
          value="—"
          caption="your own requests aren't shown on this page yet"
          hint="This page can't read the status of your exception requests yet, so it shows no number rather than a guess."
        />
        <StripCell
          icon={CircleCheck}
          label="Approved"
          value={activity.data ? String(cApproved) : "—"}
          caption="approved by someone with the authority to decide"
          hint="Counted from the events listed below that an approver signed off."
        />
        <StripCell
          icon={ListChecks}
          label="Logged only"
          value={activity.data ? String(cLogged) : "—"}
          caption="no warning, nothing to do"
          hint="Counted from the events listed below that were only recorded."
        />
      </div>

      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_360px]">
        {/* The events: DLP telemetry about this user's own activity. */}
        <section
          aria-labelledby="ma-events"
          className="overflow-hidden rounded-lg border border-border bg-card shadow-sm lg:col-start-1"
        >
          <header className="border-b border-border px-5 py-4">
            <h3 id="ma-events" className="m-0 text-[15px] font-semibold">
              What the DLP engine recorded
            </h3>
            <p className="m-0 mt-0.5 text-[12.5px] text-foreground-secondary">
              Newest first · in plain language
            </p>
          </header>
          {activity.error && !activity.data ? (
            <ErrorState
              what="your activity"
              hint={activity.error}
              onRetry={activity.reload}
            />
          ) : (
            <>
              {activity.error ? (
                <div className="px-5 pt-4">
                  <Notice>{activity.error}</Notice>
                </div>
              ) : null}
              {moreError ? (
                <div className="px-5 pt-4">
                  <Notice>{moreError}</Notice>
                </div>
              ) : null}
              {activity.data && rows.length === 0 ? (
                <EmptyState
                  title="Nothing recorded for your own account yet."
                  hint="This page only ever shows your own activity, not the whole fleet."
                />
              ) : (
                <ol className="m-0 list-none p-0" aria-label="Your events">
                  {rows.map((event) => (
                    <EventItem key={event.id} event={event} />
                  ))}
                </ol>
              )}
              {canLoadMore ? (
                <div className="flex flex-wrap items-center gap-3 border-t border-border bg-muted/35 px-5 py-3 text-[13px] text-foreground-secondary">
                  <ListChecks size={16} aria-hidden="true" />
                  <span className="flex-1">Older events are not loaded yet.</span>
                  <Button
                    variant="secondary"
                    intent="neutral"
                    size="sm"
                    onClick={loadMore}
                    disabled={loadingMore}
                  >
                    {loadingMore ? "Loading…" : "Load more"}
                  </Button>
                </div>
              ) : null}
            </>
          )}
        </section>

        <aside className="flex flex-col gap-4 lg:col-start-2 lg:row-span-2 lg:row-start-1">
          <AsideCard
            icon={Hourglass}
            iconClass="text-tone-warning-dot"
            title="Your request"
          >
            <p className="m-0 text-[13px] text-foreground-secondary">
              This page can&rsquo;t show the status of an exception you asked
              for yet. The events list shows each outcome as it was recorded.
            </p>
          </AsideCard>

          <AsideCard title="Something looks wrong?">
            <p className="m-0 text-[13px] text-foreground-secondary">
              If a file was flagged by mistake, or you have a question about
              any of this, write to the security team.
            </p>
            {contact ? (
              <>
                <InfoTooltip text={contactTitle}>
                  <a
                    className={cn(buttonVariants(), "mt-3 w-full")}
                    href={`mailto:${contact}`}
                  >
                    <Mail aria-hidden="true" />
                    Contact security
                  </a>
                </InfoTooltip>
                <p className="m-0 mt-2 text-center text-[12.5px] text-muted-foreground">
                  {contact}
                </p>
              </>
            ) : null}
          </AsideCard>

          {notice.data?.published ? (
            <AsideCard
              icon={Megaphone}
              iconClass="text-primary"
              title="Employee notice"
            >
              <p className="m-0 text-[13.5px] leading-relaxed text-foreground-secondary">
                Your organisation has published a notice: what DSS ONE records
                on your devices, what it never collects, how long it keeps it,
                and whom to ask.
                {notice.data.extra_text ? ` ${notice.data.extra_text}` : ""}
              </p>
              {notice.data.url ? (
                <a
                  className="mt-2 inline-block text-[13px] font-medium text-link hover:underline"
                  href={notice.data.url}
                  target="_blank"
                  rel="noreferrer"
                >
                  Read the notice
                </a>
              ) : null}
              {notice.data.updated_at ? (
                <p
                  className="m-0 mt-3 text-[12.5px] text-muted-foreground"
                  title={absoluteTime(notice.data.updated_at)}
                >
                  Published {relativeTime(notice.data.updated_at)}
                </p>
              ) : null}
            </AsideCard>
          ) : null}
        </aside>

        <section
          aria-labelledby="ma-why"
          className="rounded-lg border border-border bg-card p-5 shadow-sm lg:col-start-1"
        >
          <h3
            id="ma-why"
            className="m-0 flex items-center gap-2 text-[15px] font-semibold"
          >
            <CircleHelp size={16} aria-hidden="true" className="text-primary" />
            Why am I seeing this?
          </h3>
          <p className="m-0 mt-1.5 text-[13px] text-foreground-secondary">
            The policies that apply to you aren&rsquo;t listed on this page
            yet. Each event above shows what was found; the security team can
            tell you which policy matched and why it exists.
          </p>
        </section>
      </div>

      {/* The console-actions section: what this user did in this console. */}
      <section
        aria-labelledby="ma-audit"
        className="overflow-hidden rounded-lg border border-border bg-card shadow-sm"
      >
        <header className="border-b border-border px-5 py-4">
          <h3 id="ma-audit" className="m-0 text-[15px] font-semibold">
            Your console actions
          </h3>
          <p className="m-0 mt-0.5 text-[12.5px] text-foreground-secondary">
            What you did in this console, newest first
          </p>
        </header>
        {audit.error && !audit.data ? (
          <ErrorState
            what="your console actions"
            hint={audit.error}
            onRetry={audit.reload}
          />
        ) : (
          <>
            {audit.error ? (
              <div className="px-5 pt-4">
                <Notice>{audit.error}</Notice>
              </div>
            ) : null}
            {auditMoreError ? (
              <div className="px-5 pt-4">
                <Notice>{auditMoreError}</Notice>
              </div>
            ) : null}
            {audit.data && auditRows.length === 0 ? (
              <EmptyState
                title="No console actions recorded for your account yet."
                hint="This section shows what you did in this console -- policy changes, evidence reads, device actions -- not agent activity on your devices."
              />
            ) : (
              // On a phone (below sm) each action stacks: when and the
              // action name on one line, the detail at full width beneath.
              // As three columns the detail was squeezed to about 70px and a
              // row could run over 1000px tall. One DOM, restyled, so every
              // column stays and nothing is duplicated.
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-sm max-sm:block">
                  <thead className="max-sm:sr-only">
                    <tr className="bg-head">
                      {["When", "Action", "Detail"].map((h) => (
                        <th
                          key={h}
                          scope="col"
                          className="h-[42px] px-4 text-left align-middle font-sans text-xs font-semibold text-foreground-secondary"
                        >
                          {h}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="max-sm:block">
                    {auditRows.map((entry) => (
                      <tr
                        key={entry.seq}
                        className="h-[54px] border-b border-border/60 last:border-0 hover:bg-muted/60 max-sm:flex max-sm:h-auto max-sm:flex-wrap max-sm:items-baseline max-sm:gap-y-1 max-sm:py-3"
                      >
                        <td
                          className="px-4 align-middle whitespace-nowrap text-foreground-secondary tabular-nums max-sm:h-auto max-sm:border-0 max-sm:py-0 max-sm:pr-0"
                          title={absoluteTime(entry.occurred_at)}
                        >
                          {relativeTime(entry.occurred_at)}
                        </td>
                        <td className="px-4 align-middle font-mono text-[12.5px] max-sm:h-auto max-sm:min-w-0 max-sm:border-0 max-sm:py-0 max-sm:[overflow-wrap:anywhere]">
                          {entry.action}
                        </td>
                        <td className="px-4 py-2 align-middle text-foreground-secondary [overflow-wrap:anywhere] max-sm:basis-full max-sm:h-auto max-sm:border-0 max-sm:py-0">
                          {describeDetail(entry.detail) || "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {canLoadMoreAudit ? (
              <div className="flex items-center justify-end border-t border-border bg-muted/35 px-5 py-3">
                <Button
                  variant="secondary"
                  intent="neutral"
                  size="sm"
                  onClick={loadMoreAudit}
                  disabled={auditLoadingMore}
                >
                  {auditLoadingMore ? "Loading…" : "Load more"}
                </Button>
              </div>
            ) : null}
          </>
        )}
      </section>
    </div>
  );
}

/** One column of the strip: icon and label, the figure, a caption. */
function StripCell({
  icon: Icon,
  label,
  value,
  caption,
  hint,
}: {
  icon: LucideIcon;
  label: string;
  value: string;
  caption: string;
  hint: string;
}) {
  return (
    <InfoTooltip text={hint}>
      <div
        tabIndex={0}
        className="flex flex-col gap-1 bg-card px-5 py-[18px] outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset"
      >
        <span className="flex items-center gap-2 text-[13px] text-foreground-secondary">
          <Icon size={15} aria-hidden="true" className="text-muted-foreground" />
          {label}
        </span>
        <span className="text-[26px] leading-tight font-semibold tabular-nums">
          {value}
        </span>
        <span className="text-[12.5px] text-muted-foreground">{caption}</span>
      </div>
    </InfoTooltip>
  );
}

function AsideCard({
  icon: Icon,
  iconClass,
  title,
  children,
}: {
  icon?: LucideIcon;
  iconClass?: string;
  title: string;
  children: ReactNode;
}) {
  return (
    <section className="rounded-lg border border-border bg-card p-5 shadow-sm">
      <h3 className="m-0 mb-1.5 flex items-center gap-2 text-[15px] font-semibold">
        {Icon ? (
          <Icon size={16} aria-hidden="true" className={iconClass} />
        ) : null}
        {title}
      </h3>
      {children}
    </section>
  );
}

/** One event, as the employee view draws it: channel tile, what happened,
 *  when and what was found, the follow-up when there is one, and the
 *  outcome badge. */
function EventItem({ event }: { event: EventRow }) {
  const Icon = CHANNEL_ICON[event.channel] ?? FileText;
  const matches = Object.entries(event.matches ?? {}).sort(
    ([, a], [, b]) => b.count - a.count,
  );
  const next = followUp(event);
  return (
    <li className="grid grid-cols-[34px_minmax(0,1fr)] gap-x-3.5 gap-y-2 border-t border-border px-5 py-4 first:border-t-0 sm:grid-cols-[34px_minmax(0,1fr)_auto]">
      <span
        aria-hidden="true"
        className="flex size-[34px] items-center justify-center rounded-[10px] bg-[color-mix(in_srgb,var(--chan)_13%,transparent)] text-(--chan)"
        style={{ "--chan": channelColor(event.channel) } as CSSProperties}
      >
        <Icon size={17} />
      </span>
      <div className="min-w-0">
        <div className="text-sm font-semibold [overflow-wrap:anywhere]">
          {event.operation}
          {event.object_path ? (
            <>
              {" "}
              <span
                className="font-mono text-[12.5px] font-normal text-foreground-secondary"
                title={event.object_path}
              >
                {shortPath(event.object_path)}
              </span>
            </>
          ) : null}
          {/* An add-in check recorded under your own address but never
              verified shows here labelled unverified, the way the fleet
              event list does -- not as if you were the confirmed user of
              the event. */}
          <UnverifiedMailbox mailbox={event.unverified_mailbox} />
        </div>
        <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[12.5px] text-foreground-secondary">
          <span title={absoluteTime(event.occurred_at)}>
            {relativeTime(event.occurred_at)}
          </span>
          <span aria-hidden="true">·</span>
          <span>{channelLabel(event.channel)}</span>
          {matches.length > 0 || event.label ? (
            <>
              {matches.map(([name, m]) => (
                <StatusChip key={name} tone="neutral" variant="tint">
                  {name} ×{m.count}
                </StatusChip>
              ))}
              {event.label ? (
                <StatusChip tone="neutral" variant="tint">
                  {event.label}
                </StatusChip>
              ) : null}
            </>
          ) : (
            <>
              <span aria-hidden="true">·</span>
              <span>nothing specific</span>
            </>
          )}
        </div>
        {next ? (
          <p className="m-0 mt-2.5 flex items-start gap-2 rounded-lg bg-muted px-3 py-2 text-[13px] text-foreground-secondary">
            {/* Approved is a settled fact (circle-check); a reason given
                or declined keeps the lightbulb, as the mockup marks them. */}
            {event.approved && !event.justification && !event.justification_declined ? (
              <CircleCheck
                size={15}
                aria-hidden="true"
                data-icon="approved"
                className="mt-0.5 shrink-0 text-tone-success-fg"
              />
            ) : (
              <Lightbulb
                size={15}
                aria-hidden="true"
                className="mt-0.5 shrink-0 text-primary"
              />
            )}
            <span className="[overflow-wrap:anywhere]">{next}</span>
          </p>
        ) : null}
      </div>
      <div className="col-start-2 sm:col-start-3 sm:row-start-1 sm:text-right">
        <StatusChip
          tone={outcomeTone(event)}
          className="h-auto min-h-6 max-w-[260px] py-0.5 text-left whitespace-normal"
        >
          {outcomeFor(event)}
        </StatusChip>
      </div>
    </li>
  );
}
