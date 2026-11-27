import { useState, type CSSProperties } from "react";
import {
  CircleCheck,
  ListChecks,
  Mail,
  MoreHorizontal,
  RefreshCw,
  TriangleAlert,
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
import { Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { EmptyState } from "../components/EmptyState";
import { useCountUp } from "../lib/motion";
import { Button, buttonVariants } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { InfoTooltip } from "../components/InfoTooltip";
import { StatusChip, type StatusTone } from "@/components/ui/status-chip";
import { UnverifiedMailbox } from "../components/UnverifiedMailbox";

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

/** The chip's tone: a colour cue beside the plain word, never instead of it. */
function outcomeTone(event: EventRow): StatusTone {
  if (event.approved) return "success";
  switch (event.verdict) {
    case "warn":
    case "justify":
      return "warning";
    case "block":
      return event.enforced ? "danger" : "neutral";
    default:
      return "neutral";
  }
}

function foundChips(event: EventRow): React.ReactNode {
  const entries = Object.entries(event.matches ?? {});
  if (entries.length === 0 && !event.label) return null;
  return (
    <span className="ma-chips">
      {entries.map(([name, m]) => (
        <StatusChip key={name} tone="neutral" variant="tint">
          {name} ×{m.count}
        </StatusChip>
      ))}
      {event.label ? (
        <StatusChip tone="neutral" variant="tint">
          {event.label}
        </StatusChip>
      ) : null}
    </span>
  );
}

/**
 * The person's own DLP verdicts and their console actions, side by side.
 *
 * Two different logs, labelled so they stay different: the events table is
 * agent telemetry about this account's own devices (what the DLP engine did
 * on files this user touched), and the audit table is what this user did in
 * this console (policy changes, evidence reads, device actions) -- the rows
 * the fleet-wide audit log already records, scoped to the caller. An analyst,
 * who has no access to the fleet log, has no self-history surface anywhere
 * else in the console, so the audit section never disappears for real --
 * it sits behind the "More actions" menu, on by default.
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

  // The audit section is the analyst's only self-history surface, so it is
  // shown by default; the menu item hides it, not the other way round.
  const [auditShown, setAuditShown] = useState(true);

  // The published employee notice, when the tenant has one: the aside card.
  // Hidden when unpublished (the privacy line under the strip is the always
  // true product copy, so the page never claims a notice that doesn't exist).
  const notice = useAsync(async () => {
    try {
      return await api.notice();
    } catch {
      // The endpoint is not readable for this role/server: the card stays
      // hidden, the privacy line above is the product copy that always holds.
      return undefined;
    }
  }, []);
  const contact = notice.data?.contact_email || undefined;

  // The strip's three numbers, from the same rows the table below shows, so
  // the two never disagree. The mockup's fourth ("waiting on an approval")
  // has no server source for an employee's own request yet, so it is hidden
  // rather than borrowed. Computed here (not inside the render branch) so
  // the count-up hooks run in the same order on every render.
  const warnings = rows.filter(
    (e) => e.verdict === "warn" || e.verdict === "justify",
  ).length;
  const approved = rows.filter((e) => e.approved).length;
  const loggedOnly = rows.filter(
    (e) =>
      e.verdict === "log" ||
      (e.verdict === "allow" && Object.keys(e.matches ?? {}).length > 0),
  ).length;
  const cWarnings = useCountUp(warnings, { hold: !activity.data });
  const cApproved = useCountUp(approved, { hold: !activity.data });
  const cLogged = useCountUp(loggedOnly, { hold: !activity.data });

  const headerActions = (
    <>
      <InfoTooltip text="Asks the server for your own events and actions again; nothing else changes.">
        <Button
          variant="outline"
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
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            variant="outline"
            size="icon-sm"
            aria-label="More actions"
            aria-haspopup="menu"
          >
            <MoreHorizontal aria-hidden="true" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuItem onClick={() => setAuditShown((v) => !v)}>
            {auditShown ? "Hide" : "Show"} your console actions
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      {contact ? (
        <InfoTooltip
          text={`Opens an email to your organisation's security team at ${contact}.`}
        >
          <a
            className={buttonVariants({
              variant: "outline",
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
  );

  if ((activity.loading || audit.loading) && !(activity.data && audit.data))
    return (
      <>
        <PageHeader
          title="My activity"
          description={`Everything this console has recorded about ${session.email}'s own actions, and why -- nothing about anyone else.`}
          actions={headerActions}
        />
        <BlockSkeleton label="Loading your activity" rows={3} />
      </>
    );

  return (
    <>
      <PageHeader
        title="My activity"
        description={`Everything this console has recorded about ${session.email}'s own actions, and why -- nothing about anyone else.`}
        actions={headerActions}
      />

      {/* Product copy, always true: what DSS ONE records and never records. */}
      <p className="ma-privacy">
        <strong>Only you and your organisation&rsquo;s security team can see
        these events.</strong> File contents never leave your device: DSS ONE
        records what it found, and where the file was going. It doesn&rsquo;t
        record your screen, your keystrokes or your browsing.
      </p>

      <div className="ma-strip" aria-label="Your activity, counted">
        <div className="ma-strip-cell">
          <span className="ma-strip-icon" aria-hidden="true">
            <TriangleAlert size={15} />
          </span>
          <div>
            <div className="ma-strip-num tabular-nums">{cWarnings}</div>
            <div className="ma-strip-label">Warnings</div>
            <div className="ma-strip-cap">you saw on screen</div>
          </div>
        </div>
        <div className="ma-strip-cell">
          <span className="ma-strip-icon" aria-hidden="true">
            <CircleCheck size={15} />
          </span>
          <div>
            <div className="ma-strip-num tabular-nums">{cApproved}</div>
            <div className="ma-strip-label">Approved</div>
            <div className="ma-strip-cap">
              approved before it went through
            </div>
          </div>
        </div>
        <div className="ma-strip-cell">
          <span className="ma-strip-icon" aria-hidden="true">
            <ListChecks size={15} />
          </span>
          <div>
            <div className="ma-strip-num tabular-nums">{cLogged}</div>
            <div className="ma-strip-label">Logged only</div>
            <div className="ma-strip-cap">no warning, nothing to do</div>
          </div>
        </div>
      </div>

      {activity.error ? <Notice>{activity.error}</Notice> : null}
      {moreError ? <Notice>{moreError}</Notice> : null}

      {/* The events table: DLP telemetry about this user's own devices. */}
      <div className="card card-flush">
        <h3 className="card-title ma-card-head">What the DLP engine recorded</h3>
        {activity.data && rows.length === 0 ? (
          <EmptyState
            title="Nothing recorded for your own account yet."
            hint="This page only ever shows your own activity, not the whole fleet."
          />
        ) : (
          <div className="table-wrap">
            <table className="table-cards">
              <thead>
                <tr>
                  <th scope="col">When</th>
                  <th scope="col">What happened</th>
                  <th scope="col">Detected</th>
                  <th scope="col">Outcome</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((event) => (
                  <tr key={event.id} className="ma-event-row">
                    <td
                      className="muted"
                      style={{ whiteSpace: "nowrap" }}
                      title={absoluteTime(event.occurred_at)}
                    >
                      {relativeTime(event.occurred_at)}
                    </td>
                    <td>
                      <span
                        className="ma-chan-tile"
                        data-channel={event.channel}
                        style={{ "--chan": channelColor(event.channel) } as CSSProperties}
                        aria-hidden="true"
                      >
                        {channelLabel(event.channel)?.charAt(0) ?? "·"}
                      </span>
                      {event.operation}
                      {event.object_path ? (
                        <>
                          {" "}
                          <span className="path" title={event.object_path}>
                            {shortPath(event.object_path)}
                          </span>
                        </>
                      ) : null}
                      {/* An add-in check recorded under your own address but
                          never verified shows here labelled unverified, the
                          way the fleet event list does -- not as if you were
                          the confirmed user of the event. */}
                      <UnverifiedMailbox mailbox={event.unverified_mailbox} />
                    </td>
                    <td>
                      {Object.keys(event.matches ?? {}).length > 0 ||
                      event.label ? (
                        foundChips(event)
                      ) : (
                        <span className="muted">nothing specific</span>
                      )}
                    </td>
                    <td>
                      <StatusChip tone={outcomeTone(event)}>{outcomeFor(event)}</StatusChip>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {canLoadMore ? (
          <div className="ma-more">
            <button
              className={buttonVariants({ variant: "outline", size: "sm" })}
              onClick={loadMore}
              disabled={loadingMore}
            >
              {loadingMore ? "Loading…" : "Load more"}
            </button>
          </div>
        ) : null}
      </div>

      {auditShown ? (
        <div className="card card-flush" style={{ marginTop: 20 }}>
          <h3 className="card-title ma-card-head">Your console actions</h3>
          {audit.error ? <div className="ma-pad"><Notice>{audit.error}</Notice></div> : null}
          {auditMoreError ? <div className="ma-pad"><Notice>{auditMoreError}</Notice></div> : null}
          {audit.data && auditRows.length === 0 ? (
            <EmptyState
              title="No console actions recorded for your account yet."
              hint="This section shows what you did in this console -- policy changes, evidence reads, device actions -- not agent activity on your devices."
            />
          ) : (
            <div className="table-wrap">
              <table className="table-cards">
                <thead>
                  <tr>
                    <th scope="col">When</th>
                    <th scope="col">Action</th>
                    <th scope="col">Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {auditRows.map((entry) => (
                    <tr key={entry.seq}>
                      <td
                        className="muted"
                        style={{ whiteSpace: "nowrap" }}
                        title={absoluteTime(entry.occurred_at)}
                      >
                        {relativeTime(entry.occurred_at)}
                      </td>
                      <td>{entry.action}</td>
                      <td className="muted cell-text">
                        {describeDetail(entry.detail) || "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {canLoadMoreAudit ? (
            <div className="ma-more">
              <button
                className={buttonVariants({ variant: "outline", size: "sm" })}
                onClick={loadMoreAudit}
                disabled={auditLoadingMore}
              >
                {auditLoadingMore ? "Loading…" : "Load more"}
              </button>
            </div>
          ) : null}
        </div>
      ) : null}

      {notice.data?.published ? (
        <div className="card ma-notice" style={{ marginTop: 20 }}>
          <h3 className="card-title ma-card-head">Employee notice</h3>
          <p className="muted ma-notice-body">
            Your organisation publishes a notice saying what DSS ONE checks on
            your devices.
            {notice.data.extra_text ? ` ${notice.data.extra_text}` : ""}{" "}
            {notice.data.url ? (
              <a
                className="linklike"
                href={notice.data.url}
                target="_blank"
                rel="noreferrer"
              >
                Read the notice
              </a>
            ) : null}
            {notice.data.updated_at ? (
              <span>
                {" "}
                Published {relativeTime(notice.data.updated_at)}.
              </span>
            ) : null}
          </p>
        </div>
      ) : null}
    </>
  );
}
