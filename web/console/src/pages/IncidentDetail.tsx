import { useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  ArrowLeft,
  CircleCheck,
  CloudUpload,
  FileText,
  Info,
  Monitor,
  User,
  UserRoundPen,
} from "lucide-react";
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
import { useAsync, type AsyncState } from "../lib/useAsync";
import {
  inboxApi,
  isOverdue,
  policyEditorLink,
  type FPCause,
  type ResolutionValue,
} from "../lib/inbox";
import { ticketDestinationChoices } from "../lib/autoTicket";
import { displayUser, userContext } from "../lib/people";
import { TriagePanel } from "../components/triage";
import { TagEditor } from "../components/inbox";
import { FileRetrievals } from "../components/FileRetrievals";
import { Destination, Notice, RiskBadge } from "../components/ui";
import { UserName } from "../components/UserName";
import { RevealButton } from "../components/RevealButton";
import { AttributedUnverifiedMailbox } from "../components/UnverifiedMailbox";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";
import { IconTile, type IconTileTone } from "@/components/ui/icon-tile";
import { Button } from "@/components/ui/button";
import {
  SEVERITY_CLASS,
  StatusChip,
  CHIP_TINT,
} from "@/components/ui/status-chip";
import {
  IncidentActions,
  IncidentTimeline,
  useIncidentEvents,
} from "../components/IncidentWork";
import { cn } from "@/lib/utils";

/**
 * One incident on its own page, /incidents/:id: the same record, the same
 * policy events and every action of the queue's slide-out panel (which
 * stays where it was, at /incidents?id=), laid out as the detail screen --
 * a header with the risk ring, four fact cards, the timeline on the left
 * and the score, next steps, tags, file retrievals and related incidents on
 * the right.
 *
 * The record comes from the same list the queue loads: the API has no
 * single-incident read, so an incident beyond the queue's 500 is not found
 * here, and the page says so.
 */
export function IncidentDetail({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const { id = "" } = useParams();
  const [error, setError] = useState<string | undefined>();

  const incidents = useAsync(() => inboxApi.incidents(), [], {
    onUnauthenticated,
  });
  const ticketing = useAsync(
    () => api.ticketing().catch(() => ({ destinations: [] })),
    [],
  );
  const all = useMemo(() => incidents.data?.incidents ?? [], [incidents.data]);
  const incident = all.find((i) => i.id === id);
  const canTriage = session.role !== "auditor";
  const reload = () => incidents.reload();

  const resolve = async (
    incidentId: string,
    resolution: ResolutionValue,
    fp?: { fp_detector?: string; fp_cause?: FPCause },
  ) => {
    setError(undefined);
    try {
      await inboxApi.resolve(incidentId, resolution, fp);
      reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not resolve");
    }
  };

  const back = (
    <Link
      to="/incidents"
      className="inline-flex w-fit items-center gap-1.5 text-[13px] font-medium text-link hover:underline"
    >
      <ArrowLeft size={14} aria-hidden="true" />
      Incidents
    </Link>
  );

  if (incidents.loading && !incidents.data) {
    return (
      <div className="flex flex-col gap-4">
        {back}
        <BlockSkeleton label="Loading the incident" rows={3} size="lg" />
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          {[0, 1, 2, 3].map((k) => (
            <BlockSkeleton key={k} rows={2} size="sm" />
          ))}
        </div>
        <div className="grid gap-4 lg:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
          <BlockSkeleton rows={5} />
          <BlockSkeleton rows={4} />
        </div>
      </div>
    );
  }
  if (incidents.error && !incidents.data) {
    return (
      <div className="flex flex-col gap-4">
        {back}
        <div className="rounded-lg border border-border bg-card shadow-sm">
          <ErrorState
            what="this incident"
            hint={incidents.error}
            onRetry={reload}
          />
        </div>
      </div>
    );
  }
  if (!incident) {
    return (
      <div className="flex flex-col gap-4">
        {back}
        <div className="rounded-lg border border-border bg-card shadow-sm">
          <EmptyState
            title="This incident isn't in the queue"
            hint="The queue loads up to 500 incidents, highest risk first. This one may no longer exist, or the link may be wrong."
            action={
              <Button asChild variant="ghost" size="sm">
                <Link to="/incidents">Back to Incidents</Link>
              </Button>
            }
          />
        </div>
      </div>
    );
  }

  return (
    <Detail
      key={incident.id}
      back={back}
      incident={incident}
      all={all}
      session={session}
      canTriage={canTriage}
      error={error}
      ticketChoices={ticketDestinationChoices(
        ticketing.data?.destinations ?? [],
      )}
      onResolve={resolve}
      onChanged={reload}
    />
  );
}

/** The ring's colour, the band's own. */
const BAND_VAR: Record<string, string> = {
  low: "var(--band-low)",
  medium: "var(--band-medium)",
  high: "var(--band-high)",
  critical: "var(--band-critical)",
};

const CARD = "rounded-lg border border-border bg-card shadow-sm";

function Detail({
  back,
  incident,
  all,
  session,
  canTriage,
  error,
  ticketChoices,
  onResolve,
  onChanged,
}: {
  back: React.ReactNode;
  incident: Incident;
  all: Incident[];
  session: SessionInfo;
  canTriage: boolean;
  error?: string;
  ticketChoices: ReturnType<typeof ticketDestinationChoices>;
  onResolve: (
    id: string,
    resolution: ResolutionValue,
    fp?: { fp_detector?: string; fp_cause?: FPCause },
  ) => void;
  onChanged: () => void;
}) {
  const events = useIncidentEvents(incident.id);
  const band = bandOf(incident.risk_score);
  const who = displayUser(incident.user_ref, userContext(incident));
  const latest = events.data?.[0];
  const overdue = isOverdue(incident);
  const assignee = incident.assigned_email?.split("@")[0];

  const otherForPerson = incident.user_ref
    ? all.filter((i) => i.id !== incident.id && i.user_ref === incident.user_ref)
        .length
    : 0;

  const jump = (anchor: string) => {
    const el = document.getElementById(anchor);
    el?.scrollIntoView({ behavior: "smooth", block: "start" });
    el?.focus({ preventScroll: true });
  };

  return (
    <div className="flex flex-col gap-4">
      {back}
      {error ? <Notice>{error}</Notice> : null}

      {/* The detail header: ring, badges, title, one line, actions. */}
      <section
        aria-label="Incident summary"
        className={cn(
          CARD,
          "relative flex flex-col gap-[18px] overflow-hidden px-7 py-6 sm:flex-row sm:items-center",
          "bg-[radial-gradient(600px_220px_at_100%_0%,color-mix(in_srgb,var(--primary)_9%,transparent),transparent_70%)]",
        )}
      >
        <div
          className="grid size-[84px] shrink-0 place-items-center rounded-full"
          style={{
            background: `conic-gradient(${BAND_VAR[band]} ${incident.risk_score * 3.6}deg, var(--muted) 0)`,
          }}
          role="img"
          aria-label={`Risk score ${incident.risk_score} of 100`}
        >
          <span className="grid size-[60px] place-items-center rounded-full bg-card text-[15px] font-semibold tabular-nums text-foreground">
            {incident.risk_score}
          </span>
        </div>
        <div className="min-w-0 grow">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className={cn(CHIP_TINT, SEVERITY_CLASS[band])}>
              {bandLabel(band)} risk
            </span>
            <StatusChip
              tone={
                incident.status === "resolved"
                  ? "success"
                  : incident.status === "investigating"
                    ? "warning"
                    : incident.status === "new"
                      ? "info"
                      : "neutral"
              }
            >
              {statusWord(incident.status)}
              {assignee ? ` · ${assignee}` : ""}
            </StatusChip>
            {overdue ? (
              <StatusChip
                tone="danger"
                title={`Past its SLA: it was due ${absoluteTime(incident.sla_due_at)}`}
              >
                SLA overdue
                {/^\d+[smhd] ago$/.test(relativeTime(incident.sla_due_at))
                  ? ` ${relativeTime(incident.sla_due_at).replace(/ ago$/, "")}`
                  : ""}
              </StatusChip>
            ) : incident.status !== "resolved" && incident.sla_due_at ? (
              <StatusChip
                tone={
                  new Date(incident.sla_due_at).getTime() - Date.now() <
                  24 * 3_600_000
                    ? "warning"
                    : "success"
                }
                title={`SLA due ${absoluteTime(incident.sla_due_at)}`}
              >
                SLA due {relativeTime(incident.sla_due_at)}
              </StatusChip>
            ) : null}
            <span
              className={cn(CHIP_TINT, "bg-tone-neutral-bg text-tone-neutral-fg")}
              title={absoluteTime(incident.first_seen)}
            >
              Opened {relativeTime(incident.first_seen)}
            </span>
          </div>
          <h1 className="mt-2 mb-0 text-[22px] leading-[1.3] font-semibold tracking-tight text-foreground">
            {who.text} on {channelLabel(incident.channel)}
          </h1>
          <p className="mt-1 mb-0 text-sm text-foreground-secondary">
            {incident.event_count}{" "}
            {incident.event_count === 1 ? "policy event" : "policy events"}{" "}
            {incident.policy_id ? (
              <>
                matched{" "}
                <Link
                  to={policyEditorLink(incident.policy_id)}
                  className="text-link hover:underline"
                >
                  {incident.policy_name || "Deleted policy"}
                  {incident.policy_version
                    ? ` · v${incident.policy_version}`
                    : ""}
                </Link>
              </>
            ) : (
              "matched a policy that is no longer recorded"
            )}
            {" · "}severity {incident.severity}
            {" · "}
            <span className="mono" title={incident.id}>
              {incident.id.slice(0, 12)}
            </span>
          </p>
        </div>
        {canTriage ? (
          <div className="flex shrink-0 flex-row gap-2 sm:flex-col sm:items-stretch">
            {incident.status !== "resolved" ? (
              <InfoTooltip text="Go to the resolve choices under Next steps.">
                <Button type="button" onClick={() => jump("incident-next-steps")}>
                  <CircleCheck aria-hidden="true" />
                  Resolve…
                </Button>
              </InfoTooltip>
            ) : null}
            <InfoTooltip text="Go to the owner and notes of this incident, where you assign it.">
              <Button
                type="button"
                variant="outline"
                intent="undo"
                onClick={() => jump("incident-ownership")}
              >
                <UserRoundPen aria-hidden="true" />
                Reassign
              </Button>
            </InfoTooltip>
          </div>
        ) : null}
      </section>

      {/* Four fact cards. */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <FactCard icon={<User size={18} />} tone="indigo" label="Who">
          <div className="flex min-w-0 flex-wrap items-center gap-1 font-semibold text-foreground">
            <UserName
              user={incident.user_ref}
              pseudonymous={incident.user_pseudonymous}
              max={32}
            />
            <RevealButton incident={incident} />
          </div>
          <AttributedUnverifiedMailbox
            attributed={incident.attributed_unverified_mailbox}
          />
          <FactMeta>
            {otherForPerson > 0
              ? `${otherForPerson} other ${otherForPerson === 1 ? "incident" : "incidents"} in the queue`
              : "No other incidents in the queue"}
            {incident.employee_fp_reports
              ? ` · ${
                  incident.employee_fp_reports === 1
                    ? "1 event reported as a false positive"
                    : `${incident.employee_fp_reports} events reported as false positives`
                }`
              : ""}
          </FactMeta>
        </FactCard>
        <FactCard icon={<Monitor size={18} />} tone="sky" label="Device">
          <div
            className={cn(
              "truncate font-semibold text-foreground",
              !incident.hostname && "mono",
            )}
            title={incident.device_id}
          >
            {incident.hostname || shortPath(incident.device_id, 20) || "—"}
          </div>
          <FactMeta>{incident.hostname ? shortPath(incident.device_id, 20) : "No hostname reported"}</FactMeta>
        </FactCard>
        <FactCard icon={<FileText size={18} />} tone="sky" label="What">
          <LatestWhat events={events} latest={latest} />
        </FactCard>
        <FactCard icon={<CloudUpload size={18} />} tone="orange" label="Where to">
          <div className="min-w-0 truncate font-semibold text-foreground">
            {latest ? <Destination event={latest} /> : events.loading ? "…" : "—"}
          </div>
          <FactMeta>{channelLabel(incident.channel)}</FactMeta>
        </FactCard>
      </div>

      {/* The body: the timeline left, the side cards right. */}
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
        <div className="flex min-w-0 flex-col gap-4">
          <section className={cn(CARD, "p-5")} aria-labelledby="incident-what">
            <div className="mb-3 flex flex-wrap items-center gap-x-3 gap-y-1">
              <h2
                id="incident-what"
                className="m-0 grow text-[15px] font-semibold text-foreground"
              >
                What happened
              </h2>
              <span className="inline-flex items-center gap-1.5 text-[13px] text-foreground-secondary">
                Timeline · {incident.event_count} policy events
                <InfoTooltip text="Only the events this incident's policy matched. Nothing else the person did is recorded here.">
                  <button
                    type="button"
                    aria-label="What the timeline holds"
                    className="inline-flex items-center text-muted-foreground hover:text-foreground"
                  >
                    <Info size={14} aria-hidden="true" />
                  </button>
                </InfoTooltip>
              </span>
            </div>
            <IncidentTimeline
              incident={incident}
              session={session}
              events={events}
            />
            <div
              id="incident-ownership"
              tabIndex={-1}
              className="mt-4 border-t border-border pt-3 outline-none"
              role="region"
              aria-labelledby="incident-ownership-title"
            >
              <h3
                id="incident-ownership-title"
                className="sr-only"
              >
                Owner and notes
              </h3>
              <TriagePanel
                incident={incident}
                session={session}
                canTriage={canTriage}
                onChanged={onChanged}
              />
            </div>
          </section>
        </div>

        <div className="flex min-w-0 flex-col gap-4">
          <WhyCard incident={incident} events={events} />
          <section
            id="incident-next-steps"
            tabIndex={-1}
            className={cn(CARD, "p-5 outline-none")}
            aria-labelledby="incident-next-title"
          >
            <h2
              id="incident-next-title"
              className="m-0 text-[15px] font-semibold text-foreground"
            >
              Next steps
            </h2>
            <p className="mt-1 mb-4 text-[13px] text-foreground-secondary">
              {canTriage
                ? "Resolve, park, ticket or escalate this incident."
                : "Your role reads incidents and changes nothing on them."}
            </p>
            <IncidentActions
              incident={incident}
              session={session}
              canTriage={canTriage}
              ticketChoices={ticketChoices}
              events={events}
              onResolve={onResolve}
              onChanged={onChanged}
              onTrusted={() => {}}
              stacked
            />
          </section>
          <RelatedCard incident={incident} all={all} />
          <section className={cn(CARD, "p-5")} aria-labelledby="incident-tags">
            <h2
              id="incident-tags"
              className="m-0 mb-3 text-[15px] font-semibold text-foreground"
            >
              Tags
            </h2>
            <TagEditor
              incident={incident}
              canTriage={canTriage}
              onChanged={onChanged}
            />
          </section>
          {/* The card is the panel's own element: when there is nothing to
              show it renders null, so no empty card is drawn. */}
          <FileRetrievals
            className={cn(CARD, "p-5")}
            incidentId={incident.id}
            resolved={incident.status === "resolved"}
          />
        </div>
      </div>
    </div>
  );
}

function statusWord(status: Incident["status"]): string {
  return status.charAt(0).toUpperCase() + status.slice(1);
}

function FactCard({
  icon,
  tone,
  label,
  children,
}: {
  icon: React.ReactNode;
  tone: IconTileTone;
  label: string;
  children: React.ReactNode;
}) {
  return (
    <div className={cn(CARD, "flex min-w-0 items-start gap-3 p-4 sm:p-5")}>
      <IconTile tone={tone}>{icon}</IconTile>
      <div className="min-w-0 grow text-sm">
        <div className="text-xs text-muted-foreground">{label}</div>
        {children}
      </div>
    </div>
  );
}

function FactMeta({ children }: { children: React.ReactNode }) {
  return (
    <div className="mt-0.5 truncate text-xs text-foreground-secondary">
      {children}
    </div>
  );
}

/** The latest event's file, its label and what was found in it. */
function LatestWhat({
  events,
  latest,
}: {
  events: AsyncState<EventRow[]>;
  latest: EventRow | undefined;
}) {
  if (!latest)
    return (
      <div className="font-semibold text-foreground">
        {events.loading ? "…" : "—"}
      </div>
    );
  const name = latest.object_path?.split(/[\\/]/).pop() || "—";
  const meta = [latest.label, describeMatches(latest.matches)]
    .filter(Boolean)
    .join(" · ");
  return (
    <>
      <div
        className="truncate font-semibold text-foreground"
        title={latest.object_path}
      >
        {name}
      </div>
      <FactMeta>
        {meta || "Nothing specific found"} · latest event
      </FactMeta>
    </>
  );
}

/**
 * "Why N": the incident's score is the highest of its events' scores, so its
 * breakdown is that event's risk factors -- when that event is among the
 * ones loaded here.
 */
function WhyCard({
  incident,
  events,
}: {
  incident: Incident;
  events: AsyncState<EventRow[]>;
}) {
  const setter = (events.data ?? []).find(
    (e) => e.risk_score === incident.risk_score,
  );
  const factors = setter?.risk_factors ?? [];
  const sum = factors.reduce((t, f) => t + f.points, 0);
  return (
    <section className={cn(CARD, "p-5")} aria-labelledby="incident-why">
      <h2 id="incident-why" className="m-0 text-[15px] font-semibold text-foreground">
        Why {incident.risk_score}
      </h2>
      <p className="mt-1 mb-3 text-[13px] text-foreground-secondary">
        How the risk score was built
      </p>
      {events.loading && !events.data ? (
        <p className="m-0 text-[13px] text-foreground-secondary">Loading…</p>
      ) : !setter ? (
        <p className="m-0 text-[13px] text-foreground-secondary">
          The event that set this score isn&apos;t among the latest ones shown
          here. Its breakdown is on Events.
        </p>
      ) : factors.length === 0 ? (
        <p className="m-0 text-[13px] text-foreground-secondary">
          This score has no breakdown: the event was recorded before its
          factors were stored.
        </p>
      ) : (
        <ul className="m-0 list-none p-0">
          {factors.map((f) => (
            <li
              key={f.name + f.reason}
              className="flex items-center gap-3 border-t border-border py-2.5 text-sm first:border-t-0"
            >
              <span className="grow text-foreground">{f.reason}</span>
              <span
                className={cn(
                  CHIP_TINT,
                  "border border-border bg-tone-neutral-bg text-tone-neutral-fg tabular-nums",
                )}
              >
                +{f.points}
              </span>
            </li>
          ))}
          {sum > 100 ? (
            <li className="border-t border-border py-2.5 text-[13px] text-foreground-secondary">
              = {sum}, capped at 100
            </li>
          ) : null}
        </ul>
      )}
    </section>
  );
}

/**
 * Other incidents of the same person or on the same device, from the list
 * the queue loads: newest first, at most three. Hidden when there are none.
 */
function RelatedCard({ incident, all }: { incident: Incident; all: Incident[] }) {
  const related = all
    .filter(
      (i) =>
        i.id !== incident.id &&
        ((incident.user_ref && i.user_ref === incident.user_ref) ||
          (incident.device_id && i.device_id === incident.device_id)),
    )
    .sort(
      (a, b) => new Date(b.last_seen).getTime() - new Date(a.last_seen).getTime(),
    )
    .slice(0, 3);
  if (related.length === 0) return null;
  return (
    <section className={cn(CARD, "p-5")} aria-labelledby="incident-related">
      <h2
        id="incident-related"
        className="m-0 mb-2 text-[15px] font-semibold text-foreground"
      >
        Related
      </h2>
      <ul className="m-0 list-none p-0">
        {related.map((r) => (
          <li
            key={r.id}
            className="flex items-center gap-3 border-t border-border py-2.5 first:border-t-0"
          >
            <RiskBadge score={r.risk_score} />
            <Link
              to={`/incidents/${encodeURIComponent(r.id)}`}
              className="min-w-0 grow truncate text-sm text-link hover:underline"
            >
              {channelLabel(r.channel)} · {r.event_count}{" "}
              {r.event_count === 1 ? "event" : "events"} ·{" "}
              {incident.user_ref && r.user_ref === incident.user_ref
                ? "same person"
                : "same device"}
            </Link>
            <span
              className="shrink-0 text-xs text-muted-foreground"
              title={absoluteTime(r.last_seen)}
            >
              {relativeTime(r.last_seen)}
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}
