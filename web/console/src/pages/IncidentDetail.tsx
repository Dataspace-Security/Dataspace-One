import { useEffect, useMemo, useState } from "react";
import { trueTypeSentence } from "../lib/policyForm";
import {
  Link,
  useLocation,
  useNavigate,
  useParams,
  useSearchParams,
} from "react-router-dom";
import {
  CircleCheck,
  CloudUpload,
  Ellipsis,
  Eye,
  FileText,
  Info,
  MessageSquarePlus,
  Monitor,
  ScreenShare,
  ShieldBan,
  ThumbsDown,
  User,
  UserRoundPen,
} from "lucide-react";
import {
  api,
  INCIDENT_CHANGED,
  INCIDENT_CHANGED_EVENT,
  isIncidentChanged,
  type Device,
  type EventRow,
  type Incident,
  type SessionInfo,
} from "../lib/api";
import {
  incidentRef,
  p2Api,
  type IncidentDetailResponse,
  type TimelineItem,
} from "../lib/api-p2";
import {
  absoluteTime,
  bandLabel,
  bandOf,
  channelLabel,
  dayLabel,
  describeDestination,
  describeMatches,
  formatBytes,
  operationLabel,
  relativeTime,
  riskReasonText,
  sentence,
  shortPath,
  verdictOutcome,
} from "../lib/format";
import { useAsync, type AsyncState } from "../lib/useAsync";
import {
  FP_CAUSES,
  RESOLUTIONS,
  detectorsIn,
  inboxApi,
  isOverdue,
  likelyDetector,
  policyEditorLink,
  type FPCause,
  type ResolutionValue,
} from "../lib/inbox";
import { QUEUE_BACK_KEY, slaCell } from "../lib/incidentQueue";
import { assignableMembers, memberLabel } from "../lib/assign";
import { incidentSentence, serviceName } from "../lib/incidentSentence";
import { ticketDestinationChoices } from "../lib/autoTicket";
import { displayUser, userContext } from "../lib/people";
import { EvidencePanel, TriagePanel } from "../components/triage";
import { remoteApi } from "../lib/remote";
import { osDisplay } from "../lib/agentInstall";
import { OsMark } from "../components/OsMark";
import { Segmented } from "../components/ui";
import { TagEditor } from "../components/inbox";
import { FileRetrievals } from "../components/FileRetrievals";
import { Notice, RiskBadge } from "../components/ui";
import { UserName } from "../components/UserName";
import { RepeatBadge } from "../components/RepeatBadge";
import { IncidentChain } from "./InsiderRisk";
import { RevealButton } from "../components/RevealButton";
import { AttributedUnverifiedMailbox } from "../components/UnverifiedMailbox";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";
import { IconTile, type IconTileTone } from "@/components/ui/icon-tile";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  SEVERITY_CLASS,
  StatusChip,
  CHIP_TINT,
} from "@/components/ui/status-chip";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { IncidentActions } from "../components/IncidentWork";
import { IncidentStory, outcomePhrase } from "../components/IncidentStory";
import { cn } from "@/lib/utils";
import {
  incidentIsOpen,
  statusLabel,
  transitionLabel,
} from "../lib/incidentLifecycle";
import {
  CorrelatedAction,
  StatusHistory,
} from "../components/IncidentLifecycle";
import { v2Enabled } from "../lib/v2flag";
import { PolicyStateStep } from "../components/PolicyStateStep";

/**
 * One incident on its own page, /incidents/:id (incident.html): a header
 * with the risk ring, four fact cards, the story on the left and the score,
 * next steps, related incidents, tags and file retrievals on the right.
 *
 * The record and its story come from the single-incident read (G6,
 * GET /api/v1/incidents/:id): repeats folded into runs, every assignment,
 * status change, note, tag, ticket and escalation, and the SLA mark. Every
 * action the queue's old slide-out offered is here: assign, take over and
 * release, tags, notes, resolve (true or false positive with what misfired,
 * or accepted risk), waiting on someone, escalate, ticket, the breach draft,
 * evidence, allow a USB device and trust a destination.
 */
export function IncidentDetail({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const { id = "" } = useParams();
  // Refreshed every 30 s while the tab is visible, and again when the tab
  // regains focus, so a case someone else changed does not sit stale here.
  const detail = useAsync(() => p2Api.incident(id), [id], {
    onUnauthenticated,
    refreshMs: 30_000,
  });
  const { reload } = detail;
  // Set when a write from this page was refused because the incident moved
  // since it was read (409 incident_changed); the page reloads at once.
  const [changedElsewhere, setChangedElsewhere] = useState(false);
  useEffect(() => {
    setChangedElsewhere(false);
    const onVisible = () => {
      if (document.visibilityState === "visible") reload();
    };
    const onStale = (e: Event) => {
      if ((e as CustomEvent<{ id?: string }>).detail?.id !== id) return;
      setChangedElsewhere(true);
      reload();
    };
    window.addEventListener("focus", onVisible);
    document.addEventListener("visibilitychange", onVisible);
    window.addEventListener(INCIDENT_CHANGED_EVENT, onStale);
    return () => {
      window.removeEventListener("focus", onVisible);
      document.removeEventListener("visibilitychange", onVisible);
      window.removeEventListener(INCIDENT_CHANGED_EVENT, onStale);
    };
  }, [id, reload]);
  const ticketing = useAsync(
    () => api.ticketing().catch(() => ({ destinations: [] })),
    [],
  );
  const notFound =
    detail.error !== undefined &&
    !detail.data &&
    /not found|malformed/i.test(detail.error);

  if (detail.loading && !detail.data) {
    return (
      <div className="flex flex-col gap-4">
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
  if (notFound || (!detail.data && !detail.error)) {
    return (
      <div className="flex flex-col gap-4">
        <div className="rounded-lg border border-border bg-card shadow-sm">
          <EmptyState
            title="This incident doesn't exist or your role can't see it"
            hint="It may have been removed by the retention sweep, or the link may be wrong."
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
  if (!detail.data) {
    return (
      <div className="flex flex-col gap-4">
        <div className="rounded-lg border border-border bg-card shadow-sm">
          <ErrorState
            what="this incident"
            hint={detail.error}
            onRetry={detail.reload}
          />
        </div>
      </div>
    );
  }
  return (
    <Detail
      key={detail.data.incident.id}
      data={detail.data}
      session={session}
      stale={detail.error}
      changedElsewhere={changedElsewhere}
      onDismissChanged={() => setChangedElsewhere(false)}
      ticketChoices={ticketDestinationChoices(
        ticketing.data?.destinations ?? [],
      )}
      onChanged={detail.reload}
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

/** The queue's address with the filters the incident was opened from. */
function queueBack(): string {
  try {
    return `/incidents${sessionStorage.getItem(QUEUE_BACK_KEY) ?? ""}`;
  } catch {
    return "/incidents";
  }
}

function Detail({
  data,
  session,
  stale,
  changedElsewhere,
  onDismissChanged,
  ticketChoices,
  onChanged,
}: {
  data: IncidentDetailResponse;
  session: SessionInfo;
  stale?: string;
  changedElsewhere?: boolean;
  onDismissChanged?: () => void;
  ticketChoices: ReturnType<typeof ticketDestinationChoices>;
  onChanged: () => void;
}) {
  const { incident, timeline } = data;
  const navigate = useNavigate();
  const location = useLocation();
  const [params, setParams] = useSearchParams();
  const canTriage = session.role !== "auditor";
  const isAdmin = session.role === "owner" || session.role === "admin";
  const band = bandOf(incident.risk_score);
  const [toast, setToast] = useState<string | undefined>();
  const [error, setRawError] = useState<string | undefined>();
  // A stale-write refusal is told once, by the page's own notice above the
  // header (changedElsewhere), not again by the control that hit it.
  const setError = (msg?: string) =>
    setRawError(msg?.startsWith(INCIDENT_CHANGED) ? undefined : msg);
  const [resolveOpen, setResolveOpen] = useState<false | "any" | "fp">(() =>
    canTriage &&
    incidentIsOpen(incident.status) &&
    (location.state as { resolve?: boolean } | null)?.resolve
      ? "any"
      : false,
  );
  const [reassignOpen, setReassignOpen] = useState(false);

  // Story folds repeats and adds the incident's marks; Raw lists every event
  // as it came. The choice is in the address (?view=raw).
  const mode = params.get("view") === "raw" ? "raw" : "story";
  const setMode = (m: "story" | "raw") => {
    const next = new URLSearchParams(params);
    if (m === "raw") next.set("view", "raw");
    else next.delete("view");
    setParams(next, { replace: true });
  };

  // The runs' representative events: what the score's breakdown, the
  // detectors a false positive may blame and the trustable host come from.
  const runEvents = useMemo(
    () =>
      timeline
        .filter(
          (t): t is TimelineItem & { event: EventRow } =>
            t.kind === "events" && !!t.event,
        )
        .map((t) => t.event),
    [timeline],
  );
  const latest = runEvents.at(-1);
  const eventsState: AsyncState<EventRow[]> = {
    data: [...runEvents].reverse(),
    loading: false,
    error: undefined,
    reload: onChanged,
  };

  const device = useAsync(
    () =>
      incident.device_id
        ? api
            .getDevice(incident.device_id)
            .then((r) => r.device)
            .catch(() => null)
        : Promise.resolve(null),
    [incident.device_id],
  );
  const remote = useAsync(() => remoteApi.settings().catch(() => null), []);
  // The lifecycle (PRD 51): the status history, and the moves the server's
  // transition table allows from here, re-read whenever the status changes.
  const lifecycle = useAsync(
    () => api.incidentStatusHistory(incident.id).catch(() => null),
    [incident.id, incident.status],
  );
  // The policy's stage, to offer "Turn this policy to Block" only while it
  // is not already enforcing.
  const policy = useAsync(
    () =>
      incident.policy_id && isAdmin
        ? api
            .policyEvidence()
            .then(
              (list) =>
                list.find((p) => p.policy_id === incident.policy_id) ?? null,
            )
            .catch(() => null)
        : Promise.resolve(null),
    [incident.policy_id, isAdmin],
  );

  const who = displayUser(incident.user_ref, userContext(incident));
  const overdue = isOverdue(incident);
  const assignee = incident.assigned_email?.split("@")[0];
  const ref = incidentRef(incident);
  const plain = incidentSentence(incident);
  const title = `${who.text} ${plain.charAt(0).toLowerCase()}${plain.slice(1)}`;

  // Esc returns to the queue with its filters; A reassigns, R resolves, N
  // focuses the note box -- never while typing or in a dialog.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (
        t &&
        (["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName) ||
          t.isContentEditable)
      )
        return;
      if (document.querySelector("[role=dialog],[role=menu]")) return;
      const k = e.key.toLowerCase();
      if (e.key === "Escape") navigate(queueBack());
      else if (k === "a" && canTriage) {
        e.preventDefault();
        setReassignOpen(true);
      } else if (k === "r" && canTriage && incidentIsOpen(incident.status)) {
        e.preventDefault();
        setResolveOpen("any");
      } else if (k === "n") {
        const box = document.querySelector<HTMLInputElement>(
          "#incident-ownership input, #incident-ownership textarea",
        );
        if (box) {
          e.preventDefault();
          box.focus();
        }
      }
    };
    // Capture phase: this runs before a menu or dialog handles the same key
    // and closes itself, so Esc that closes a menu does not also leave.
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [navigate, canTriage, incident.status]);

  const changed = (message?: string) => {
    if (message) setToast(message);
    onChanged();
  };

  const resolve = async (
    resolution: ResolutionValue,
    fp?: { fp_detector?: string; fp_cause?: FPCause },
    note?: string,
  ) => {
    setError(undefined);
    try {
      await inboxApi.resolve(incident.id, resolution, fp, {
        status: incident.status,
      });
      if (note?.trim()) await api.addIncidentNote(incident.id, note.trim());
      setResolveOpen(false);
      changed(
        `${ref} resolved as ${RESOLUTIONS.find((r) => r.value === resolution)?.label.toLowerCase()}.`,
      );
    } catch (err) {
      if (isIncidentChanged(err)) setResolveOpen(false);
      setError(err instanceof Error ? err.message : "Could not resolve");
    }
  };

  const summary = incident.summary;
  const enforcing = summary?.enforced;
  const policyLink = incident.policy_id ? (
    <Link
      to={policyEditorLink(incident.policy_id)}
      className="text-link hover:underline"
    >
      {incident.policy_name || "a deleted policy"}
      {incident.policy_version ? ` · v${incident.policy_version}` : ""}
    </Link>
  ) : (
    "a policy that is no longer recorded"
  );

  return (
    <div className="flex flex-col gap-4 max-sm:pb-20">
      {stale ? <Notice>{stale}</Notice> : null}
      {changedElsewhere ? (
        <div
          className="flex flex-wrap items-center gap-2 rounded-md border border-tone-warning-dot/40 bg-tone-warning-bg px-3 py-2 text-sm text-tone-warning-fg"
          role="alert"
        >
          {INCIDENT_CHANGED}. Nothing was changed; the page now shows its latest
          state, so check it before acting again.
          <button
            type="button"
            className="ml-auto text-xs underline"
            onClick={onDismissChanged}
          >
            dismiss
          </button>
        </div>
      ) : null}
      {error ? <Notice>{error}</Notice> : null}
      {toast ? (
        <div
          className="flex flex-wrap items-center gap-2 rounded-md border border-tone-success-dot/40 bg-tone-success-bg px-3 py-2 text-sm text-tone-success-fg"
          role="status"
        >
          {toast}
          <button
            type="button"
            className="ml-auto text-xs underline"
            onClick={() => setToast(undefined)}
          >
            dismiss
          </button>
        </div>
      ) : null}

      {/* The detail header: ring, badges, title, one line, actions. */}
      <section
        aria-label="Incident summary"
        className={cn(
          CARD,
          "relative flex flex-col gap-[18px] overflow-hidden px-7 py-6 max-sm:px-5 sm:flex-row sm:items-center",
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
                !incidentIsOpen(incident.status)
                  ? "success"
                  : incident.status === "investigating"
                    ? "info"
                    : incident.status === "waiting"
                      ? "warning"
                      : "neutral"
              }
            >
              {!incidentIsOpen(incident.status)
                ? `Resolved · ${(incident.resolution ?? "").replace("_", " ")}`
                : `${statusWord(incident.status)}${assignee ? ` · ${assignee}` : ""}`}
            </StatusChip>
            {overdue ? (
              <StatusChip
                tone="danger"
                title={`Past its SLA: it was due ${absoluteTime(incident.sla_due_at)}`}
              >
                SLA {slaCell(incident).label.toLowerCase()}
              </StatusChip>
            ) : incidentIsOpen(incident.status) && incident.sla_due_at ? (
              <StatusChip
                tone={
                  slaCell(incident).tone === "warning" ? "warning" : "success"
                }
                title={`SLA due ${absoluteTime(incident.sla_due_at)}`}
              >
                {slaCell(incident).label}
              </StatusChip>
            ) : null}
            {incident.secret_ticket_at ? (
              <StatusChip
                tone="warning"
                title="A secret-shaped detector matched. The matched text is not on this page. Whether the key is still live is unknown."
              >
                Secret-shaped match
              </StatusChip>
            ) : null}
            <span
              className={cn(
                CHIP_TINT,
                "bg-tone-neutral-bg text-tone-neutral-fg",
              )}
              title={absoluteTime(incident.first_seen)}
            >
              Opened {relativeTime(incident.first_seen)}
            </span>
            <span
              className="mono text-xs text-muted-foreground"
              title={incident.id}
            >
              {ref}
            </span>
          </div>
          <h1
            data-crumb={ref}
            className="mt-2 mb-0 text-[22px] leading-[1.3] font-semibold tracking-tight text-foreground max-sm:text-[19px]"
          >
            {title}
          </h1>
          <p className="mt-1 mb-0 text-sm text-foreground-secondary">
            {summary ? (
              summary.verdict === "block" ||
              summary.verdict === "quarantine" ? (
                enforcing ? (
                  <>The policy {policyLink} blocked it.</>
                ) : (
                  <>
                    The policy {policyLink} would have blocked it. The device
                    only monitors, so{" "}
                    {incident.event_count === 1 ? "it" : "they"} went through.
                  </>
                )
              ) : (
                <>
                  The policy {policyLink}{" "}
                  {outcomePhrase(summary.verdict, summary.enforced)}
                  {summary.enforced ? "" : " (the device only monitors)"}.
                </>
              )
            ) : (
              <>Matched {policyLink}.</>
            )}
          </p>
        </div>
        {canTriage ? (
          <div className="flex shrink-0 flex-row gap-2 sm:flex-col sm:items-stretch max-sm:fixed max-sm:inset-x-0 max-sm:bottom-[calc(57px+env(safe-area-inset-bottom))] max-sm:z-20 max-sm:border-t max-sm:border-border max-sm:bg-card max-sm:p-3 max-sm:shadow-[0_-4px_12px_rgb(0_0_0/0.06)]">
            {incidentIsOpen(incident.status) ? (
              <InfoTooltip text="Close this incident with a resolution; it leaves the open queue.">
                <Button
                  type="button"
                  className="max-sm:flex-1"
                  onClick={() => setResolveOpen("any")}
                >
                  <CircleCheck aria-hidden="true" />
                  Resolve…
                </Button>
              </InfoTooltip>
            ) : null}
            <div className="flex gap-2">
              <InfoTooltip text="Give this incident to someone else; they are notified.">
                <Button
                  type="button"
                  variant="outline"
                  intent="undo"
                  className="grow"
                  onClick={() => setReassignOpen(true)}
                >
                  <UserRoundPen aria-hidden="true" />
                  Reassign
                </Button>
              </InfoTooltip>
              <StatusMenu
                incident={incident}
                session={session}
                allowed={lifecycle.data?.allowed}
                onChanged={changed}
                onError={setError}
              />
            </div>
          </div>
        ) : null}
      </section>

      {/* Four fact cards. */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <WhoFact incident={incident} others={data.same_person_others} />
        <DeviceFact incident={incident} device={device.data ?? null} />
        <FactCard icon={<FileText size={18} />} tone="sky" label="What">
          <WhatFact incident={incident} />
        </FactCard>
        <FactCard
          icon={<CloudUpload size={18} />}
          tone="orange"
          label="Where to"
        >
          <WhereFact incident={incident} />
        </FactCard>
      </div>

      {/* The body: the story left, the side cards right. */}
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
        <section
          className={cn(CARD, "min-w-0 p-5")}
          aria-labelledby="incident-what"
        >
          <div className="mb-3 flex flex-wrap items-center gap-x-3 gap-y-1">
            <h2
              id="incident-what"
              className="m-0 grow text-[15px] font-semibold text-foreground"
            >
              What happened
            </h2>
            <span className="inline-flex items-center gap-1.5 text-[13px] text-foreground-secondary">
              <span className="max-sm:hidden tabular-nums">
                {data.events_total} policy{" "}
                {data.events_total === 1 ? "event" : "events"}
              </span>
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
            <Segmented
              label="Timeline view"
              value={mode}
              onChange={setMode}
              options={[
                {
                  value: "story",
                  label: "Story",
                  hint: "Repeats of the same file to the same place, each within an hour of the last, are folded; with the incident's assignments, notes and SLA marks.",
                },
                {
                  value: "raw",
                  label: "Raw events",
                  hint: "Every policy event as it came, unfolded.",
                },
              ]}
            />
            {/* The note box sits under the timeline (the mockup's note
                bar); this takes you to it without scrolling past the whole
                history (I-7 low). Owner changes are in the header. */}
            {canTriage ? (
              <InfoTooltip text="Jumps to the note box under the timeline and puts the cursor in it.">
                <Button
                  type="button"
                  variant="outline"
                  intent="neutral"
                  size="sm"
                  onClick={() => {
                    const box = document.getElementById(`note-${incident.id}`);
                    box?.scrollIntoView?.({
                      block: "center",
                      behavior: "smooth",
                    });
                    box?.focus({ preventScroll: true });
                  }}
                >
                  <MessageSquarePlus aria-hidden="true" />
                  Write a note
                </Button>
              </InfoTooltip>
            ) : null}
          </div>
          {mode === "story" ? (
            <>
              <IncidentStory
                incident={incident}
                items={timeline}
                session={session}
              />
              {/* The server sends the newest runs (by last event, newest
                  first), so the cap drops the oldest ones. */}
              {data.event_groups > runEvents.length ? (
                <p className="mt-3 mb-0 text-[12.5px] text-foreground-secondary">
                  The newest {runEvents.length} of {data.event_groups} runs are
                  shown; Raw events lists every event.
                </p>
              ) : null}
            </>
          ) : (
            <RawEvents incidentId={incident.id} />
          )}
          <div
            id="incident-ownership"
            tabIndex={-1}
            className="mt-4 border-t border-border pt-3 outline-none"
            role="region"
            aria-labelledby="incident-ownership-title"
          >
            <h3 id="incident-ownership-title" className="sr-only">
              Owner and notes
            </h3>
            <TriagePanel
              incident={incident}
              session={session}
              canTriage={canTriage}
              onChanged={changed}
              variant="detail"
              showNotes={false}
              noteExtra={
                latest ? (
                  session.may_view_evidence ? (
                    <InfoTooltip text="Shows the masked matches of the latest event; each view is written to the audit log.">
                      <span className="inline-flex">
                        <EvidencePanel
                          eventID={latest.id}
                          session={session}
                          label="Evidence"
                          intent="neutral"
                          icon={<Eye aria-hidden="true" />}
                        />
                      </span>
                    </InfoTooltip>
                  ) : (
                    <InfoTooltip text="Your role can't view evidence.">
                      <span className="inline-flex">
                        <Button type="button" variant="outline" disabled>
                          <Eye aria-hidden="true" />
                          Evidence
                        </Button>
                      </span>
                    </InfoTooltip>
                  )
                ) : null
              }
            />
          </div>
        </section>

        <div className="flex min-w-0 flex-col gap-4">
          <WhyCard incident={incident} why={data.why} />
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
                ? "Each action is recorded on this incident."
                : "Your role reads incidents and changes nothing on them."}
            </p>
            <div className="mb-2 flex flex-col gap-2 empty:hidden">
              {v2Enabled() && isAdmin && incident.policy_id && policy.data ? (
                <PolicyStateStep
                  policyId={incident.policy_id}
                  stage={policy.data.stage}
                  onDone={(next) =>
                    changed(
                      `The policy is now ${next === "enforce" ? "Enforcing" : "Warning"}; devices pick it up after the next publish.`,
                    )
                  }
                  onError={setError}
                />
              ) : null}
              {isAdmin &&
              incident.policy_id &&
              policy.data &&
              policy.data.stage !== "enforce" ? (
                <TurnToBlock
                  policyId={incident.policy_id}
                  policyName={incident.policy_name}
                  onDone={() =>
                    changed(
                      "The policy is now in Enforce; devices block it after the next publish.",
                    )
                  }
                  onError={setError}
                />
              ) : null}
              {incident.device_id && remote.data ? (
                remote.data.enabled && remote.data.can.includes("view") ? (
                  <InfoTooltip
                    text={`Opens ${incident.hostname || "the device"}'s Remote tab, where you request a consented session; nothing starts until you do.`}
                  >
                    <Button
                      asChild
                      variant="outline"
                      intent="remote"
                      className="w-full justify-start"
                    >
                      <Link
                        to={`/devices/${encodeURIComponent(incident.device_id)}?tab=remote`}
                      >
                        <ScreenShare aria-hidden="true" />
                        Remote control the device
                      </Link>
                    </Button>
                  </InfoTooltip>
                ) : (
                  <InfoTooltip
                    text={
                      !remote.data.enabled
                        ? "Remote connect is switched off for this workspace. An owner can switch it on in Settings, Security controls."
                        : "Your role can't start a remote session."
                    }
                  >
                    <span className="flex">
                      <Button
                        type="button"
                        variant="outline"
                        className="w-full justify-start disabled:border-border disabled:bg-muted disabled:text-foreground-secondary disabled:opacity-100"
                        disabled
                      >
                        <ScreenShare aria-hidden="true" />
                        Remote control the device
                        <span className="ml-auto text-xs font-normal text-muted-foreground">
                          {!remote.data.enabled
                            ? "switched off"
                            : "not your role"}
                        </span>
                      </Button>
                    </span>
                  </InfoTooltip>
                )
              ) : null}
            </div>
            <IncidentActions
              incident={incident}
              session={session}
              canTriage={canTriage}
              ticketChoices={ticketChoices}
              events={eventsState}
              onResolve={(_id, resolution, fp) => void resolve(resolution, fp)}
              onChanged={() => changed()}
              onTrusted={() =>
                changed(
                  "Trusted: events to that destination under this policy no longer open incidents.",
                )
              }
              stacked
            />
            {canTriage && incidentIsOpen(incident.status) ? (
              <InfoTooltip text="Resolve as a false positive and say what was wrong, to tune the policy.">
                <Button
                  type="button"
                  variant="outline"
                  intent="undo"
                  className="mt-2 w-full justify-start"
                  onClick={() => setResolveOpen("fp")}
                >
                  <ThumbsDown aria-hidden="true" />
                  Mark false positive…
                </Button>
              </InfoTooltip>
            ) : null}
          </section>
          <RelatedCard incident={incident} related={data.related} />
          <IncidentChain incidentId={incident.id} />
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
              onChanged={() => changed()}
            />
          </section>
          <StatusHistory
            className={cn(CARD, "p-5")}
            history={lifecycle.data}
            loading={lifecycle.loading}
          />
          <FileRetrievals
            className={cn(CARD, "p-5")}
            incidentId={incident.id}
            resolved={!incidentIsOpen(incident.status)}
          />
        </div>
      </div>

      <ResolveDialog
        open={resolveOpen !== false}
        preset={resolveOpen === "fp" ? "false_positive" : undefined}
        reference={ref}
        detectors={detectorsIn(runEvents)}
        defaultDetector={likelyDetector(runEvents)}
        onClose={() => setResolveOpen(false)}
        onResolve={resolve}
      />
      <ReassignDialog
        open={reassignOpen}
        incident={incident}
        session={session}
        onClose={() => setReassignOpen(false)}
        onDone={(msg) => {
          setReassignOpen(false);
          changed(msg);
        }}
        onError={setError}
      />
    </div>
  );
}

function statusWord(status: Incident["status"]): string {
  return statusLabel(status);
}

/** The "⋯" beside Reassign: take the case, and every lifecycle move the
 *  server allows from where the incident is now (triage, investigate, wait,
 *  escalate, close, reopen). Resolving is the Resolve button, which asks for
 *  the verdict. Until the server has said what is allowed, nothing is
 *  offered but taking the case -- a guessed list would offer moves the server
 *  then refuses. */
function StatusMenu({
  incident,
  session,
  allowed,
  onChanged,
  onError,
}: {
  incident: Incident;
  session: SessionInfo;
  allowed?: Incident["status"][];
  onChanged: (msg?: string) => void;
  onError: (msg?: string) => void;
}) {
  const set = async (
    status: Exclude<Incident["status"], "resolved">,
    msg: string,
  ) => {
    onError(undefined);
    try {
      await api.setIncidentStatus(incident.id, status, {
        status: incident.status,
      });
      onChanged(msg);
    } catch (err) {
      onError(
        err instanceof Error ? err.message : "Could not change the status",
      );
    }
  };
  const take = async () => {
    onError(undefined);
    try {
      await api.assignIncident(incident.id, session.user_id, {
        assigned_to: incident.assigned_to ?? null,
      });
      onChanged("Assigned to you.");
    } catch (err) {
      onError(err instanceof Error ? err.message : "Could not assign");
    }
  };
  const moves = (allowed ?? []).filter(
    (s): s is Exclude<Incident["status"], "resolved"> => s !== "resolved",
  );
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          type="button"
          variant="outline"
          size="icon"
          aria-label="More status actions"
        >
          <Ellipsis aria-hidden="true" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        {incident.assigned_to !== session.user_id &&
        incidentIsOpen(incident.status) ? (
          <DropdownMenuItem onSelect={() => void take()}>
            {incident.assigned_to ? "Take over" : "Assign to me"}
          </DropdownMenuItem>
        ) : null}
        {moves.map((to) => (
          <DropdownMenuItem
            key={to}
            onSelect={() =>
              void set(
                to,
                !incidentIsOpen(incident.status) && incidentIsOpen(to)
                  ? "Reopened."
                  : `Moved to ${statusLabel(to).toLowerCase()}.`,
              )
            }
          >
            {transitionLabel(incident.status, to)}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/** Resolve, with the resolution, what misfired on a false positive, and an
 *  optional note. Names the consequence: the incident leaves the queue. */
function ResolveDialog({
  open,
  preset,
  reference,
  detectors,
  defaultDetector,
  onClose,
  onResolve,
}: {
  open: boolean;
  preset?: ResolutionValue;
  reference: string;
  detectors: string[];
  defaultDetector: string;
  onClose: () => void;
  onResolve: (
    r: ResolutionValue,
    fp?: { fp_detector?: string; fp_cause?: FPCause },
    note?: string,
  ) => Promise<void>;
}) {
  // No default verdict: the analyst picks one (I-7 low). "Mark false
  // positive…" presets it.
  const [resolution, setResolution] = useState<ResolutionValue | undefined>(
    preset,
  );
  const [cause, setCause] = useState<FPCause>("detector");
  const [detector, setDetector] = useState(defaultDetector);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (open) {
      setResolution(preset);
      setDetector(defaultDetector);
      setNote("");
    }
  }, [open, preset, defaultDetector]);
  return (
    <Dialog open={open} onOpenChange={(o) => (o ? undefined : onClose())}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Resolve {reference}</DialogTitle>
          <DialogDescription>
            The incident leaves the open queue. A later matching event reopens
            it.
          </DialogDescription>
        </DialogHeader>
        <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
          <legend className="mb-1 text-[13px] font-medium text-foreground">
            Resolution
          </legend>
          {RESOLUTIONS.map((r) => (
            <label key={r.value} className="flex items-center gap-2 text-sm">
              <input
                type="radio"
                name="resolution"
                value={r.value}
                checked={resolution === r.value}
                onChange={() => setResolution(r.value)}
              />
              {r.label}
            </label>
          ))}
        </fieldset>
        {resolution === "false_positive" ? (
          <div className="flex flex-col gap-2">
            <label className="flex flex-col gap-1 text-[13px]">
              What misfired
              <Select
                value={cause}
                onValueChange={(v) => setCause(v as FPCause)}
              >
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {FP_CAUSES.map((c) => (
                    <SelectItem key={c.value} value={c.value}>
                      {c.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </label>
            {detectors.length > 0 ? (
              <label className="flex flex-col gap-1 text-[13px]">
                Detector
                <Select
                  value={detector || "__none__"}
                  onValueChange={(v) => setDetector(v === "__none__" ? "" : v)}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="__none__">Not one detector</SelectItem>
                    {detectors.map((d) => (
                      <SelectItem key={d} value={d}>
                        {d}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </label>
            ) : null}
          </div>
        ) : null}
        <label className="flex flex-col gap-1 text-[13px]">
          Note (optional, added to the incident)
          <textarea
            className="min-h-16 rounded-md border border-input bg-card px-2 py-1.5 text-sm"
            value={note}
            maxLength={8000}
            onChange={(e) => setNote(e.target.value)}
          />
        </label>
        <DialogFooter>
          <Button type="button" variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            type="button"
            disabled={busy || !resolution}
            title={resolution ? undefined : "Choose a resolution first."}
            onClick={async () => {
              if (!resolution) return;
              setBusy(true);
              try {
                await onResolve(
                  resolution,
                  resolution === "false_positive"
                    ? { fp_cause: cause, fp_detector: detector || undefined }
                    : undefined,
                  note,
                );
              } finally {
                setBusy(false);
              }
            }}
          >
            {busy ? "Resolving…" : "Resolve incident"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** Reassign: pick a member who can work the case, or unassign. */
function ReassignDialog({
  open,
  incident,
  session,
  onClose,
  onDone,
  onError,
}: {
  open: boolean;
  incident: Incident;
  session: SessionInfo;
  onClose: () => void;
  onDone: (msg: string) => void;
  onError: (msg?: string) => void;
}) {
  const members = useAsync(
    () => (open ? api.users() : Promise.resolve([])),
    [open],
  );
  const [to, setTo] = useState("");
  const choices = assignableMembers(members.data ?? [], "");
  const assign = async (userId: string | null, label: string) => {
    onError(undefined);
    try {
      await api.assignIncident(incident.id, userId, {
        assigned_to: incident.assigned_to ?? null,
      });
      onDone(userId ? `Assigned to ${label}.` : "Unassigned.");
    } catch (err) {
      onError(err instanceof Error ? err.message : "Could not assign");
      onClose();
    }
  };
  return (
    <Dialog open={open} onOpenChange={(o) => (o ? undefined : onClose())}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Reassign {incidentRef(incident)}</DialogTitle>
          <DialogDescription>
            {incident.assigned_email
              ? `Now with ${incident.assigned_email}. The new owner is notified.`
              : "Nobody owns it yet. The new owner is notified."}
          </DialogDescription>
        </DialogHeader>
        <label className="flex flex-col gap-1 text-[13px]">
          Assign to
          <Select value={to} onValueChange={setTo}>
            <SelectTrigger className="w-full">
              <SelectValue placeholder="Choose a member…" />
            </SelectTrigger>
            <SelectContent>
              {choices
                .filter((u) => u.id !== incident.assigned_to)
                .map((u) => (
                  <SelectItem key={u.id} value={u.id}>
                    {u.id === session.user_id
                      ? `${memberLabel(u)} (you)`
                      : memberLabel(u)}
                  </SelectItem>
                ))}
            </SelectContent>
          </Select>
        </label>
        <DialogFooter className="gap-2">
          {incident.assigned_to ? (
            <Button
              type="button"
              variant="ghost"
              onClick={() => void assign(null, "")}
            >
              Unassign
            </Button>
          ) : null}
          <Button
            type="button"
            disabled={!to}
            onClick={() => {
              const u = choices.find((c) => c.id === to);
              void assign(to, u ? memberLabel(u) : "them");
            }}
          >
            Assign
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** Turn this policy to Block, after a confirm that names the consequence. */
function TurnToBlock({
  policyId,
  policyName,
  onDone,
  onError,
}: {
  policyId: string;
  policyName?: string;
  onDone: () => void;
  onError: (msg?: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  return (
    <>
      <InfoTooltip text="Moves this policy to Enforce; devices block it after the next publish.">
        <Button
          type="button"
          variant="outline"
          intent="configure"
          className="w-full justify-start"
          onClick={() => setOpen(true)}
        >
          <ShieldBan aria-hidden="true" />
          Turn this policy to Block
        </Button>
      </InfoTooltip>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>
              Turn “{policyName || "this policy"}” to Block?
            </DialogTitle>
            <DialogDescription>
              The policy moves to Enforce. After the next publish, devices that
              enforce stop these transfers instead of only recording them. You
              can set it back in the policy editor.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              type="button"
              variant="ghost"
              onClick={() => setOpen(false)}
            >
              Cancel
            </Button>
            <Button asChild variant="outline">
              <Link to={policyEditorLink(policyId)}>
                Open the editor instead
              </Link>
            </Button>
            <Button
              type="button"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                onError(undefined);
                try {
                  await api.setPolicyStage(policyId, "enforce");
                  setOpen(false);
                  onDone();
                } catch (err) {
                  onError(
                    err instanceof Error
                      ? err.message
                      : "Could not change the policy",
                  );
                  setOpen(false);
                } finally {
                  setBusy(false);
                }
              }}
            >
              Turn to Block
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}

/** Every event of the incident as it came, newest first, paged. */
function RawEvents({ incidentId }: { incidentId: string }) {
  const [extra, setExtra] = useState<EventRow[]>([]);
  // The server's own keyset cursor from the last page loaded: undefined until
  // "Load 50 more" is used, null once a page came back without one (the end).
  // Never an event's occurred_at: many events share a second, and paging on
  // the timestamp alone returns the same rows again and the button sticks.
  const [after, setAfter] = useState<string | null | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const first = useAsync(
    () => api.events({ incident_id: incidentId, limit: 50 }),
    [incidentId],
  );
  if (first.loading && !first.data)
    return (
      <p className="py-4 text-center text-[13px] text-foreground-secondary">
        Loading events…
      </p>
    );
  if (first.error) return <Notice>{first.error}</Notice>;
  const rows = [...(first.data?.events ?? []), ...extra];
  if (rows.length === 0)
    return (
      <p className="py-4 text-center text-[13px] text-foreground-secondary">
        No events are attached to this incident yet.
      </p>
    );
  const cursor =
    after === undefined ? first.data?.nextBefore : (after ?? undefined);
  const more = Boolean(cursor);
  const th =
    "h-9 border-b border-border px-2 text-left text-xs font-semibold text-foreground-secondary";
  const td = "border-b border-border/60 px-2 py-2 align-top";
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-[13px]">
        <thead>
          <tr className="bg-head">
            <th className={th}>When</th>
            <th className={th}>Operation</th>
            <th className={th}>Path</th>
            <th className={th}>Found</th>
            <th className={th}>Outcome</th>
            <th className={th}>Risk</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((e) => (
            <tr key={e.id}>
              <td
                className={cn(td, "whitespace-nowrap text-muted-foreground")}
                title={absoluteTime(e.occurred_at)}
              >
                {/* The console's own day and clock ("Wed 25 Nov 16:02"), as
                    the Story uses, not the browser locale's. */}
                {dayLabel(e.occurred_at, { time: true })}
              </td>
              <td className={td} title={e.operation}>
                {operationLabel(e.operation)}
                <CorrelatedAction
                  correlationId={e.correlation_id}
                  count={e.correlated_count}
                  currentEventId={e.id}
                />
              </td>
              <td
                className={cn(td, "max-w-[260px] [overflow-wrap:anywhere]")}
                title={e.object_path}
              >
                {e.object_path ? shortPath(e.object_path, 60) : "—"}
                {e.true_type ? (
                  <span
                    className={
                      e.disguised
                        ? "text-tone-danger-fg"
                        : "text-muted-foreground"
                    }
                    title={trueTypeSentence(e.true_type, e.disguised)}
                  >
                    {" "}
                    · {e.disguised ? "disguised " : ""}
                    {e.true_type}
                  </span>
                ) : null}
                {e.object_size ? (
                  <span className="text-muted-foreground">
                    {" "}
                    · {formatBytes(e.object_size)}
                  </span>
                ) : null}
              </td>
              <td className={td}>{describeMatches(e.matches) || "—"}</td>
              <td className={td}>
                <span title={e.verdict}>{verdictOutcome(e)}</span>
              </td>
              <td className={td}>
                {e.risk_score > 0 ? <RiskBadge score={e.risk_score} /> : "—"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {more && cursor ? (
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="mt-3"
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            try {
              const next = await api.events({
                incident_id: incidentId,
                limit: 50,
                before: cursor,
              });
              setExtra((x) => [...x, ...next.events]);
              setAfter(next.nextBefore ?? null);
            } finally {
              setBusy(false);
            }
          }}
        >
          {busy ? "Loading…" : "Load 50 more"}
        </Button>
      ) : null}
    </div>
  );
}

function WhoFact({ incident, others }: { incident: Incident; others: number }) {
  const to =
    incident.user_ref && !incident.user_pseudonymous
      ? `/events?user=${encodeURIComponent(incident.user_ref)}`
      : undefined;
  const body = (
    <>
      <IconTile tone="indigo">
        <User size={18} />
      </IconTile>
      <div className="min-w-0 grow text-sm">
        <div className="text-xs text-muted-foreground">Who</div>
        <div className="flex min-w-0 flex-wrap items-center gap-1 font-semibold text-foreground">
          <UserName
            user={incident.user_ref}
            pseudonymous={incident.user_pseudonymous}
            max={32}
          />
          <RepeatBadge
            repeat={incident.repeat_offender}
            count={incident.repeat_incidents}
          />
          <RevealButton incident={incident} />
        </div>
        <AttributedUnverifiedMailbox
          attributed={incident.attributed_unverified_mailbox}
        />
        <FactMeta>
          {others > 0
            ? `${others} other ${others === 1 ? "incident" : "incidents"}`
            : "No other incidents"}
          {incident.employee_fp_reports
            ? ` · ${incident.employee_fp_reports === 1 ? "1 event reported as a false positive" : `${incident.employee_fp_reports} events reported as false positives`}`
            : ""}
        </FactMeta>
      </div>
    </>
  );
  const frame = cn(CARD, "flex min-w-0 items-start gap-3 p-4 sm:p-5");
  return to ? (
    <Link
      to={to}
      className={cn(
        frame,
        "text-inherit transition-colors hover:bg-muted/40 hover:no-underline",
      )}
      title="See this person's events"
    >
      {body}
    </Link>
  ) : (
    <div className={frame}>{body}</div>
  );
}

/**
 * The Device fact card: the machine's name as a link to its page, its system
 * as the tile, and when it last checked in ("online now" within five
 * minutes, the fleet's own rule).
 */
function DeviceFact({
  incident,
  device,
}: {
  incident: Incident;
  device: Device | null;
}) {
  const name =
    device?.Hostname ||
    incident.hostname ||
    (incident.device_id ? `ID ${shortPath(incident.device_id, 20)}` : "—");
  const os = device ? osDisplay(device.OS, device.OSVersion) : undefined;
  const seen = device?.LastSeenAt
    ? Date.now() - new Date(device.LastSeenAt).getTime()
    : undefined;
  const meta = device
    ? [
        os?.name,
        seen === undefined
          ? "never checked in"
          : seen < 5 * 60_000
            ? "online now"
            : `seen ${relativeTime(device.LastSeenAt)}`,
      ]
        .filter(Boolean)
        .join(" · ")
    : incident.hostname
      ? shortPath(incident.device_id, 20)
      : "No hostname reported";
  const body = (
    <>
      {os?.tone ? (
        <IconTile tone={os.tone}>
          <OsMark os={os.tone} />
        </IconTile>
      ) : (
        <IconTile tone="sky">
          <Monitor size={18} />
        </IconTile>
      )}
      <div className="min-w-0 grow text-sm">
        <div className="text-xs text-muted-foreground">Device</div>
        <div
          className={cn(
            "truncate font-semibold",
            incident.device_id ? "text-link" : "text-foreground",
            !device?.Hostname && !incident.hostname && "mono",
          )}
          title={incident.device_id}
        >
          {name}
          {incident.device_id ? " →" : ""}
        </div>
        <FactMeta>{meta}</FactMeta>
      </div>
    </>
  );
  const frame = cn(CARD, "flex min-w-0 items-start gap-3 p-4 sm:p-5");
  return incident.device_id ? (
    <Link
      to={`/devices/${encodeURIComponent(incident.device_id)}`}
      className={cn(
        frame,
        "text-inherit transition-[box-shadow,color] hover:shadow-md hover:no-underline",
      )}
      aria-label={`Device ${name}: open its page`}
    >
      {body}
    </Link>
  ) : (
    <div className={frame}>{body}</div>
  );
}

/** "What": the file, its label, what was found in it and its size. */
function WhatFact({ incident }: { incident: Incident }) {
  const s = incident.summary;
  if (!s) return <div className="font-semibold text-foreground">—</div>;
  const name =
    s.object_path?.split(/[\\/]/).pop() || "No file (inline content)";
  const meta = [
    s.label,
    describeMatches(s.matches ?? undefined).replace(/, /g, " · "),
    s.object_size ? formatBytes(s.object_size) : "",
  ]
    .filter(Boolean)
    .join(" · ");
  return (
    <>
      <div
        className="truncate font-semibold text-foreground"
        title={s.object_path}
      >
        {name}
      </div>
      <FactMeta>{meta || "Nothing specific found"}</FactMeta>
    </>
  );
}

/** "Where to": the destination's own name, then the account and channel. */
function WhereFact({ incident }: { incident: Incident }) {
  const s = incident.summary;
  if (!s)
    return (
      <>
        <div className="font-semibold text-foreground">—</div>
        <FactMeta>{channelLabel(incident.channel)}</FactMeta>
      </>
    );
  const { device: kind, detail } = describeDestination(s);
  const name = serviceName(s.destination_detail) || detail || kind || "—";
  const account =
    s.destination_account === "personal"
      ? "Personal account"
      : s.destination_account === "corporate"
        ? "Company account"
        : "";
  return (
    <>
      <div
        className="min-w-0 truncate font-semibold text-foreground"
        title={s.destination_detail || undefined}
      >
        {name}
      </div>
      <FactMeta>
        {[account, channelLabel(incident.channel).toLowerCase()]
          .filter(Boolean)
          .join(" · ")}
      </FactMeta>
    </>
  );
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

/** "Why N": the factors of the event that set the incident's score. */
function WhyCard({
  incident,
  why,
}: {
  incident: Incident;
  why?: { name: string; points: number; reason: string }[];
}) {
  const factors = why ?? [];
  const sum = factors.reduce((t, f) => t + f.points, 0);
  return (
    <section className={cn(CARD, "p-5")} aria-labelledby="incident-why">
      <h2
        id="incident-why"
        className="m-0 text-[15px] font-semibold text-foreground"
      >
        Why {incident.risk_score}
      </h2>
      <p className="mt-1 mb-3 text-[13px] text-foreground-secondary">
        How the risk score was built
      </p>
      {factors.length === 0 ? (
        <p className="m-0 text-[13px] text-foreground-secondary">
          This score has no breakdown (event recorded before factors were
          stored).
        </p>
      ) : (
        <ul className="m-0 list-none p-0">
          {factors.map((f) => (
            <li
              key={f.name + f.reason}
              className="flex items-center gap-3 border-t border-border py-2.5 text-sm first:border-t-0"
            >
              <span className="grow text-foreground">
                {sentence(riskReasonText(f.reason)).replace(/\.$/, "")}
              </span>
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

/** Other incidents of the same person or on the same device (the server
 *  finds them across every incident, newest first, at most three). */
function RelatedCard({
  incident,
  related,
}: {
  incident: Incident;
  related: Incident[];
}) {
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
              title={`${incidentRef(r)}: ${incidentSentence(r)}`}
            >
              {incidentSentence(r)} ·{" "}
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
