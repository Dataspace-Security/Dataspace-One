import { useContext, useEffect, useState } from "react";
import { decidedThisWeek, isDecision } from "../lib/decidedWeek";
import { Link, useSearchParams } from "react-router-dom";
import { v2Enabled } from "../lib/v2flag";
import { fleetReleases, STATUS_LABEL, TYPE_LABEL } from "../lib/fleetReleases";
import { movingNow, pausedLede, pausedRows } from "../lib/releaseOverview";
import {
  Activity,
  BarChart2,
  BarChart3,
  ChartArea,
  ChartLine,
  FileCheck2,
  Laptop,
  ListChecks,
  PackageCheck,
  ShieldCheck,
  Square,
  Timer,
  TrendingDown,
  TrendingUp,
  UserSearch,
} from "lucide-react";
import {
  api,
  ApiError,
  type DataFlowEdge,
  type EnforcementCapability,
  type Home,
  type PatchNeeded,
  type RangedSummary,
  type SessionInfo,
  type SummaryRange,
} from "../lib/api";
import {
  complianceDetail,
  complianceKpi,
  type PatchCompliance,
} from "../lib/patchLive";
import { coverageApi, gappedIds } from "../lib/coverage";
import { agentUpdateApi } from "../lib/agentUpdate";
import { patchLiveApi } from "../lib/patchLive";
import { PlanContext } from "../components/PlanNotice";
import {
  checklist,
  fleetFigures,
  outdatedCount,
  posture,
  showsChecklist,
  type PostureCard,
} from "../lib/home";
import {
  RANGES,
  needsYou,
  peakLabel,
  rangeLabel,
  updatedLabel,
} from "../lib/dashboard";
import {
  firstName,
  greeting,
  heroLede,
  ledeSentence,
  openCount,
  openIncidentStats,
  protectionPhrase,
} from "../lib/overview";
import {
  makeBuckets,
  makeBucketsFromTotals,
  summarize,
  type ActivityBucket,
  type ChannelKey,
  type Range as ActivityRange,
} from "../lib/activityChart";
import { auditP8Api } from "../lib/api-p8";
import {
  p1Api,
  type OsCapability,
  type PeopleRisk,
  type Posture,
  type TopDestination,
} from "../lib/api-p1";
import {
  deltaChip,
  destinationHref,
  destinationLabel,
  factorHref,
  gradePill,
  hoursLabel,
  osName,
  personHref,
  personInitials,
  quickWinClause,
  sparkPoints,
} from "../lib/postureView";
import { OsApple, OsLinux, OsWindows } from "../components/icons";
import {
  ActivityChart,
  type ActivityChartType,
} from "../components/charts/ActivityChart";
import { minutesLeft } from "../lib/onboarding";
import { useAsync } from "../lib/useAsync";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { Button, buttonVariants } from "@/components/ui/button";
import { Hint } from "@/components/ui/hint";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { PageHeader } from "../components/PageHeader";
import { KpiRow, type KpiCell } from "../components/KpiRow";
import {
  EmergencyStopMenu,
  EmergencyStopNotices,
  ENGAGE_HINT,
  RELEASE_HINT,
  useEmergencyStop,
  type EmergencyStopControl,
} from "../components/EmergencyStop";
import { bandOf, channelLabel, pluralize, relativeTime } from "../lib/format";
import { severityLabel } from "../lib/patchNeeded";
import type { PatchNeededPackage } from "../lib/api";
import { cn } from "../lib/utils";
import { useMediaQuery } from "@/lib/useMediaQuery";
import { isOverdue } from "../lib/inbox";
import { incidentSentence } from "../lib/incidentQueue";
import { displayUser, userContext } from "../lib/people";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

const POLL_MS = 30_000;

const CHART_TYPES: readonly {
  value: ActivityChartType;
  label: string;
  hint: string;
  icon: React.ReactNode;
}[] = [
  {
    value: "stacked",
    label: "Stacked bars",
    hint: "Stacked bars: each day's total, split by channel",
    icon: <BarChart3 size={15} aria-hidden="true" />,
  },
  {
    value: "grouped",
    label: "Grouped bars",
    hint: "Grouped bars: compare channels side by side, day by day",
    icon: <BarChart2 size={15} aria-hidden="true" />,
  },
  {
    value: "area",
    label: "Stacked area",
    hint: "Stacked area: how the mix of channels changes",
    icon: <ChartArea size={15} aria-hidden="true" />,
  },
  {
    value: "lines",
    label: "Lines",
    hint: "Lines: each channel's own trend",
    icon: <ChartLine size={15} aria-hidden="true" />,
  },
];

function readChartType(): ActivityChartType {
  try {
    const t = localStorage.getItem("overview.chartType");
    return t === "grouped" || t === "area" || t === "lines" ? t : "stacked";
  } catch {
    return "stacked";
  }
}

/**
 * Overview (/): "how protected are we, what changed this window, and what
 * needs me now", with every block linking on to the page where the work
 * happens.
 *
 * Each fact is shown once, in the mock's layout (O2, round 4): the hero
 * (posture score, whose ring opens "How this score is made" with the four
 * parts; the would-block line; the emergency stop as a button and in the ⋯
 * menu), the KPI strip, activity and open incidents (with the untriaged
 * count), needs attention (stale and silent devices, coverage gaps, no
 * policy switched on…) and people with the most risk, then where data went,
 * patch posture and what each OS can block, and the set-up checklist until
 * it is done. The figures come off the server's summary for the chosen
 * window, so they agree with the Incidents and Devices pages.
 */
export function Dashboard({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  // The window lives in the URL (?range=24h|7d|30d) so "View report" can
  // carry it on to /events and a reloaded tab shows the same numbers. The
  // default, with no parameter, is the last 7 days (O5, round 4): a day is
  // mostly empty on a quiet fleet, and the vs-previous deltas need a week.
  const [params, setParams] = useSearchParams();
  const range: SummaryRange =
    params.get("range") === "24h"
      ? "24h"
      : params.get("range") === "30d"
        ? "30d"
        : "7d";
  const setRange = (r: SummaryRange) => {
    const next = new URLSearchParams(params);
    if (r === "7d") next.delete("range");
    else next.set("range", r);
    setParams(next, { replace: true });
  };

  // The chart type is a personal preference, kept per browser; the poll
  // must never replay the draw, so it is read once on mount.
  const [chartType, setChartType] = useState<ActivityChartType>(readChartType);
  const pickChartType = (t: ActivityChartType) => {
    setChartType(t);
    try {
      localStorage.setItem("overview.chartType", t);
    } catch {
      // No storage: the pick lives for the session.
    }
  };

  // A dashboard is the page people leave open, so it refreshes itself --
  // but only while the tab is visible (see useAsync).
  const summary = useAsync(() => api.summaryRange(range), [range], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  // Every status, not just "new": an incident somebody picked up and then
  // left is still open and can still be past its SLA, and the "Overdue" row
  // has to be able to name it.
  const incidents = useAsync(() => api.incidents(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  // Whether anything in the fleet can block at all. While every device is
  // in monitor mode a "blocked" count is a count of verdicts nobody
  // enforced, and the tile says so rather than imply data was stopped.
  const enforcement = useAsync(() => api.enforcementCapability(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  // The feeds behind "Needs you". Each is a page's own list, read here only
  // to say whether that page wants a decision; one failing to load drops
  // its row rather than the card.
  const rollout = useAsync(() => api.rolloutStatus(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  const siem = useAsync(() => api.siem(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  const tokens = useAsync(() => api.enrollmentTokens(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  // Home's own feeds: the checklist, the posture cards and the rest of
  // "Needs you". Each one a role may not read simply drops its card or row.
  const isAdmin = session.role === "owner" || session.role === "admin";
  const onboarding = useAsync(
    () => (isAdmin ? api.onboarding() : Promise.resolve(undefined)),
    [isAdmin],
    { refreshMs: POLL_MS, onUnauthenticated },
  );
  const devices = useAsync(() => api.devices(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  // The fleet's protection picture, computed once on the server so the
  // posture card says "Protected" the same way the Devices page does.
  const home = useAsync(() => api.home(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  // Coverage gaps: a "Needs you" row, and devices with a gap do not count
  // as protected on the posture card.
  const coverage = useAsync(() => coverageApi.coverageGaps(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  // The "Policies enforcing" posture card: which policies are on, and the
  // evidence of which of them the fleet is actually enforcing.
  const policies = useAsync(() => api.policies(), [], { onUnauthenticated });
  const evidence = useAsync(() => api.policyEvidence(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  const exceptions = useAsync(() => api.approvals(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  const changes = useAsync(() => api.changeApprovals("pending"), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  const decided = useAsync(() => api.decidedApprovals(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  // "Where data tried to go" (index-home row 3): the data-flow edges since
  // the start of the chart's window, summed per destination.
  const flowSince = new Date(
    Date.now() - (range === "30d" ? 30 : range === "7d" ? 7 : 1) * 86_400_000,
  ).toISOString();
  const flows = useAsync(() => api.dataFlow(flowSince), [range], {
    onUnauthenticated,
  });
  // G5: the server's own grouping of the window's events by destination;
  // the data-flow edges above stay the fallback if it cannot be read.
  const destinations = useAsync(() => p1Api.topDestinations(range), [range], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  // G2: the posture score (four parts of 25) with last week's, and the GA5
  // daily history behind the KPI sparklines.
  const postureQ = useAsync(() => p1Api.posture(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  // G4: people with the most risk, for the roles that read incidents
  // (null when the server says this role may not).
  const people = useAsync(
    () =>
      p1Api.peopleRisk(range).catch((e: unknown) => {
        if (e instanceof ApiError && e.status === 403) return null;
        throw e;
      }),
    [range],
    { refreshMs: POLL_MS, onUnauthenticated },
  );
  // GA7: what each operating system can block.
  const byOS = useAsync(() => p1Api.enforcementByOS(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  // The emergency stop's state, read once and shared by the hero's button,
  // its ⋯ menu and the engage confirm.
  const stopControl = useEmergencyStop({
    onUnauthenticated,
    onChanged: rollout.reload,
  });
  const holdsPatcher = !!useContext(PlanContext).account?.products?.patcher;
  const patches = useAsync(
    () =>
      holdsPatcher ? patchLiveApi.compliance() : Promise.resolve(undefined),
    [holdsPatcher],
    { refreshMs: POLL_MS, onUnauthenticated },
  );
  const patchNeeded = useAsync(
    () => (holdsPatcher ? api.patchNeeded() : Promise.resolve(undefined)),
    [holdsPatcher],
    { onUnauthenticated },
  );
  // The agent's own update position (GET /agent-update): the "Needs you"
  // row asks whether a new release is waiting to be offered to the fleet,
  // the same fact the banner and Rollout's agent card read.
  const agentUpdate = useAsync(() => agentUpdateApi.status(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });

  // v2: every change moving to the fleet, for the "Releases moving now" card,
  // the "Release paused" rows and the greeting. Not fetched with the flag off.
  const releases = useAsync(
    () =>
      v2Enabled() ? fleetReleases({ limit: 50 }) : Promise.resolve(undefined),
    [],
    { refreshMs: POLL_MS },
  );
  const releaseList = releases.data?.releases ?? [];

  // When the numbers on screen were last fetched. The stamp that counts up
  // from it owns its own clock (UpdatedStamp), so the tick re-renders one
  // span and not the page.
  const [updatedAt, setUpdatedAt] = useState<number | undefined>();
  useEffect(() => {
    if (summary.data) setUpdatedAt(Date.now());
  }, [summary.data]);
  // "Now" for the overdue and trend arithmetic: once per render is enough,
  // and a render happens on every poll.
  const now = Date.now();

  const refresh = () => {
    summary.reload();
    incidents.reload();
    enforcement.reload();
    rollout.reload();
    siem.reload();
    tokens.reload();
    onboarding.reload();
    devices.reload();
    home.reload();
    coverage.reload();
    evidence.reload();
    exceptions.reload();
    changes.reload();
    decided.reload();
    patches.reload();
    patchNeeded.reload();
    agentUpdate.reload();
    destinations.reload();
    postureQ.reload();
    byOS.reload();
    people.reload();
  };

  const s = summary.data;
  if (summary.loading && !s) {
    return (
      <div role="status" aria-label="Loading the overview">
        <div className="ovc-hero" aria-hidden="true" />
        <KpiRow state="loading" cells={KPI_SLOTS} className={KPI_GRID} />
        <BlockSkeleton size="lg" label="Loading the overview" />
      </div>
    );
  }
  if (summary.error && !s) {
    return (
      <>
        <PageHeader title="Overview" />
        <ErrorState
          what="the overview"
          hint={summary.error}
          onRetry={refresh}
        />
      </>
    );
  }
  if (!s) return null;

  const monitorOnly =
    enforcement.data !== undefined && enforcement.data.in_enforce === 0;
  // One denominator for the hero, the reporting tile and the posture card:
  // the enrolled fleet from GET /home, uninstalled devices left out. Until
  // it loads, the older summary figures.
  const fleet = home.data ? fleetFigures(home.data.counts) : undefined;
  const enrolled = fleet ? fleet.fleet : s.devices;
  const reporting = fleet ? fleet.reporting : s.devices_seen_today;
  // Devices that lost contact 60+ days ago (the server's stale sweep): a
  // subset of the silent ones, given their own Needs-attention row.
  const lostContact = fleet ? fleet.quarantined : s.devices_quarantined;
  const protectedCount = fleet?.protected ?? 0;
  const fleetCount = fleet?.fleet ?? 0;

  const openStats = incidents.data
    ? openIncidentStats(incidents.data, session.user_id, now)
    : undefined;

  const needs = needsYou({
    // The same figures as the tile, so "Not reporting" counts what the
    // tile's denominator leaves unreported.
    summary: { ...s, devices: enrolled, devices_seen_today: reporting },
    incidents: incidents.data,
    tokens: tokens.data,
    rollout: rollout.data?.active,
    rolling: rollout.data?.rolling,
    siem: siem.data?.destinations,
    exceptions: exceptions.data,
    changes: changes.data,
    selfId: session.user_id,
    outdated: devices.data
      ? outdatedCount(devices.data, s.bundle_version, new Date(now))
      : undefined,
    coverage: coverage.data,
    lostContact,
    uninstalled: home.data?.counts.uninstalled,
    retired: devices.data?.filter((d) => d.RetiredAt).length,
    policiesEnabled: s.policies_enabled,
    agentUpdate: agentUpdate.data,
    patchCompliance: patches.data,
    now: new Date(now),
  });
  // v2: paused releases are added to the rows, never replacing any.
  needs.push(...pausedRows(releaseList));
  const cards = posture({
    summary: s,
    devices: devices.data,
    gapped: coverage.data ? gappedIds(coverage.data) : undefined,
    // The server's protected figure (live counts a device it has heard from
    // in the day; an empty fleet is still a fact, so pass it through).
    protected: fleet,
    evidence: evidence.data,
    enabledPolicyIds: policies.data
      ? new Set(policies.data.filter((p) => p.Enabled).map((p) => p.ID))
      : undefined,
    // O1: "Policies enforcing" is scaled by the devices checking in that are
    // set to Enforce, the server's own figure (GET /home).
    devicesEnforcing:
      home.data && home.data.counts.in_enforce_mode !== undefined
        ? {
            enforcing: home.data.counts.in_enforce_mode,
            live: home.data.counts.live,
          }
        : undefined,
    incidents: incidents.data,
    patches: patches.data,
    now: new Date(now),
  });

  // The chart's data: the server's per-bucket totals, one series until G1
  // carries a channel split.
  const chartData: { buckets: ActivityBucket[]; hasChannelSplit: boolean } =
    s.events_series_by_channel
      ? {
          buckets: makeBuckets({
            range: range as ActivityRange,
            channels: s.events_series_by_channel as Partial<
              Record<ChannelKey, number[]>
            >,
            // The previous period as one series: the per-bucket delta reads
            // its total only.
            prevChannels: s.events_series_prev
              ? { browser: s.events_series_prev }
              : undefined,
            now: new Date(now),
          }),
          hasChannelSplit: true,
        }
      : makeBucketsFromTotals({
          range: range as ActivityRange,
          totals: s.events_series,
          now: new Date(now),
        });

  const pendingExceptions = (exceptions.data ?? []).filter(
    (a) => a.status === "pending",
  ).length;

  return (
    <>
      {summary.error ? (
        <div role="status">
          <p className="tile-note" style={{ marginTop: 8 }}>
            {summary.error} — what is shown is from the last successful load.
            <Button variant="outline" size="sm" onClick={refresh}>
              Retry
            </Button>
          </p>
        </div>
      ) : null}

      <Hero
        session={session}
        posture={postureQ.data}
        protectedCount={protectedCount}
        fleetCount={fleetCount}
        fleetState={fleet ? "ready" : home.error ? "failed" : "loading"}
        lede={heroLede({
          monitorOnly,
          monitoring: enforcement.data?.monitoring,
          reporting,
          activeRollout: rollout.data?.active,
          blocked: s.events_block_day,
          range: s.range,
        }).concat(pausedLede(releaseList) || [])}
        subtitle={`${enrolled} ${pluralize(enrolled, "device")} enrolled · policy bundle v${s.bundle_version}`}
        overdue={s.incidents_overdue}
        cards={cards}
        monitorOnly={monitorOnly}
        isAdmin={isAdmin}
        onRefresh={refresh}
        stopControl={stopControl}
        updatedAt={updatedAt}
      />

      {/* The mockup's KPI strip, right under the hero (index-home .strip). */}
      <KpiStrip
        cells={kpiStripCells({
          summary: s,
          protectedCount,
          fleetCount,
          fleetState: fleet ? "ready" : home.error ? "failed" : "loading",
          reporting,
          enrolled,
          pending: exceptions.data ? pendingExceptions : undefined,
          decided: decided.data,
          now,
          posture: postureQ.data,
        })}
      />

      <AuditChainTile onUnauthenticated={onUnauthenticated} />
      <PipelineTiles pipeline={home.data?.pipeline} />

      {/* Row 1 (index-home .r1): the activity chart and the open queue. */}
      <div
        className={cn(ROW, "xl:grid-cols-[minmax(0,2fr)_minmax(320px,1fr)]")}
      >
        <SensitiveActivityCard
          range={range}
          onRange={setRange}
          chartType={chartType}
          onChartType={pickChartType}
          buckets={chartData.buckets}
          hasChannelSplit={chartData.hasChannelSplit}
          series={s.events_series}
          eventsDay={s.events_day}
          now={now}
          loading={summary.loading && !!summary.data}
        />

        <OpenIncidentsCard summary={s} stats={openStats} />
      </div>

      {v2Enabled() ? (
        <div className={ROW}>
          <ReleasesMovingCard releases={movingNow(releaseList)} />
        </div>
      ) : null}

      {/* Row 2 (.r2): what wants a decision, and the people with the most
          risk (G4). */}
      <div className={cn(ROW, "xl:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]")}>
        <NeedsAttentionCard needs={needs} />
        <PeopleWithMostRisk
          data={people.data}
          range={range}
          loading={people.loading && people.data === undefined}
          error={people.error}
          onRetry={people.reload}
        />
      </div>

      {/* Row 3 (.r3): three equal cards, as in the mockup. */}
      <div className={cn(ROW, "md:grid-cols-2 xl:grid-cols-3")}>
        <WhereDataWent
          edges={flows.data}
          top={destinations.data?.destinations}
          range={range}
          loading={
            !destinations.data &&
            !flows.data &&
            (destinations.loading || flows.loading)
          }
          error={destinations.data ? undefined : flows.error}
        />
        {holdsPatcher ? (
          <PatchPosture
            compliance={patches.data}
            needed={patchNeeded.data}
            loading={patches.loading && !patches.data}
            error={patches.error}
            onRetry={patches.reload}
          />
        ) : null}
        {byOS.data ? (
          <WhatEachOSCanBlock rows={byOS.data.by_os} />
        ) : (
          <WhatFleetCanBlock
            capability={enforcement.data}
            loading={enforcement.loading && !enforcement.data}
            error={enforcement.error}
          />
        )}
      </div>

      {/* The first-run checklist, until every required step is done. */}
      {showsChecklist(onboarding.data) ? (
        <GetStarted state={onboarding.data!} />
      ) : null}
    </>
  );
}

/** The content rows under the KPI rows: 20 px apart, one column below
 *  1280 px (index-home RESPONSIVE). */
const ROW = "mt-5 grid grid-cols-1 gap-5 [&>.card]:m-0";

/** The loading skeleton's grid: the KPI strip's four cells. */
const KPI_GRID = "sm:grid-cols-2 xl:grid-cols-4";

/** The KPI strip's cells, kept for the loading skeleton's shape. */
export const KPI_SLOTS: KpiCell[] = [
  { key: "events", icon: null, label: "Sensitive events" },
  { key: "protected", icon: null, label: "Devices protected" },
  { key: "mttr", icon: null, label: "Mean time to resolve" },
  { key: "exceptions", icon: null, label: "Exception requests" },
];

/* --- The hero: the only page with one (index-home §4.1) ---------------- */

function Hero(props: {
  session: SessionInfo;
  /** G2: the posture score, when the server has answered. Without it the
   *  gauge falls back to the protected share of the fleet. */
  posture?: Posture;
  protectedCount: number;
  fleetCount: number;
  /** Whether GET /home has answered: until it has (or when it failed) the
   *  counts are unknown, not zero, and the hero says so. */
  fleetState: "loading" | "failed" | "ready";
  lede: string[];
  subtitle: string;
  overdue: number;
  /** The four parts as this page measures them (lib/home posture), for the
   *  score ring's "How this score is made" panel. */
  cards: PostureCard[];
  isAdmin: boolean;
  onRefresh: () => void;
  stopControl: EmergencyStopControl;
  updatedAt?: number;
  /** The fleet only monitors: the policies are what to review to enforce. */
  monitorOnly?: boolean;
}) {
  const {
    session,
    posture,
    protectedCount,
    fleetCount,
    fleetState,
    lede,
    subtitle,
    overdue,
    cards,
    isAdmin,
    onRefresh,
    stopControl,
    updatedAt,
    monitorOnly = false,
  } = props;
  const who = firstName(undefined, session.email);
  const phrase = posture
    ? posture.band
    : protectionPhrase(protectedCount, fleetCount);
  const grade = gradePill(posture?.change);
  const win = posture ? quickWinClause(posture) : undefined;
  // The headline can speak once either the score or the fleet is known.
  const known = !!posture || fleetState === "ready";
  const sharePct =
    fleetCount > 0 ? Math.round((protectedCount / fleetCount) * 100) : 0;

  return (
    <section
      aria-label="Overview hero"
      // The emergency stop lives here (button, ⋯ menu, confirm): the
      // banner on every other page links to /#emergency.
      id="emergency"
      className="ovc-hero card relative !mb-0 !rounded-[18px] !p-7"
    >
      {/* Refresh, the freshness stamp and a second way to the switch. */}
      <div className="absolute top-3 right-3 z-[1]">
        <EmergencyStopMenu
          isAdmin={isAdmin}
          control={stopControl}
          onRefresh={onRefresh}
          updatedAt={updatedAt}
        />
      </div>
      <div className="ovc-hero-grid xl:!grid-cols-[168px_minmax(0,1fr)_auto] xl:!gap-8">
        {/* The ring opens "How this score is made": the four parts of 25,
            each a link to where it is raised (O2: shown once, here). */}
        <ScoreBreakdown posture={posture} cards={cards}>
          {posture ? (
            <ScoreGauge score={posture.score} max={posture.max} />
          ) : (
            <PostureGauge
              value={protectedCount}
              total={fleetCount}
              percent={sharePct}
              unknown={fleetState !== "ready"}
            />
          )}
        </ScoreBreakdown>
        <div style={{ minWidth: 0 }}>
          {grade ? (
            <span
              className="inline-flex items-center gap-1.5 rounded-[20px] bg-[var(--selection)] px-2.5 py-[3px] text-xs font-semibold text-[var(--selection-foreground)]"
              data-testid="posture-grade"
            >
              {grade.up ? (
                <TrendingUp size={14} aria-hidden="true" />
              ) : (
                <TrendingDown size={14} aria-hidden="true" />
              )}
              {grade.text}
            </span>
          ) : null}
          {/* The page's h1: the hero headline is the Overview's title. */}
          <h1 className="ovc-headline !mt-1.5 !mb-1.5 !leading-[1.2] !tracking-[-0.025em]">
            {greeting(new Date().getHours())}, {who}.
            {known ? (
              <>
                {" "}
                Your data is{" "}
                <em className="grad-text" style={GRADIENT_TEXT}>
                  {phrase}
                </em>
                .
              </>
            ) : null}
          </h1>
          {!known ? (
            <p className="m-0 text-sm text-foreground-secondary" role="status">
              {fleetState === "loading"
                ? "Checking how many devices are protected…"
                : "Couldn't read how many devices are protected; this page tries again on its own."}
            </p>
          ) : null}
          {lede.length > 0 || win ? (
            <p className="ovc-lede !max-w-[640px] !text-[15px] !leading-relaxed">
              {ledeSentence(lede)}
              {win
                ? `${lede.length > 0 ? " " : ""}${ledeSentence([win])}`
                : null}
            </p>
          ) : null}
          <p className="mt-2 mb-0 text-[12.5px] text-muted-foreground">
            {subtitle} · <UpdatedStamp updatedAt={updatedAt} pollMs={POLL_MS} />
          </p>
          {/* Engaged state with its reason, the result of engaging or
              releasing (amber when held for approval), and the confirm. */}
          <EmergencyStopNotices isAdmin={isAdmin} control={stopControl} />
        </div>
        <div className="ovc-hero-acts xl:min-w-[228px]">
          <Hint text="Opens the policy list; nothing changes until you publish.">
            <Link to="/policies" className={buttonVariants()}>
              <ShieldCheck size={15} aria-hidden="true" />
              {monitorOnly ? "Review policies to enforce" : "Review policies"}
            </Link>
          </Hint>
          {isAdmin && overdue > 0 ? (
            <Hint text="Opens the incident queue filtered to cases past their SLA.">
              <Link
                to="/incidents?overdue=1"
                className={buttonVariants({ intent: "approve" })}
              >
                <ListChecks size={15} aria-hidden="true" />
                Triage {overdue} overdue incident{overdue === 1 ? "" : "s"}
              </Link>
            </Hint>
          ) : null}
          {/* The emergency stop's hero button (owners and admins): opens the
              engage confirm (a reason is required), or releases it. */}
          {isAdmin && stopControl.data ? (
            stopControl.data.disabled ? (
              <Hint text={RELEASE_HINT}>
                <Button
                  type="button"
                  intent="danger"
                  disabled={stopControl.busy}
                  onClick={() => void stopControl.set(false, "")}
                >
                  <Square size={15} aria-hidden="true" />
                  {stopControl.busy ? "Releasing…" : "Release emergency stop"}
                </Button>
              </Hint>
            ) : (
              <Hint text={ENGAGE_HINT}>
                <Button
                  type="button"
                  intent="danger"
                  onClick={stopControl.startEngage}
                >
                  <Square size={15} aria-hidden="true" />
                  Emergency stop
                </Button>
              </Hint>
            )
          ) : null}
        </div>
      </div>
    </section>
  );
}

/**
 * The headline's accent words as gradient text. Set inline because the
 * dark theme's stylesheet rule re-declares the `background` shorthand,
 * which resets `background-clip` to the border box and paints the words as
 * a solid block; the longhands here win over that and keep the clip.
 */
const GRADIENT_TEXT: React.CSSProperties = {
  WebkitBackgroundClip: "text",
  backgroundClip: "text",
  WebkitTextFillColor: "transparent",
  color: "transparent",
};

/**
 * "Updated 12 s ago · polls every 30 s": counts up between polls on a clock
 * of its own, so the tick re-renders this span and nothing else.
 */
function UpdatedStamp({
  updatedAt,
  pollMs,
}: {
  updatedAt: number | undefined;
  pollMs: number;
}) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  return (
    <span className="page-stamp" aria-live="off">
      {updatedLabel(updatedAt, now, pollMs)}
    </span>
  );
}

/**
 * C6: the posture score out of 100 (G2), the ring filled to the score.
 * The formula and the parts are its "How this score is made" panel.
 */
function ScoreGauge({ score, max }: { score: number; max: number }) {
  const R = 72;
  const C = 2 * Math.PI * R;
  const pct = max > 0 ? Math.min(1, Math.max(0, score / max)) : 0;
  return (
    <div
      className="ovc-gauge"
      role="img"
      aria-label={`Security posture ${score} out of ${max}`}
    >
      <svg viewBox="0 0 168 168" aria-hidden="true">
        <circle
          cx="84"
          cy="84"
          r={R}
          fill="none"
          stroke="var(--muted)"
          strokeWidth="12"
        />
        <circle
          cx="84"
          cy="84"
          r={R}
          fill="none"
          stroke="url(#ovc-score-grad)"
          strokeWidth="12"
          strokeLinecap="round"
          strokeDasharray={C}
          strokeDashoffset={C * (1 - pct)}
          transform="rotate(-90 84 84)"
        />
        <defs>
          <linearGradient id="ovc-score-grad" x1="0" x2="1">
            <stop offset="0%" stopColor="var(--hero-a)" />
            <stop offset="100%" stopColor="var(--hero-b)" />
          </linearGradient>
        </defs>
      </svg>
      <div className="ovc-gauge-val">
        <b className="!text-[44px] !tracking-[-0.04em] max-sm:!text-[32px]">
          {score}
        </b>
        <span>posture score</span>
      </div>
    </div>
  );
}

/**
 * C6 fallback ring: the protected share of the live fleet. No invented
 * 0–100 posture score (G2), no grade pill (a week-over-week delta that
 * does not exist). The centre shows the real figures.
 */
function PostureGauge({
  value,
  total,
  percent,
  unknown = false,
}: {
  value: number;
  total: number;
  percent: number;
  /** The fleet counts have not been read (loading or failed). */
  unknown?: boolean;
}) {
  const R = 72;
  const C = 2 * Math.PI * R;
  const off = unknown ? C : C * (1 - Math.min(100, Math.max(0, percent)) / 100);
  return (
    <div
      className="ovc-gauge"
      role="img"
      aria-label={
        unknown
          ? "Devices protected: not known yet"
          : total > 0
            ? `Devices protected: ${value} of ${total} in the fleet`
            : "No devices enrolled yet"
      }
    >
      <svg viewBox="0 0 168 168" aria-hidden="true">
        <circle
          cx="84"
          cy="84"
          r={R}
          fill="none"
          stroke="var(--muted)"
          strokeWidth="12"
        />
        <circle
          cx="84"
          cy="84"
          r={R}
          fill="none"
          stroke="url(#ovc-gauge-grad)"
          strokeWidth="12"
          strokeLinecap="round"
          strokeDasharray={C}
          strokeDashoffset={off}
          transform="rotate(-90 84 84)"
        />
        <defs>
          <linearGradient id="ovc-gauge-grad" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="var(--hero-a)" />
            <stop offset="100%" stopColor="var(--hero-b)" />
          </linearGradient>
        </defs>
      </svg>
      <div className="ovc-gauge-val">
        <b>{!unknown && total > 0 ? `${value}/${total}` : "—"}</b>
        <span>devices protected</span>
      </div>
    </div>
  );
}

/* --- Sensitive activity (C1–C4 through the shared module) --------------- */

function SensitiveActivityCard({
  range,
  onRange,
  chartType,
  onChartType,
  buckets,
  hasChannelSplit,
  series,
  eventsDay,
  now,
  loading,
}: {
  range: SummaryRange;
  onRange: (r: SummaryRange) => void;
  chartType: ActivityChartType;
  onChartType: (t: ActivityChartType) => void;
  buckets: ActivityBucket[];
  /** G1: the server split the trend by channel (and sent the previous
   *  period); false falls back to one teal series. */
  hasChannelSplit: boolean;
  /** The server's per-bucket totals, for the peak in the summary line. */
  series: number[];
  eventsDay: number;
  now: number;
  loading: boolean;
}) {
  const empty = buckets.every((b) => b.total === 0);
  const peak = peakLabel(series, range, new Date(now));
  // RESPONSIVE §5: 280 / 240 / 220 px by width; below 640 the value labels
  // hide, the x labels thin out, and the chart type is a Select beside the
  // range on one row under the title.
  const below640 = useMediaQuery("(max-width: 639.98px)");
  const below1024 = useMediaQuery("(max-width: 1023.98px)");
  const height = below640 ? 220 : below1024 ? 240 : 280;
  const current =
    CHART_TYPES.find((t) => t.value === chartType) ?? CHART_TYPES[0]!;
  // Legend toggles: hidden channels, at least one always drawn (the chart
  // module guards that). Kept across polls; not part of the URL.
  const [hidden, setHidden] = useState<ReadonlySet<ChannelKey>>(
    () => new Set(),
  );
  const toggleChannel = (key: ChannelKey) =>
    setHidden((h) => {
      const next = new Set(h);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  // "↑ 12% vs previous 7 days": only against a previous period the server
  // sent (G1); red when more events, green when fewer.
  // A previous period with no events has no base for a percentage, so
  // nothing is said rather than "↑ 100%".
  const sum = hasChannelSplit
    ? summarize(buckets, range as ActivityRange)
    : undefined;
  const delta = sum && sum.prevTotal > 0 ? sum.delta : null;
  return (
    <div className="card ovc-ac flex flex-col !gap-0 overflow-hidden !p-0">
      <div className="flex flex-wrap items-center gap-4 border-b border-border px-5 pt-[18px] pb-4 max-sm:px-4">
        <div className="min-w-0">
          <h2 className="card-title !m-0 !mb-1 text-[15px] font-semibold">
            Sensitive activity
          </h2>
          <p className="m-0 text-xs text-muted-foreground">
            <strong className="font-semibold text-foreground tabular-nums">
              {eventsDay.toLocaleString()}
            </strong>{" "}
            events · {rangeLabel(range)}
            {peak === "no events" ? null : <> · {peak}</>}
            {delta ? (
              <>
                {" · "}
                <span
                  className="font-semibold"
                  style={{
                    color:
                      delta.percent > 0
                        ? "var(--tone-danger-fg)"
                        : delta.percent < 0
                          ? "var(--tone-success-fg)"
                          : undefined,
                  }}
                >
                  {delta.signedText}
                </span>{" "}
                vs {delta.vsLabel}
              </>
            ) : null}
          </p>
        </div>
        {/* May shrink and wrap: on a phone the range control drops under
            the chart types instead of being clipped by the card. */}
        <div className="ml-auto flex max-w-full min-w-0 flex-wrap items-center justify-end gap-2 max-sm:ml-0 max-sm:w-full max-sm:flex-nowrap max-sm:justify-between">
          {below640 ? (
            <Select
              value={chartType}
              onValueChange={(v) => onChartType(v as typeof chartType)}
            >
              <SelectTrigger
                aria-label="Chart type"
                className="h-[34px] shrink-0 gap-1.5 whitespace-nowrap text-[13px] [&_svg]:size-4"
              >
                <SelectValue>
                  <span className="inline-flex items-center gap-1.5">
                    {current.icon}
                    {current.label}
                  </span>
                </SelectValue>
              </SelectTrigger>
              <SelectContent>
                {CHART_TYPES.map((t) => (
                  <SelectItem key={t.value} value={t.value}>
                    <span className="inline-flex items-center gap-1.5 [&_svg]:size-4">
                      {t.icon}
                      {t.label}
                    </span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          ) : (
            <div role="tablist" aria-label="Chart type" className={SEG}>
              {CHART_TYPES.map((t) => (
                <Hint key={t.value} text={t.hint}>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={chartType === t.value}
                    aria-label={t.label}
                    onClick={() => onChartType(t.value)}
                    className={cn(SEG_ITEM, "px-2 [&_svg]:size-[17px]")}
                  >
                    {t.icon}
                  </button>
                </Hint>
              ))}
            </div>
          )}
          <div
            role="tablist"
            aria-label="Time range"
            className={cn(SEG, "shrink-0")}
          >
            {RANGES.map((r) => (
              <button
                key={r.value}
                type="button"
                role="tab"
                aria-selected={range === r.value}
                onClick={() => onRange(r.value)}
                className={cn(SEG_ITEM, "px-[11px] max-sm:px-2")}
              >
                {r.value === "7d"
                  ? "7 days"
                  : r.value === "24h"
                    ? "24 h"
                    : "30 days"}
              </button>
            ))}
          </div>
        </div>
      </div>
      <div className="flex min-h-0 flex-1 flex-col pt-3.5 pr-5 pb-3 pl-3.5">
        <ActivityChart
          buckets={buckets}
          range={range as ActivityRange}
          type={chartType}
          hasChannelSplit={hasChannelSplit}
          hidden={hidden}
          onToggleChannel={toggleChannel}
          hint="This server sends one total per period, without a split by channel."
          avgLine={
            range === "7d" && s_len(buckets) > 0
              ? Math.round(
                  buckets.reduce((a, b) => a + b.total, 0) /
                    Math.max(1, buckets.length),
                )
              : undefined
          }
          reportHref={`/events?range=${range === "24h" ? "24h" : range === "30d" ? "30d" : "7d"}`}
          loading={loading}
          empty={empty && !loading}
          height={height}
          below640={below640}
        />
      </div>
    </div>
  );
}

/** The mockup's segmented control (.seg.soft): a muted track with a
 *  hairline, the selected option solid teal (DESIGN-SYSTEM §6). */
const SEG =
  "inline-flex gap-0.5 rounded-lg border border-border bg-muted p-[3px]";
const SEG_ITEM =
  "inline-flex h-7 cursor-pointer items-center justify-center gap-1.5 rounded-md border-0 bg-transparent text-[13px] font-medium text-foreground-secondary transition-colors hover:bg-primary/10 aria-selected:bg-gradient-to-b aria-selected:from-primary aria-selected:to-primary-hover aria-selected:font-semibold aria-selected:text-primary-foreground aria-selected:shadow-sm aria-selected:hover:bg-primary dark:aria-selected:from-primary-hover dark:aria-selected:to-primary";

function s_len<T>(a: T[]): number {
  return a.length;
}

/* --- Open incidents, by risk (index-home §4.4 + the old risk bar) ------- */

const BAND_COLORS = {
  critical: "var(--band-critical)",
  high: "var(--band-high)",
  medium: "var(--band-medium)",
  low: "var(--band-low)",
} as const;

const BANDS = [
  ["critical", "Critical"],
  ["high", "High"],
  ["medium", "Medium"],
  ["low", "Low"],
] as const;

/**
 * The open count, overdue and the split by risk band are the server's
 * summary (every open incident, not the first page of the list); the
 * unassigned / yours / oldest figures read the incident list.
 */
function OpenIncidentsCard({
  summary: s,
  stats,
}: {
  summary: RangedSummary;
  stats?: ReturnType<typeof openIncidentStats>;
}) {
  const open = openCount(s);
  const bands = s.risk_bands;
  const banded = BANDS.reduce((n, [key]) => n + (bands[key] ?? 0), 0);
  const total = Math.max(1, banded);
  const seg = (n: number) => `${(n / total) * 100}%`;
  const fig = (v: number | string | null | undefined) =>
    stats === undefined ? "—" : (v ?? "—");
  return (
    <div className="card">
      <div className={SEC_H}>
        <h2 className={CARD_H}>Open incidents</h2>
        <Link to="/incidents" className="ovc-link ml-auto">
          View queue
        </Link>
      </div>
      {open === 0 ? (
        <EmptyState
          title="No open incidents."
          hint="Policies create incidents when they match; check that a bundle is published."
        />
      ) : (
        <>
          <div
            style={{
              display: "flex",
              alignItems: "baseline",
              gap: 10,
              margin: "4px 0 0",
            }}
          >
            <span
              style={{
                fontSize: 40,
                fontWeight: 600,
                letterSpacing: "-0.03em",
                fontVariantNumeric: "tabular-nums",
                lineHeight: 1,
              }}
            >
              {open}
            </span>
            <span className="muted" style={{ fontSize: 13 }}>
              open ·{" "}
              {s.incidents_overdue > 0 ? (
                <b style={{ fontWeight: 600, color: "var(--tone-danger-fg)" }}>
                  {s.incidents_overdue} overdue
                </b>
              ) : (
                "none overdue"
              )}
            </span>
          </div>
          {/* O4 (round 4): the "new" count is the untriaged backlog, not
              what arrived in the window; both are said, each by its name. */}
          <p
            className="m-0 mt-1.5 text-xs text-muted-foreground"
            data-slot="untriaged"
          >
            <Hint text="Open incidents still in New: nobody has picked them up yet.">
              <span tabIndex={0} className="cursor-help">
                <b className="font-semibold text-foreground tabular-nums">
                  {s.incidents_open}
                </b>{" "}
                untriaged
              </span>
            </Hint>
            {` · ${s.incidents_opened} opened ${rangeLabel(s.range)}`}
            {s.incidents_investigating > 0
              ? ` · ${s.incidents_investigating} investigating or waiting`
              : ""}
          </p>
          <div
            role="img"
            aria-label={BANDS.map(
              ([key, label]) => `${label} ${bands[key] ?? 0}`,
            ).join(", ")}
            style={{
              display: "flex",
              height: 10,
              borderRadius: 5,
              overflow: "hidden",
              margin: "16px 0 8px",
              background: "var(--muted)",
              gap: 1,
            }}
          >
            {BANDS.filter(([key]) => (bands[key] ?? 0) > 0).map(
              ([key, label]) => (
                <i
                  key={key}
                  data-band={key}
                  title={`${label}: ${bands[key]}`}
                  style={{
                    width: seg(bands[key] ?? 0),
                    background: BAND_COLORS[key],
                  }}
                />
              ),
            )}
          </div>
          <div>
            {BANDS.map(([key, label]) => {
              const n = bands[key] ?? 0;
              return (
                <div
                  key={key}
                  style={{
                    display: "grid",
                    gridTemplateColumns: "12px 1fr auto",
                    gap: 10,
                    alignItems: "center",
                    padding: "7px 0",
                    borderTop: "1px solid var(--border)",
                    fontSize: 13.5,
                  }}
                >
                  <i
                    style={{
                      width: 10,
                      height: 10,
                      borderRadius: 3,
                      background: BAND_COLORS[key],
                      display: "block",
                    }}
                    aria-hidden="true"
                  />
                  <span>{label}</span>
                  <b
                    style={{
                      fontWeight: 600,
                      fontVariantNumeric: "tabular-nums",
                      color:
                        n > 0 ? "var(--foreground)" : "var(--muted-foreground)",
                    }}
                  >
                    {n}
                  </b>
                </div>
              );
            })}
          </div>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(3, 1fr)",
              gap: 8,
              marginTop: 16,
              paddingTop: 14,
              borderTop: "1px solid var(--border)",
            }}
          >
            <div>
              <div className="muted" style={{ fontSize: 12 }}>
                Unassigned
              </div>
              <b
                style={{
                  fontSize: 18,
                  fontWeight: 600,
                  fontVariantNumeric: "tabular-nums",
                }}
              >
                {fig(stats?.unassigned)}
              </b>
            </div>
            <div>
              <div className="muted" style={{ fontSize: 12 }}>
                Assigned to you
              </div>
              <b
                style={{
                  fontSize: 18,
                  fontWeight: 600,
                  fontVariantNumeric: "tabular-nums",
                }}
              >
                {fig(stats?.assignedToYou)}
              </b>
            </div>
            <div>
              <div className="muted" style={{ fontSize: 12 }}>
                Oldest open
              </div>
              <b
                style={{
                  fontSize: 18,
                  fontWeight: 600,
                  fontVariantNumeric: "tabular-nums",
                }}
              >
                {fig(stats?.oldest)}
              </b>
            </div>
          </div>
          {stats && stats.newest.length > 0 ? (
            <div data-slot="newest-open">
              <div className="mt-[18px] mb-2 text-xs font-semibold text-foreground-secondary">
                Newest
              </div>
              {stats.newest.map((i) => {
                const overdue = isOverdue(i);
                return (
                  <Link
                    key={i.id}
                    to={`/incidents/${encodeURIComponent(i.id)}`}
                    className="group flex items-center gap-2.5 border-t border-border py-[9px] text-inherit no-underline hover:no-underline"
                  >
                    <span
                      aria-hidden="true"
                      className="w-1 self-stretch rounded-sm"
                      style={{ background: BAND_COLORS[bandOf(i.risk_score)] }}
                    />
                    <span className="min-w-0 grow">
                      <b className="block truncate text-[13px] font-[550] group-hover:text-link">
                        {incidentSentence(i)}
                      </b>
                      <span className="block truncate text-xs text-muted-foreground">
                        {displayUser(i.user_ref, userContext(i)).text} ·{" "}
                        {relativeTime(i.first_seen)}
                      </span>
                    </span>
                    <StatusChip
                      tone={
                        overdue
                          ? "danger"
                          : i.status === "investigating"
                            ? "info"
                            : i.status === "waiting"
                              ? "warning"
                              : "neutral"
                      }
                    >
                      {overdue
                        ? "Overdue"
                        : i.status === "waiting"
                          ? "Waiting"
                          : i.status.charAt(0).toUpperCase() +
                            i.status.slice(1)}
                    </StatusChip>
                  </Link>
                );
              })}
            </div>
          ) : null}
        </>
      )}
    </div>
  );
}

/* --- Releases moving now (v2 release model) ---------------------------- */

function ReleasesMovingCard({
  releases,
}: {
  releases: ReturnType<typeof movingNow>;
}) {
  return (
    <section aria-label="Releases moving now" className="card">
      <div className="mb-2 flex items-center justify-between">
        <h2 className="card-title !m-0 text-[15px] font-semibold">
          Releases moving now
        </h2>
        <Link to="/releases" className="text-[13px]">
          All releases
        </Link>
      </div>
      {releases.length === 0 ? (
        <p className="m-0 text-sm text-muted-foreground">
          Nothing is moving to the fleet right now.
        </p>
      ) : (
        <ul className="m-0 flex list-none flex-col gap-1.5 p-0">
          {releases.slice(0, 5).map((r) => (
            <li
              key={`${r.type}:${r.id}`}
              className="flex items-center justify-between gap-3 text-[13px]"
            >
              <span className="truncate">
                {r.title}{" "}
                <span className="text-muted-foreground">
                  · {TYPE_LABEL[r.type]} · {r.ring_name}
                </span>
              </span>
              <span className="shrink-0 text-muted-foreground">
                {STATUS_LABEL[r.status]}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/* --- Needs your attention (index-home §4.5: every needsYou row kept) ---- */

function NeedsAttentionCard({ needs }: { needs: ReturnType<typeof needsYou> }) {
  return (
    <div className="card" id="needs-you">
      <div className={SEC_H}>
        <h2 className={CARD_H}>Needs your attention</h2>
        <span className="ml-auto text-xs text-muted-foreground">
          {needs.length === 0
            ? "nothing waiting on a decision"
            : `${needs.length} ${pluralize(needs.length, "item")} · worst first`}
        </span>
      </div>
      {needs.length === 0 ? (
        <EmptyState title="Nothing is waiting on you." />
      ) : (
        needs.map((n, i) => (
          <Link
            key={n.key}
            to={n.href}
            className={cn(
              "group grid grid-cols-[10px_minmax(0,1fr)_auto] items-center gap-3 py-3.5 text-inherit no-underline hover:no-underline focus-visible:rounded-md focus-visible:outline-2 focus-visible:outline-ring",
              i > 0 && "border-t border-border",
              i === 0 && "pt-1",
            )}
          >
            <span
              aria-hidden="true"
              className="size-2 justify-self-center rounded-full"
              style={{ background: NEED_DOT[n.tone] }}
            />
            <span className="min-w-0">
              <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <strong className="text-sm font-semibold group-hover:text-link">
                  {n.title}
                </strong>
                {/* The row's state in words ("Overdue", "Failing", "Held"…),
                    not a colour alone. */}
                <StatusChip tone={statusToneOf(n.tone)}>{n.label}</StatusChip>
              </span>
              <span className="mt-0.5 block text-[12.5px] text-muted-foreground">
                {n.sub}
              </span>
            </span>
            <span className="text-[13px] font-medium whitespace-nowrap text-link">
              {n.action}
            </span>
          </Link>
        ))
      )}
    </div>
  );
}

/** The attention row's dot, by how urgent the row is. */
const NEED_DOT: Record<ReturnType<typeof needsYou>[number]["tone"], string> = {
  critical: "var(--tone-danger-dot)",
  serious: "var(--band-high)",
  warning: "var(--tone-warning-dot)",
  info: "var(--primary)",
};

/** A card's heading row (the mockup's .sec-h) and its 15 px title. */
const SEC_H = "mb-3.5 flex items-baseline gap-3";
const CARD_H = "card-title !m-0 text-[15px] font-semibold tracking-[-0.01em]";

/* --- Patch posture (index-home §4.8; hidden without Patcher) ----------- */

function PatchPosture({
  compliance,
  needed,
  loading,
  error,
  onRetry,
}: {
  compliance?: PatchCompliance;
  needed?: PatchNeeded;
  loading: boolean;
  error?: string;
  onRetry: () => void;
}) {
  if (loading)
    return (
      <div className="card">
        <div className={SEC_H}>
          <h2 className={CARD_H}>Patch posture</h2>
        </div>
        <BlockSkeleton rows={3} />
      </div>
    );
  if (error && !compliance)
    return (
      <div className="card">
        <div className={SEC_H}>
          <h2 className={CARD_H}>Patch posture</h2>
        </div>
        <ErrorState what="patch compliance" hint={error} onRetry={onRetry} />
      </div>
    );
  if (!compliance) return null;
  // With no approved package there is nothing to be fully patched against:
  // every device is vacuously "compliant", so no percentage is given --
  // the same "No catalogue yet" the Patch compliance tile and /patches say.
  const noCatalogue = compliance.approved_packages === 0;
  const percent = noCatalogue ? null : compliance.percent;
  // The top packages come from the needed list: the most severe missing
  // fixes first, with their KB id when the server carries one, and how many
  // live devices are missing each.
  // The missing ones only (O3): a package some live device still needs,
  // most severe first, then the most devices.
  const missingOn = (id: string) =>
    (needed?.needed ?? []).filter((e) =>
      e.packages.some((p) => p.package_id === id),
    ).length;
  const SEV_RANK: Record<string, number> = {
    critical: 0,
    important: 1,
    high: 1,
    moderate: 2,
    medium: 2,
    low: 3,
  };
  const missingPackages = new Map<string, PatchNeededPackage>();
  for (const e of needed?.needed ?? [])
    for (const p of e.packages) missingPackages.set(p.package_id, p);
  const topPackages = [...missingPackages.values()]
    .sort(
      (a, b) =>
        (SEV_RANK[a.severity.toLowerCase()] ?? 4) -
          (SEV_RANK[b.severity.toLowerCase()] ?? 4) ||
        missingOn(b.package_id) - missingOn(a.package_id),
    )
    .slice(0, 2);
  return (
    <div className="card">
      <div className={SEC_H}>
        <h2 className={CARD_H}>Patch posture</h2>
        <Link to="/patches" className="ovc-link ml-auto">
          Patches
        </Link>
      </div>
      {compliance.total === 0 ? (
        <EmptyState title="No patch inventory yet." />
      ) : (
        <>
          <div className="mb-2.5 flex items-center gap-4">
            <span
              role="img"
              aria-label={
                noCatalogue
                  ? `Patch compliance: ${complianceKpi(compliance).note}`
                  : `Patch compliance ${percent ?? 0} percent`
              }
              className="grid size-16 flex-none place-items-center rounded-full"
              style={{
                background: `conic-gradient(var(--tone-success-dot) ${(percent ?? 0) * 3.6}deg, var(--muted) 0deg)`,
              }}
            >
              <span className="grid size-[50px] place-items-center rounded-full bg-card text-[15px] font-semibold tabular-nums">
                {noCatalogue
                  ? complianceKpi(compliance).value
                  : `${percent ?? 0}%`}
              </span>
            </span>
            <div>
              <b className="text-sm font-semibold">
                {noCatalogue
                  ? complianceKpi(compliance).note
                  : `${compliance.compliant} of ${compliance.total} fully patched`}
              </b>
              <div className="text-xs text-muted-foreground">
                {noCatalogue ? (
                  complianceDetail(compliance)
                ) : (
                  <>
                    {compliance.missing > 0
                      ? `${compliance.missing} missing`
                      : "none missing"}
                    {compliance.kev_outstanding > 0
                      ? `, ${compliance.kev_outstanding} known to be exploited`
                      : ""}
                  </>
                )}
              </div>
            </div>
          </div>
          {topPackages.map((p) => {
            const on = needed ? missingOn(p.package_id) : undefined;
            return (
              <div
                key={p.package_id}
                className="grid grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-3 border-t border-border py-3 text-sm"
              >
                <StatusChip
                  tone={p.severity === "critical" ? "danger" : "warning"}
                  variant="tint"
                  dot={false}
                >
                  {severityLabel(p.severity)}
                </StatusChip>
                <span className="min-w-0 truncate">
                  <b className="font-medium">{p.title}</b>{" "}
                  {p.kb ? (
                    <span className="mono text-xs text-muted-foreground">
                      {p.kb}
                    </span>
                  ) : null}
                </span>
                {on !== undefined && on > 0 ? (
                  <span className="text-xs whitespace-nowrap text-muted-foreground">
                    {on} {pluralize(on, "device")}
                  </span>
                ) : (
                  <span />
                )}
              </div>
            );
          })}
        </>
      )}
    </div>
  );
}

/* --- What the fleet can block (index-home §4.9; GA7 → one fleet bar) --- */

function WhatFleetCanBlock({
  capability,
  loading,
  error,
}: {
  capability?: EnforcementCapability;
  loading: boolean;
  error?: string;
}) {
  if (loading)
    return (
      <div className="card">
        <div className={SEC_H}>
          <h2 className={CARD_H}>What your fleet can block</h2>
        </div>
        <BlockSkeleton rows={2} />
      </div>
    );
  if (error && !capability)
    return (
      <div className="card">
        <div className={SEC_H}>
          <h2 className={CARD_H}>What your fleet can block</h2>
        </div>
        <EmptyState title="Couldn't load the capability counts." />
      </div>
    );
  if (!capability) return null;
  // Blocking and silent are both counts of devices set to Enforce (store
  // EnforcementState); a device in Monitor only records whatever its OS can
  // do, and one set to Enforce that has not reported its driver yet is
  // neither.
  const enforce = capability.in_enforce;
  const blocking = capability.blocking;
  const silent = capability.silent;
  const unknown = Math.max(0, enforce - blocking - silent);
  const monitoring = capability.monitoring;
  const pct = (n: number) => (enforce > 0 ? (n / enforce) * 100 : 0);
  const monitorLine =
    monitoring > 0
      ? `${monitoring} ${pluralize(monitoring, "device")} ${monitoring === 1 ? "is" : "are"} in Monitor mode and only record.`
      : "";
  return (
    <div className="card">
      <div className={SEC_H}>
        <h2 className={CARD_H}>What your fleet can block</h2>
      </div>
      {enforce === 0 ? (
        <EmptyState
          title={
            monitoring > 0
              ? "No device is set to Enforce, so nothing is blocked."
              : "No device has checked in yet."
          }
          hint={
            monitoring > 0
              ? `${monitorLine} Set devices to Enforce to see which of them can block.`
              : "Devices report whether their operating system can block once they enrol."
          }
        />
      ) : (
        <>
          {/* The mockup's per-OS rows (.os-row), as one fleet row until the
              server splits the counts by operating system. */}
          <div className="grid grid-cols-[18px_minmax(0,auto)_minmax(0,1fr)] items-center gap-3 py-2 text-sm">
            <Laptop
              size={18}
              aria-hidden="true"
              className="text-muted-foreground"
            />
            <span className="whitespace-nowrap">
              Set to Enforce{" "}
              <span className="text-xs text-muted-foreground tabular-nums">
                {enforce}
              </span>
            </span>
            <div
              role="img"
              aria-label={`${blocking} of ${enforce} devices set to Enforce can block; ${silent} only record${unknown > 0 ? `; ${unknown} not reported yet` : ""}`}
              className="flex h-1.5 overflow-hidden rounded-[3px] bg-muted"
            >
              <i
                className="block h-full"
                style={{
                  width: `${pct(blocking)}%`,
                  background: "var(--tone-success-dot)",
                }}
              />
              <i
                className="block h-full"
                style={{ width: `${pct(silent)}%`, background: "var(--input)" }}
              />
            </div>
          </div>
          <div className="mt-2.5 flex flex-wrap gap-3.5 text-xs text-foreground-secondary">
            <span className="flex items-center gap-1.5">
              <i
                className="inline-block size-2.5 rounded-[3px]"
                style={{ background: "var(--tone-success-dot)" }}
                aria-hidden="true"
              />
              Can block
            </span>
            <span className="flex items-center gap-1.5">
              <i
                className="inline-block size-2.5 rounded-[3px]"
                style={{ background: "var(--input)" }}
                aria-hidden="true"
              />
              Records only · needs signed driver
            </span>
            {unknown > 0 ? (
              <span className="flex items-center gap-1.5">
                <i
                  className="inline-block size-2.5 rounded-[3px] bg-muted"
                  aria-hidden="true"
                />
                Not reported yet
              </span>
            ) : null}
          </div>
          <p className="muted" style={{ fontSize: 12, margin: "10px 0 0" }}>
            The per-OS split arrives with the next server update; today the
            fleet total is what the server reports.
            {monitorLine ? ` ${monitorLine}` : ""}
          </p>
        </>
      )}
    </div>
  );
}

/* --- People with the most risk (index-home §4.6, G4) -------------------- */

/**
 * The top people by the server's score (the sum of their incidents' risk in
 * the range, false positives left out: `data.formula`, the header tooltip).
 * Names are exactly what the server sends under the caller's pseudonym view
 * (displayUser): a pseudonym stays a pseudonym. Each row opens that
 * person's incidents in the queue, never a profile.
 */
function PeopleWithMostRisk({
  data,
  range,
  loading,
  error,
  onRetry,
}: {
  /** null: the server refused this role. */
  data: PeopleRisk | null | undefined;
  range: SummaryRange;
  loading: boolean;
  error?: string;
  onRetry: () => void;
}) {
  const head = (hint?: string, formula?: string) => (
    <div className={cn(SEC_H, "justify-between")}>
      <div className="flex min-w-0 items-baseline gap-2">
        <h2 className={CARD_H}>People with the most risk</h2>
        <Link
          to="/adaptive"
          className="shrink-0 text-xs font-normal text-link hover:underline"
        >
          Adaptive watchlist
        </Link>
      </div>
      {hint ? (
        formula ? (
          <Hint text={formula}>
            <span className="text-xs text-muted-foreground" tabIndex={0}>
              {hint}
            </span>
          </Hint>
        ) : (
          <span className="text-xs text-muted-foreground">{hint}</span>
        )
      ) : null}
    </div>
  );
  if (loading)
    return (
      <div className="card">
        {head()}
        <BlockSkeleton rows={5} />
      </div>
    );
  if (data === null)
    return (
      <div className="card">
        {head()}
        <EmptyState title="Your role can't see people with the most risk." />
      </div>
    );
  if (!data)
    return (
      <div className="card">
        {head()}
        <ErrorState
          what="people with the most risk"
          hint={error}
          onRetry={onRetry}
        />
      </div>
    );
  const max = Math.max(1, ...data.people.map((p) => p.score));
  return (
    <div className="card">
      {head(
        data.pseudonymous ? "pseudonyms on" : "pseudonyms off",
        data.formula,
      )}
      {data.people.length === 0 ? (
        <EmptyState
          title="No one has an incident in this period."
          hint={`Nobody's incidents ${rangeLabel(range)} add up to a score.`}
        />
      ) : (
        <ul className="m-0 grid list-none p-0">
          {data.people.map((p) => {
            const who = displayUser(p.user_ref, {
              pseudonymous: !!p.user_pseudonymous,
              max: 32,
            });
            const share = p.score / max;
            return (
              <li key={p.user_ref}>
                <Link
                  to={personHref(p.user_ref)}
                  title={`${who.title}: score ${p.score} from ${p.incidents} ${pluralize(p.incidents, "incident")} — open them in Incidents`}
                  className="grid grid-cols-[28px_minmax(0,1fr)_120px_44px] items-center gap-3 py-2 text-[13.5px] text-inherit no-underline hover:no-underline [&:hover_.ppl-name]:text-primary max-sm:grid-cols-[28px_minmax(0,1fr)_64px_36px]"
                >
                  <span
                    className="grid size-7 place-items-center rounded-full bg-tone-info-bg text-[11px] font-semibold text-tone-info-fg"
                    aria-hidden="true"
                  >
                    {personInitials(who.text)}
                  </span>
                  <span className="min-w-0">
                    <b className="ppl-name block truncate font-semibold text-foreground">
                      {who.text}
                    </b>
                    <span className="block truncate text-xs text-muted-foreground">
                      {p.dept ? `${p.dept} · ` : ""}
                      {p.incidents} {pluralize(p.incidents, "incident")} ·{" "}
                      {p.events} {pluralize(p.events, "event")}
                      {p.repeat_offender
                        ? " · repeat incidents (to review)"
                        : ""}
                    </span>
                  </span>
                  <span
                    className="block h-2 overflow-hidden rounded bg-muted"
                    aria-hidden="true"
                  >
                    <i
                      className="block h-full rounded"
                      style={{
                        width: `${Math.round(share * 100)}%`,
                        background:
                          share > 0.5
                            ? "var(--band-high)"
                            : "var(--band-medium)",
                      }}
                    />
                  </span>
                  <span className="text-right font-semibold tabular-nums">
                    {p.score}
                  </span>
                </Link>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

/* --- What each OS can block (index-home §4.9, GA7) ---------------------- */

function OsBrand({ os }: { os: string }) {
  const k = os.toLowerCase();
  if (k === "windows")
    return <OsWindows size={18} style={{ color: "var(--tile-windows-bg)" }} />;
  if (k === "darwin" || k === "macos") return <OsApple size={18} />;
  if (k === "linux")
    return <OsLinux size={18} style={{ color: "var(--tile-linux-bg)" }} />;
  return (
    <Laptop size={18} aria-hidden="true" className="text-muted-foreground" />
  );
}

/**
 * Per operating system: the enrolled devices, and the share that can stop
 * an operation (a reported blocking hook, or an OS that blocks without one)
 * against the share that only records. The reason, where there is one, is
 * the row's tooltip.
 */
function WhatEachOSCanBlock({ rows }: { rows: OsCapability[] }) {
  return (
    <div className="card">
      <div className={SEC_H}>
        <h2 className={CARD_H}>What each OS can block</h2>
      </div>
      {rows.length === 0 ? (
        <EmptyState
          title="No device is enrolled yet."
          hint="Each device reports what its operating system can block once it enrols."
        />
      ) : (
        <>
          {rows.map((r) => {
            const pct = r.devices > 0 ? (r.can_block / r.devices) * 100 : 0;
            const label = `${osName(r.os)}: ${r.can_block} of ${r.devices} ${pluralize(r.devices, "device")} can block; ${r.records_only} only record`;
            const row = (
              <div
                className="grid grid-cols-[22px_90px_minmax(0,1fr)] items-center gap-2.5 py-2 text-[13.5px]"
                tabIndex={r.reason ? 0 : undefined}
                data-os={r.os}
              >
                <OsBrand os={r.os} />
                <span className="whitespace-nowrap">
                  {osName(r.os)}{" "}
                  <span className="text-xs text-muted-foreground tabular-nums">
                    {r.devices}
                  </span>
                </span>
                <div
                  role="img"
                  aria-label={label}
                  className="flex h-2 overflow-hidden rounded bg-muted"
                >
                  <i
                    className="block h-full"
                    style={{
                      width: `${pct}%`,
                      background: "var(--tone-success-dot)",
                    }}
                  />
                  <i
                    className="block h-full"
                    style={{
                      width: `${100 - pct}%`,
                      background: "var(--input)",
                    }}
                  />
                </div>
              </div>
            );
            return r.reason ? (
              <Hint key={r.os} text={r.reason}>
                {row}
              </Hint>
            ) : (
              <div key={r.os}>{row}</div>
            );
          })}
          <div className="mt-2.5 flex flex-wrap gap-3.5 text-xs text-foreground-secondary">
            <span className="flex items-center gap-1.5">
              <i
                className="inline-block size-2.5 rounded-[3px]"
                style={{ background: "var(--tone-success-dot)" }}
                aria-hidden="true"
              />
              Can block
            </span>
            <span className="flex items-center gap-1.5">
              <i
                className="inline-block size-2.5 rounded-[3px]"
                style={{ background: "var(--input)" }}
                aria-hidden="true"
              />
              Records only · needs signed driver
            </span>
          </div>
        </>
      )}
    </div>
  );
}

/* --- How this score is made (the score ring's panel) ------------------- */

export interface BreakdownRow {
  key: PostureCard["id"];
  label: string;
  /** The part's points of its max, when the server scored it. */
  points?: number;
  max?: number;
  value: string;
  sub: string;
  /** 0..100 for the meter; undefined when nothing is measured. */
  percent?: number;
  href: string;
  /** The meter's colour: the page's own tone for the part where it has one
   *  (Monitor and an empty catalogue are "nothing to measure", not red). */
  tone: PostureCard["tone"];
  /** How the part is counted, in one sentence: a fixed definition that
   *  adds to the sub-line (the current state) rather than repeating it. */
  hint?: string;
}

/**
 * How each part of the score is counted. The sub-line under each part says
 * where it stands now (or, without a figure, the server's reason); this
 * says how it is worked out, so the two lines never repeat each other.
 */
export const PART_HOW: Record<PostureCard["id"], string> = {
  devices:
    "Counts devices checking in, on a live policy and set to Enforce on an OS that can block, out of every enrolled device; offline devices count against it and uninstalled ones are left out.",
  policies:
    "Counts switched-on policies set to Enforce, scaled by the share of devices checking in that are set to Enforce mode, because a policy blocks nothing on a device in Monitor.",
  sla: "Counts open incidents not yet past their SLA, out of every open incident; with nothing open the part is full.",
  patches:
    "Counts devices with every approved patch, out of the devices Patcher manages; a device that has not confirmed its patches counts as not patched.",
};

/** Lower-case words only, to compare two sentences for the same meaning. */
function wordsOf(s: string): string {
  return s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim();
}

/** True when the second line would only say the first again. */
export function repeats(sub: string, hint: string): boolean {
  const a = wordsOf(sub);
  const b = wordsOf(hint);
  return b === "" || (a !== "" && (a.includes(b) || b.includes(a)));
}

/**
 * The four parts of the score, once (O2, round 4): the server's points when
 * GET /posture answered, with the figure and caption the page measures for
 * each (lib/home posture); in the server's order, or the page's when the
 * score could not be read. Every row links to where the part is raised.
 */
export function breakdownRows(
  posture: Posture | undefined,
  cards: readonly PostureCard[],
): BreakdownRow[] {
  const order: PostureCard["id"][] = posture
    ? posture.factors.map((f) => f.key)
    : cards.map((c) => c.id);
  return order.map((key) => {
    const card = cards.find((c) => c.id === key);
    const f = posture?.factors.find((x) => x.key === key);
    const percent = f ? (f.percent ?? undefined) : card?.percent;
    return {
      key,
      label: card?.label ?? f?.label ?? key,
      points: f?.points,
      max: f?.max,
      value:
        card?.value ?? (percent !== undefined ? `${percent}%` : "Not measured"),
      sub: card?.sub ?? f?.detail ?? "",
      percent,
      href: card?.href ?? factorHref(key, f?.measured ?? false),
      tone:
        card?.tone ??
        (percent === undefined
          ? "neutral"
          : percent >= 90
            ? "good"
            : percent >= 60
              ? "warning"
              : "critical"),
      hint: PART_HOW[key],
    };
  });
}

/** The score ring as the trigger of its "How this score is made" panel:
 *  a real button, so it opens from the keyboard, and Esc closes it. */
function ScoreBreakdown({
  posture,
  cards,
  children,
}: {
  posture?: Posture;
  cards: readonly PostureCard[];
  children: React.ReactNode;
}) {
  const rows = breakdownRows(posture, cards);
  if (rows.length === 0) return <>{children}</>;
  return (
    <Popover>
      <Hint text="Opens the four parts of 25 points the score is made of, with where to raise each one.">
        <PopoverTrigger asChild>
          <button
            type="button"
            className="group flex cursor-pointer flex-col items-center gap-1.5 rounded-2xl border-0 bg-transparent p-0 text-inherit focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-ring"
          >
            {children}
            <span className="text-xs font-medium text-link group-hover:underline">
              How this score is made
            </span>
          </button>
        </PopoverTrigger>
      </Hint>
      <PopoverContent
        align="start"
        className="w-[380px] max-w-[calc(100vw-32px)] p-0"
        aria-label="How this score is made"
      >
        <div className="border-b border-border px-4 pt-3.5 pb-3">
          <h2 className="m-0 text-sm font-semibold">How this score is made</h2>
          <p className="m-0 mt-1 text-xs text-muted-foreground">
            {posture
              ? `${posture.formula} Now ${posture.score} of ${posture.max}.`
              : "The score could not be read, so the ring shows the protected share of the fleet; these are the four parts as this page measures them."}
          </p>
        </div>
        <ul className="m-0 list-none p-0" data-slot="score-parts">
          {rows.map((r) => (
            <li key={r.key} className="border-t border-border first:border-t-0">
              <Link
                to={r.href}
                data-tone={r.tone}
                className="posture-part group flex flex-col gap-1 px-4 py-2.5 text-inherit no-underline hover:bg-muted/50 hover:no-underline focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-ring"
              >
                <span className="flex items-center gap-1.5 text-[13px] font-medium [&_svg]:size-[15px] [&_svg]:text-muted-foreground">
                  {POSTURE_ICON[r.key]}
                  <span className="group-hover:text-link">{r.label}</span>
                  <span className="ml-auto tabular-nums text-foreground-secondary">
                    {r.points !== undefined
                      ? `${r.points} / ${r.max}`
                      : r.value}
                  </span>
                </span>
                {r.percent !== undefined ? (
                  <span
                    className="posture-meter"
                    role="img"
                    aria-label={`${r.label}: ${r.percent}%`}
                  >
                    <span style={{ width: `${r.percent}%` }} />
                  </span>
                ) : null}
                <span className="text-xs text-muted-foreground">
                  {r.points !== undefined ? `${r.value} · ` : ""}
                  {r.sub}
                </span>
                {r.hint && !repeats(r.sub, r.hint) ? (
                  <span className="text-[11.5px] leading-snug text-muted-foreground/90">
                    {r.hint}
                  </span>
                ) : null}
              </Link>
            </li>
          ))}
        </ul>
      </PopoverContent>
    </Popover>
  );
}

/** Each posture cell's neutral icon (the strip's .lbl icon). */
const POSTURE_ICON: Record<PostureCard["id"], React.ReactNode> = {
  devices: <ShieldCheck aria-hidden="true" />,
  policies: <FileCheck2 aria-hidden="true" />,
  patches: <PackageCheck aria-hidden="true" />,
  sla: <Timer aria-hidden="true" />,
};

/* --- The KPI strip under the hero (index-home .strip) ----------------- */

interface StripCell {
  key: string;
  icon: React.ReactNode;
  label: string;
  value: React.ReactNode;
  /** The small grey unit after the number ("/ 14", "pending"). */
  unit?: string;
  foot: React.ReactNode;
  /** A sparkline, only where the server gives a real series. */
  spark?: number[];
  to: string;
  hint?: string;
}

/**
 * The mockup's four KPI cells, from what the console has: sensitive events
 * over the chart's window (with its series), devices protected of the
 * fleet, mean time to resolve (not measured by the server yet, so an
 * honest "—"), and pending exception requests with the decisions of the
 * last 7 days.
 */
function PipelineTiles({ pipeline }: { pipeline: Home["pipeline"] }) {
  if (!pipeline) return null;
  const cells = [
    {
      label: "Datasets missing at publish",
      value: String(pipeline.dataset_dropped),
      title:
        "Names a current policy still uses that the newest bundle's catalog does not have. That condition cannot match.",
      href: "/datasets",
    },
    {
      label: "Shim timeouts",
      value: String(pipeline.verdict_timeouts),
      title:
        "Times a device allowed an operation because the kernel wait expired. This is not the decision-budget fail-closed setting.",
      href: "/devices",
    },
    // Only a server new enough to report it; an older server omits the field.
    ...(pipeline.verdict_overloads !== undefined
      ? [
          {
            label: "Engine overloads",
            value: String(pipeline.verdict_overloads),
            title:
              "Times a device's decision engine was already saturated and let an operation through without deciding it. A rising figure is the fleet failing open under load.",
            href: "/devices",
          },
        ]
      : []),
    {
      label: "Events waiting on devices",
      value:
        pipeline.spooling_devices === 0
          ? "0"
          : `${pipeline.spool_depth} on ${pipeline.spooling_devices}`,
      title:
        "Events the agents still hold because they have not been accepted yet. A waiting event has not been discarded.",
      href: "/events",
    },
    {
      label: "Ingest this hour",
      value: pipeline.ingest_saturated ? "Over cap" : "Under cap",
      title: pipeline.ingest_saturated
        ? "A batch was refused this hour and kept on the devices. It retries when the workspace is back under its cap."
        : "No batch has been refused this hour.",
      href: "/events",
    },
  ];
  return (
    <section
      aria-label="Pipeline health"
      className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4"
    >
      {cells.map((c) => (
        <Link
          key={c.label}
          to={c.href}
          title={c.title}
          className="rounded-xl border border-border bg-card px-4 py-3 text-sm text-inherit no-underline hover:bg-muted/40"
        >
          <div className="text-muted-foreground">{c.label}</div>
          <div className="mt-1 font-medium text-foreground">{c.value}</div>
        </Link>
      ))}
    </section>
  );
}

function AuditChainTile({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const stats = useAsync(() => auditP8Api.stats(), [], { onUnauthenticated });
  const chain = stats.data?.last_verification;
  let line = "No chain check has been recorded yet.";
  if (stats.error) line = "The chain status could not be loaded.";
  else if (chain && !chain.verified)
    line = "The hash chain did not verify on the last check.";
  else if (chain?.verified)
    line = `Hash chain verified at ${new Date(chain.verified_at).toLocaleString()}.`;
  return (
    <section
      aria-label="Audit chain"
      className="rounded-xl border border-border bg-card px-4 py-3 text-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="font-medium text-foreground">Audit chain</div>
          <p className="text-muted-foreground">{line}</p>
        </div>
        <Link to="/audit" className="font-medium underline">
          Open audit log
        </Link>
      </div>
    </section>
  );
}

export function kpiStripCells(f: {
  summary: RangedSummary;
  protectedCount: number;
  fleetCount: number;
  /** Whether GET /home (the protected and fleet figures) has loaded:
   *  until it is "ready" the cell shows "—", never a made-up "0 / 0". */
  fleetState?: "ready" | "loading" | "failed";
  reporting: number;
  enrolled: number;
  pending?: number;
  decided?: readonly { decided_at?: string | null; status?: string }[];
  now: number;
  /** G2/GA5: the posture response, for the devices-protected and
   *  pending-requests daily series. */
  posture?: Posture;
}): StripCell[] {
  const s = f.summary;
  // O10: "vs previous period" for every window the server compares (it
  // sends the window just before this one for 24 h, 7 d and 30 d).
  const before =
    s.range === "24h"
      ? "previous 24 h"
      : s.range === "30d"
        ? "previous 30 days"
        : "previous 7 days";
  const vs = `vs ${before}`;
  const eventsDelta = deltaChip(s.events_day, s.events_prev, {
    kind: "percent",
    upIsBad: true,
  });
  const mttr = s.mttr_hours ?? null;
  const mttrDelta = deltaChip(mttr, s.mttr_hours_prev, {
    kind: "hours",
    upIsBad: true,
  });
  // A line along zero says nothing a "0 / 14" does not; drawn once it moves.
  const protectedPts = sparkPoints(
    f.posture?.history.map((d) => d.devices_protected),
  );
  const protectedSpark = protectedPts?.some((v) => v > 0)
    ? protectedPts
    : undefined;
  const pendingSpark = sparkPoints(f.posture?.requests_pending_series);
  const silent = Math.max(0, f.enrolled - f.reporting);
  // Decisions (approved or denied) per day over the last 7 days, oldest
  // first: the spark when the server sends no pending series.
  const perDay = f.decided
    ? Array.from({ length: 7 }, (_, i) => {
        const end = f.now - (6 - i) * 86_400_000;
        return f.decided!.filter((a) => {
          const t = a.decided_at ? new Date(a.decided_at).getTime() : NaN;
          return isDecision(a.status) && t <= end && t > end - 86_400_000;
        }).length;
      })
    : undefined;
  // The same figure the Requests band shows: approved + denied since Monday
  // (lib/decidedWeek), never withdrawn or expired requests.
  const decidedWeek = f.decided
    ? decidedThisWeek(f.decided, new Date(f.now)).length
    : undefined;
  const fleetReady = (f.fleetState ?? "ready") === "ready";
  return [
    {
      key: "events",
      icon: <Activity aria-hidden="true" />,
      label: "Sensitive events",
      value: s.events_day.toLocaleString(),
      foot: eventsDelta ? (
        <>
          <DeltaChip {...eventsDelta} /> {vs}
        </>
      ) : s.events_prev === 0 ? (
        // No base for a percentage: the previous period's figure in words.
        `${rangeLabel(s.range)} · none in the ${before}`
      ) : (
        rangeLabel(s.range)
      ),
      hint:
        eventsDelta || s.events_prev === 0
          ? `Sensitive events ${rangeLabel(s.range)} against the same length of time just before it.`
          : undefined,
      spark:
        s.events_series.length > 1 && s.events_series.some((v) => v > 0)
          ? s.events_series
          : undefined,
      // The cell counts the chosen window, so it opens Events on the same
      // one, as the chart's "View report" does.
      to: `/events?range=${s.range === "7d" ? "7d" : s.range === "30d" ? "30d" : "24h"}`,
    },
    {
      key: "protected",
      icon: <ShieldCheck aria-hidden="true" />,
      label: "Devices protected",
      ...(fleetReady
        ? {
            value: f.protectedCount.toLocaleString(),
            unit: ` / ${f.fleetCount.toLocaleString()}`,
          }
        : f.fleetState === "failed"
          ? {
              value: "—",
              hint: "The fleet figures did not load; Devices lists every device.",
            }
          : { value: "—" }),
      foot: `${f.reporting} reporting today · ${silent} silent`,
      // GA5: devices protected at each day's stored posture snapshot, today
      // live; drawn once two days are known.
      spark: protectedSpark,
      to: "/devices",
    },
    {
      key: "mttr",
      icon: <Timer aria-hidden="true" />,
      label: "Mean time to resolve",
      ...(mttr === null
        ? {
            value: "—",
            foot: `nothing resolved ${rangeLabel(s.range)}`,
          }
        : {
            value: hoursLabel(mttr).value,
            unit: hoursLabel(mttr).unit,
            foot: mttrDelta ? (
              <>
                <DeltaChip {...mttrDelta} /> {vs}
              </>
            ) : (
              `${s.incidents_resolved ?? 0} resolved ${rangeLabel(s.range)}` +
              // The server compared, and nothing was resolved before.
              (s.mttr_hours_prev === null ? ` · none in the ${before}` : "")
            ),
          }),
      hint: `The median time from an incident's first event to its resolution, over the incidents resolved ${rangeLabel(s.range)}.`,
      spark: sparkPoints(s.mttr_series),
      to: "/incidents",
    },
    {
      key: "exceptions",
      icon: <UserSearch aria-hidden="true" />,
      label: "Exception requests",
      value: f.pending === undefined ? "—" : f.pending.toLocaleString(),
      unit: f.pending === undefined ? undefined : " pending",
      foot:
        decidedWeek === undefined ? "—" : `${decidedWeek} decided this week`,
      // GA5: requests waiting at each of the last 7 days (the server's
      // count, for the roles that read the queue); otherwise decisions per day.
      spark: pendingSpark ?? (perDay?.some((v) => v > 0) ? perDay : undefined),
      to: "/requests",
    },
  ];
}

function KpiStrip({ cells }: { cells: StripCell[] }) {
  return (
    <div
      role="group"
      aria-label="Key figures"
      className="mt-5 grid grid-cols-1 gap-px overflow-hidden rounded-lg border border-border bg-border shadow-sm sm:grid-cols-2 xl:grid-cols-4"
    >
      {cells.map((c) => {
        const foot = (
          <span
            className="min-w-0 line-clamp-2 leading-[1.3]"
            tabIndex={c.hint ? 0 : undefined}
          >
            {c.foot}
          </span>
        );
        return (
          <Link
            key={c.key}
            to={c.to}
            data-kpi={c.key}
            className="flex min-w-0 flex-col gap-1.5 bg-card px-5 py-[18px] text-inherit no-underline transition-colors hover:bg-[color-mix(in_srgb,var(--muted)_45%,var(--card))] hover:no-underline"
          >
            <span className="flex items-center gap-1.5 text-[13px] leading-[19.5px] font-medium text-foreground-secondary [&_svg]:size-[15px] [&_svg]:text-muted-foreground">
              {c.icon}
              {c.label}
            </span>
            <span className="text-[30px] leading-[1.1] font-semibold tracking-[-0.03em] text-foreground tabular-nums">
              {c.value}
              {c.unit ? (
                <small className="text-sm font-medium tracking-normal text-muted-foreground">
                  {c.unit}
                </small>
              ) : null}
            </span>
            <span className="flex min-h-7 items-center justify-between gap-2 text-xs text-muted-foreground">
              {c.hint ? <Hint text={c.hint}>{foot}</Hint> : foot}
              {c.spark ? <Spark values={c.spark} /> : null}
            </span>
          </Link>
        );
      })}
    </div>
  );
}

/** The mockup's tinted value chip for a change ("+12%", "−6 h"): danger
 *  when the change is worse, ok when better; the sign always shows, so
 *  colour is never the only signal. */
function DeltaChip({
  text,
  tone,
}: {
  text: string;
  tone: "danger" | "ok" | "neutral";
}) {
  return (
    <span
      className={cn(
        "inline-flex rounded-md px-1.5 py-px text-[11.5px] font-semibold tabular-nums",
        tone === "danger"
          ? "bg-tone-danger-bg text-tone-danger-fg"
          : tone === "ok"
            ? "bg-tone-success-bg text-tone-success-fg"
            : "bg-muted text-foreground-secondary",
      )}
    >
      {text}
    </span>
  );
}

/** The strip's 96 × 28 sparkline: a teal line over a 12 % teal area. */
function Spark({ values }: { values: number[] }) {
  const max = Math.max(1, ...values);
  const step = values.length > 1 ? 96 / (values.length - 1) : 96;
  const pts = values.map(
    (v, i) => `${(i * step).toFixed(1)},${(25 - (v / max) * 22).toFixed(1)}`,
  );
  const line = `M${pts.join(" L")}`;
  return (
    <svg
      viewBox="0 0 96 28"
      width="96"
      height="28"
      aria-hidden="true"
      className="flex-none"
    >
      <path d={`${line} L96,28 L0,28 Z`} fill="var(--primary)" opacity={0.12} />
      <path
        d={line}
        fill="none"
        stroke="var(--primary)"
        strokeWidth={1.8}
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

/* --- Where data tried to go (index-home row 3) ------------------------- */

/** The data-flow edges summed per destination, biggest first. */
export function topDestinations(
  edges: readonly DataFlowEdge[],
  limit = 5,
): { name: string; events: number }[] {
  const by = new Map<string, number>();
  for (const e of edges) {
    const dest = (e.destination_kind || "unknown").replace(/_/g, " ");
    const name = `${channelLabel(e.channel)} · ${dest}`;
    by.set(name, (by.get(name) ?? 0) + e.events);
  }
  return [...by.entries()]
    .map(([name, events]) => ({ name, events }))
    .filter((d) => d.events > 0)
    .sort((a, b) => b.events - a.events)
    .slice(0, limit);
}

function WhereDataWent({
  edges,
  top: serverTop,
  range,
  loading,
  error,
}: {
  edges?: DataFlowEdge[];
  /** G5: the server's top destinations for the window; when absent the
   *  labelled data-flow edges stand in. */
  top?: TopDestination[];
  range: SummaryRange;
  loading: boolean;
  error?: string;
}) {
  const head = (
    <div className={SEC_H}>
      <h2 className={CARD_H}>Where data tried to go</h2>
    </div>
  );
  if (loading)
    return (
      <div className="card">
        {head}
        <BlockSkeleton rows={4} />
      </div>
    );
  if (error && !edges && !serverTop)
    return (
      <div className="card">
        {head}
        <EmptyState title="Couldn't load where data went." />
      </div>
    );
  if (serverTop) {
    const max = Math.max(1, ...serverTop.map((d) => d.count));
    return (
      <div className="card">
        {head}
        {serverTop.length === 0 ? (
          <EmptyState
            title="No data tried to leave."
            hint={`No event ${rangeLabel(range)} had a destination.`}
          />
        ) : (
          <ul className="m-0 grid list-none gap-0 p-0">
            {serverTop.map((d) => {
              const label = destinationLabel(d);
              return (
                <li key={`${d.channel}|${d.kind}|${d.detail}`}>
                  <Link
                    to={destinationHref(d, range)}
                    title={`${label}: ${d.count.toLocaleString()} ${pluralize(d.count, "event")} — open them in Events`}
                    className="grid grid-cols-[minmax(0,1fr)_40px] items-center gap-2.5 py-[7px] text-[13.5px] text-inherit no-underline hover:no-underline [&:hover_.dest-name]:text-primary"
                  >
                    <span className="min-w-0">
                      <span className="dest-name block truncate text-foreground">
                        {label}
                      </span>
                      <span
                        className="mt-[5px] block h-2 overflow-hidden rounded bg-muted"
                        aria-hidden="true"
                      >
                        <i
                          className="block h-full rounded bg-(--chart-1)"
                          style={{
                            width: `${Math.round((d.count / max) * 100)}%`,
                          }}
                        />
                      </span>
                    </span>
                    <span className="text-right text-[13px] text-foreground-secondary tabular-nums">
                      {d.count.toLocaleString()}
                    </span>
                  </Link>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    );
  }
  const top = topDestinations(edges ?? []);
  const max = Math.max(1, ...top.map((d) => d.events));
  return (
    <div className="card">
      {head}
      {top.length === 0 ? (
        <EmptyState
          title="No labelled data moved."
          hint={`Nothing labelled left a device in the ${rangeLabel(range).replace(/^last /, "last ")}.`}
        />
      ) : (
        <ul className="m-0 grid list-none gap-3 p-0">
          {top.map((d) => (
            <li
              key={d.name}
              className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1.5"
            >
              <span className="truncate text-[13px] font-medium text-foreground">
                {d.name}
              </span>
              <span className="row-span-2 self-center text-[13px] text-foreground-secondary tabular-nums">
                {d.events.toLocaleString()}
              </span>
              <span
                className="block h-1.5 overflow-hidden rounded-[3px] bg-muted"
                aria-hidden="true"
              >
                <i
                  className="block h-full rounded-[3px] bg-(--ch-browser-upload)"
                  style={{ width: `${Math.round((d.events / max) * 100)}%` }}
                />
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/* --- First-run checklist (kept from the pre-revamp page) -------------- */

function GetStarted({
  state,
}: {
  state: NonNullable<Parameters<typeof checklist>[0]>;
}) {
  const steps = checklist(state);
  const done = steps.filter((x) => x.done).length;
  const next = steps.find((x) => !x.done);
  return (
    <section
      className="card get-started"
      aria-labelledby="get-started-title"
      style={{ margin: "20px 0" }}
    >
      <div style={{ display: "flex", alignItems: "baseline", gap: 10 }}>
        <h2 className="card-title" id="get-started-title">
          Get started
        </h2>
        <span className="muted" style={{ fontSize: 12.5 }}>
          {done} of {steps.length} done · about {minutesLeft(state)} minutes
          left
        </span>
        <Link
          to="/welcome"
          style={{ fontSize: 12.5, color: "var(--link)", marginLeft: "auto" }}
        >
          Open the guided set-up
        </Link>
      </div>
      <div
        className="get-started-bar"
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={steps.length}
        aria-valuenow={done}
        aria-label="Set-up progress"
      >
        <span style={{ width: `${(done / steps.length) * 100}%` }} />
      </div>
      <ol
        style={{
          margin: "10px 0 0",
          padding: 0,
          listStyle: "none",
          display: "grid",
          gap: 6,
        }}
      >
        {steps.map((x, i) => (
          <li
            key={x.id}
            style={{
              display: "flex",
              gap: 10,
              alignItems: "center",
              fontSize: 13.5,
            }}
          >
            <span
              aria-hidden="true"
              style={{
                width: 18,
                textAlign: "center",
                // The tick is drawn as text, so it takes the success tone's
                // text ink; the dot colour is 3.2:1 on the card.
                color: x.done
                  ? "var(--tone-success-fg)"
                  : "var(--muted-foreground)",
              }}
            >
              {x.done ? "✓" : i + 1}
            </span>
            <span style={{ flex: 1, minWidth: 0 }}>
              <strong style={{ fontWeight: x.done ? 400 : 500 }}>
                {x.title}
              </strong>{" "}
              <span className="muted">
                {x.done ? x.detail || "Done" : x.sub}
              </span>
            </span>
            {x.done ? (
              <span className="sr-only">Done</span>
            ) : (
              <Link
                to={x.href}
                className={cn(
                  buttonVariants(
                    x === next
                      ? { variant: "default", size: "sm" }
                      : { variant: "outline", size: "sm" },
                  ),
                )}
              >
                {x.action}
              </Link>
            )}
          </li>
        ))}
      </ol>
    </section>
  );
}
