import { useContext, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Ban,
  BarChart2,
  BarChart3,
  ChartArea,
  ChartLine,
  CloudOff,
  Laptop,
  ShieldAlert,
  ShieldCheck,
  TimerOff,
  UserRoundSearch,
} from "lucide-react";
import {
  api,
  type EnforcementCapability,
  type PatchNeeded,
  type RangedSummary,
  type SessionInfo,
  type SummaryRange,
} from "../lib/api";
import { type PatchCompliance } from "../lib/patchLive";
import { emergencyStop, fleetMode } from "../lib/protection";
import { coverageApi, gappedIds } from "../lib/coverage";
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
  blockTileLabel,
  needsYou,
  rangeLabel,
  updatedLabel,
} from "../lib/dashboard";
import {
  firstName,
  greeting,
  heroLede,
  newIncidents,
  openCount,
  openIncidentStats,
  protectionPhrase,
} from "../lib/overview";
import {
  makeBucketsFromTotals,
  type Range as ActivityRange,
} from "../lib/activityChart";
import {
  ActivityChart,
  type ActivityChartType,
} from "../components/charts/ActivityChart";
import { useAsync } from "../lib/useAsync";
import { UserName } from "../components/UserName";
import { ChannelTag, RiskBadge } from "../components/ui";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { Button, buttonVariants } from "@/components/ui/button";
import { Hint } from "@/components/ui/hint";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { PageHeader } from "../components/PageHeader";
import { KpiRow, type KpiCell } from "../components/KpiRow";
import {
  EmergencyStop,
  EmergencyStopMenu,
  useEmergencyStop,
  type EmergencyStopControl,
} from "../components/EmergencyStop";
import { absoluteTime, pluralize, relativeTime } from "../lib/format";
import { cn } from "../lib/utils";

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
 * Everything the pre-revamp Home showed is here, in the revamp's blocks:
 * the emergency-stop card, the set-up checklist, the four posture cards,
 * the stat tiles (new / blocked / overdue / reporting / quarantined), the
 * open incidents by risk band, the Protection card and the newest new
 * incidents. The figures come off the server's summary for the chosen
 * window, so they agree with the Incidents and Devices pages.
 *
 * Gaps, honestly: the G2 posture score is not the ring's value (the ring
 * is the protected share of the live fleet, no invented score, no grade
 * pill), the G1 per-channel split is not the chart's (single teal series
 * plus the module's hint, no fake split), and the G4 people and G5
 * destination widgets are absent until their data lands.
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
  // default is the last 24 hours, as it always was.
  const [params, setParams] = useSearchParams();
  const range: SummaryRange =
    params.get("range") === "7d"
      ? "7d"
      : params.get("range") === "30d"
        ? "30d"
        : "24h";
  const setRange = (r: SummaryRange) => {
    const next = new URLSearchParams(params);
    if (r === "24h") next.delete("range");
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
  // has to be able to name it. The newest-incidents table takes the new
  // ones out of the same answer.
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
  // The emergency stop's state, read once and shared by the always-visible
  // card and the hero's ⋯ menu.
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
        <ErrorState what="the overview" hint={summary.error} onRetry={refresh} />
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
  const staleFleet = enrolled > 0 && reporting < enrolled;
  const protectedCount = fleet?.protected ?? 0;
  const fleetCount = fleet?.fleet ?? 0;

  const openStats = incidents.data
    ? openIncidentStats(incidents.data, session.user_id, now)
    : undefined;
  const top = newIncidents(incidents.data);
  const stop = emergencyStop(rollout.data?.enforcement);
  const mode = fleetMode(enforcement.data);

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
    now: new Date(now),
  });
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
    enforcement: enforcement.data,
    incidents: incidents.data,
    patches: patches.data,
    now: new Date(now),
  });

  // The chart's data: the server's per-bucket totals, one series until G1
  // carries a channel split.
  const chartData = makeBucketsFromTotals({
    range: range as ActivityRange,
    totals: s.events_series,
    now: new Date(now),
  });

  const pendingExceptions = (exceptions.data ?? []).filter(
    (a) => a.status === "pending",
  ).length;
  const decidedThisWeek = (decided.data ?? []).filter(
    (a) =>
      a.decided_at && now - new Date(a.decided_at).getTime() <= 7 * 86_400_000,
  ).length;

  const kpi = statCells(s, {
    monitorOnly,
    reporting,
    enrolled,
    staleFleet,
    fleetFromHome: !!fleet,
    exceptions: exceptions.data ? pendingExceptions : undefined,
    decidedThisWeek: decided.data ? decidedThisWeek : undefined,
  });

  return (
    <>
      {summary.error ? (
        <div role="status">
          <p className="tile-note" style={{ marginTop: 8 }}>
            {summary.error} — what is shown is from the last successful
            load.
            <Button variant="outline" size="sm" onClick={refresh}>
              Retry
            </Button>
          </p>
        </div>
      ) : null}

      <Hero
        session={session}
        protectedCount={protectedCount}
        fleetCount={fleetCount}
        lede={heroLede({
          monitorOnly,
          monitoring: enforcement.data?.monitoring,
          activeRollout: rollout.data?.active,
          blocked: s.events_block_day,
          range: s.range,
        })}
        subtitle={`${enrolled} ${pluralize(enrolled, "device")} enrolled · policy bundle v${s.bundle_version}`}
        overdue={s.incidents_overdue}
        isAdmin={isAdmin}
        onRefresh={refresh}
        stopControl={stopControl}
        updatedAt={updatedAt}
        stop={stop}
      />

      <EmergencyStop
        isAdmin={isAdmin}
        onUnauthenticated={onUnauthenticated}
        onChanged={rollout.reload}
        control={stopControl}
      />

      {showsChecklist(onboarding.data) ? (
        <GetStarted state={onboarding.data!} />
      ) : null}

      {cards.length > 0 ? <PostureRow cards={cards} /> : null}

      <KpiRow cells={kpi} className={KPI_GRID} />

      <div className="ovc-grid ovc-r1">
        <SensitiveActivityCard
          range={range}
          onRange={setRange}
          chartType={chartType}
          onChartType={pickChartType}
          buckets={chartData.buckets}
          eventsDay={s.events_day}
          loading={summary.loading && !!summary.data}
        />

        <OpenIncidentsCard summary={s} stats={openStats} />
      </div>

      <div className="ovc-grid ovc-r2">
        <NeedsAttentionCard needs={needs} />
        <ProtectionCard
          summary={s}
          mode={mode}
          stop={stop}
          stopEngaged={!!rollout.data?.enforcement.disabled}
        />
      </div>

      <NewestIncidents
        top={top}
        loading={incidents.loading && !incidents.data}
        error={incidents.error}
        onRetry={incidents.reload}
      />

      <div className="ovc-grid ovc-r3">
        {holdsPatcher ? (
          <PatchPosture
            compliance={patches.data}
            needed={patchNeeded.data}
            loading={patches.loading && !patches.data}
            error={patches.error}
            onRetry={patches.reload}
          />
        ) : null}
        <WhatFleetCanBlock
          capability={enforcement.data}
          monitorOnly={monitorOnly}
          loading={enforcement.loading && !enforcement.data}
          error={enforcement.error}
        />
      </div>
    </>
  );
}

/** Six stat cells: three rows of two, two of three on a laptop, one row on
 *  a wide screen. */
const KPI_GRID = "sm:grid-cols-3 lg:grid-cols-3 2xl:grid-cols-6";

/** The stat cells, the slots kept for the loading skeleton's shape. */
export const KPI_SLOTS: KpiCell[] = [
  { key: "new", icon: null, label: "New incidents" },
  { key: "blocked", icon: null, label: "Blocked today" },
  { key: "overdue", icon: null, label: "Overdue" },
  { key: "reporting", icon: null, label: "Devices reporting" },
  { key: "quarantined", icon: null, label: "Quarantined" },
  { key: "exceptions", icon: null, label: "Exception requests" },
];

/**
 * The pre-revamp Home's five stat tiles, every figure and note as it was,
 * in the revamp's KPI row; plus the revamp's pending exception requests.
 */
export function statCells(
  s: RangedSummary,
  f: {
    monitorOnly: boolean;
    reporting: number;
    enrolled: number;
    staleFleet: boolean;
    /** The reporting figure is the server's /home count (within a day). */
    fleetFromHome: boolean;
    exceptions?: number;
    decidedThisWeek?: number;
  },
): KpiCell[] {
  return [
    {
      key: "new",
      icon: <ShieldAlert aria-hidden="true" />,
      label: "New incidents",
      value: s.incidents_open,
      foot:
        `${s.incidents_opened} opened ${rangeLabel(s.range)}` +
        (s.incidents_investigating > 0
          ? ` · ${s.incidents_investigating} under investigation`
          : ""),
    },
    {
      key: "blocked",
      icon: <Ban aria-hidden="true" />,
      label: blockTileLabel(s.range, f.monitorOnly),
      value: s.events_block_day,
      foot:
        `of ${s.events_day.toLocaleString()} ${pluralize(s.events_day, "event")}` +
        (f.monitorOnly ? " · fleet is monitoring" : ""),
    },
    {
      key: "overdue",
      icon: <TimerOff aria-hidden="true" />,
      label: "Overdue",
      value: s.incidents_overdue,
      foot: s.incidents_overdue > 0 ? "past SLA, still open" : "none",
      attention: s.incidents_overdue > 0,
    },
    {
      key: "reporting",
      icon: <Laptop aria-hidden="true" />,
      label: "Devices reporting",
      valueLabel: `${f.reporting}/${f.enrolled}`,
      foot: f.staleFleet
        ? "some have not checked in"
        : f.fleetFromHome
          ? "all checked in within a day"
          : "all checked in today",
      attention: f.staleFleet,
    },
    {
      key: "quarantined",
      icon: <CloudOff aria-hidden="true" />,
      label: "Quarantined",
      value: s.devices_quarantined,
      foot: s.devices_quarantined > 0 ? "no contact for 60 days" : "none",
      attention: s.devices_quarantined > 0,
    },
    {
      key: "exceptions",
      icon: <UserRoundSearch aria-hidden="true" />,
      label: "Exception requests",
      // Unknown until the queue loads (or for a role that cannot read it):
      // a dash, never a made-up zero.
      ...(f.exceptions === undefined
        ? { valueLabel: "—" }
        : { value: f.exceptions, unit: "pending" }),
      foot:
        f.decidedThisWeek === undefined
          ? undefined
          : f.decidedThisWeek > 0
            ? `${f.decidedThisWeek} decided this week`
            : "none decided yet",
    },
  ];
}

/* --- The hero: the only page with one (index-home §4.1) ---------------- */

function Hero(props: {
  session: SessionInfo;
  protectedCount: number;
  fleetCount: number;
  lede: string[];
  subtitle: string;
  overdue: number;
  isAdmin: boolean;
  onRefresh: () => void;
  stopControl: EmergencyStopControl;
  updatedAt?: number;
  stop?: ReturnType<typeof emergencyStop>;
}) {
  const {
    session,
    protectedCount,
    fleetCount,
    lede,
    subtitle,
    overdue,
    isAdmin,
    onRefresh,
    stopControl,
    updatedAt,
    stop,
  } = props;
  const who = firstName(undefined, session.email);
  const phrase = protectionPhrase(protectedCount, fleetCount);
  const sharePct =
    fleetCount > 0 ? Math.round((protectedCount / fleetCount) * 100) : 0;

  return (
    <section aria-label="Overview hero" className="ovc-hero card">
      <div className="ovc-hero-grid">
        <PostureGauge
          value={protectedCount}
          total={fleetCount}
          percent={sharePct}
        />
        <div style={{ minWidth: 0 }}>
          {/* The page's h1: the hero headline is the Overview's title. */}
          <h1 className="ovc-headline">
            {greeting(new Date().getHours())}, {who}. Your data is{" "}
            <em className="grad-text" style={GRADIENT_TEXT}>
              {phrase}
            </em>
            .
          </h1>
          {lede.length > 0 ? (
            <p className="ovc-lede">{lede.join("; ")}.</p>
          ) : null}
          <p
            className="muted"
            style={{ margin: "8px 0 0", fontSize: 12.5 }}
          >
            {subtitle} · <UpdatedStamp updatedAt={updatedAt} pollMs={POLL_MS} />
          </p>
          {stop && stop.tone === "critical" ? (
            <p
              role="status"
              style={{
                margin: "8px 0 0",
                fontSize: 12.5,
                color: "var(--tone-danger-fg)",
              }}
            >
              Emergency stop engaged: nothing is being blocked.
            </p>
          ) : null}
        </div>
        <div className="ovc-hero-acts">
          <Hint text="Opens the policy list; nothing changes until you publish.">
            <Link to="/policies" className={buttonVariants({ intent: "neutral" })}>
              <ShieldCheck size={15} aria-hidden="true" /> Review policies
            </Link>
          </Hint>
          {isAdmin && overdue > 0 ? (
            <Hint text="Opens the incident queue filtered to cases past their SLA.">
              <Link
                to="/incidents?overdue=1"
                className={buttonVariants({ intent: "approve" })}
              >
                Triage {overdue} overdue incident{overdue === 1 ? "" : "s"}
              </Link>
            </Hint>
          ) : null}
          <EmergencyStopMenu
            isAdmin={isAdmin}
            control={stopControl}
            onRefresh={onRefresh}
            updatedAt={updatedAt}
          />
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
 * C6 fallback ring: the protected share of the live fleet. No invented
 * 0–100 posture score (G2), no grade pill (a week-over-week delta that
 * does not exist). The centre shows the real figures.
 */
function PostureGauge({
  value,
  total,
  percent,
}: {
  value: number;
  total: number;
  percent: number;
}) {
  const R = 72;
  const C = 2 * Math.PI * R;
  const off = C * (1 - Math.min(100, Math.max(0, percent)) / 100);
  return (
    <div
      className="ovc-gauge"
      role="img"
      aria-label={
        total > 0
          ? `Devices protected: ${value} of ${total} in the fleet`
          : "No devices enrolled yet"
      }
    >
      <svg viewBox="0 0 168 168" aria-hidden="true">
        <circle
          cx="84" cy="84" r={R} fill="none"
          stroke="var(--muted)" strokeWidth="12"
        />
        <circle
          cx="84" cy="84" r={R} fill="none"
          stroke="url(#ovc-gauge-grad)" strokeWidth="12"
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
        <b>{total > 0 ? `${value}/${total}` : "—"}</b>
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
  eventsDay,
  loading,
}: {
  range: SummaryRange;
  onRange: (r: SummaryRange) => void;
  chartType: ActivityChartType;
  onChartType: (t: ActivityChartType) => void;
  buckets: ReturnType<typeof makeBucketsFromTotals>["buckets"];
  eventsDay: number;
  loading: boolean;
}) {
  const empty = buckets.every((b) => b.total === 0);
  return (
    <div className="card ovc-ac">
      <div className="ac-top">
        <div>
          <h2 className="card-title">Sensitive activity</h2>
          <p className="muted" style={{ fontSize: 12.5, margin: "2px 0 0" }}>
            <strong className="text-foreground tabular-nums">{eventsDay}</strong>{" "}
            events · {rangeLabel(range)}
          </p>
        </div>
        <div className="ac-ctl">
          <div
            role="tablist"
            aria-label="Chart type"
            style={{ display: "inline-flex", background: "var(--muted)", borderRadius: 8, padding: 3, gap: 2 }}
          >
            {CHART_TYPES.map((t) => (
              <Hint key={t.value} text={t.hint}>
                <button
                  type="button"
                  role="tab"
                  aria-selected={chartType === t.value}
                  aria-label={t.label}
                  onClick={() => onChartType(t.value)}
                  style={{
                    display: "inline-flex", alignItems: "center", justifyContent: "center",
                    width: 30, height: 26, border: 0, cursor: "pointer",
                    borderRadius: 6,
                    background: chartType === t.value ? "var(--pri)" : "transparent",
                    color:
                      chartType === t.value
                        ? document.documentElement.dataset.theme === "dark"
                          ? "#04141a"
                          : "#fff"
                        : "var(--fg2)",
                  }}
                >
                  {t.icon}
                </button>
              </Hint>
            ))}
          </div>
          <div
            role="tablist"
            aria-label="Time range"
            style={{ display: "inline-flex", background: "var(--muted)", borderRadius: 8, padding: 3, gap: 2 }}
          >
            {RANGES.map((r) => (
              <button
                key={r.value}
                type="button"
                role="tab"
                aria-selected={range === r.value}
                onClick={() => onRange(r.value)}
                style={{
                  border: 0, cursor: "pointer", fontSize: 12,
                  padding: "5px 10px", borderRadius: 6,
                  background: range === r.value ? "var(--pri)" : "transparent",
                  color:
                    range === r.value
                      ? document.documentElement.dataset.theme === "dark"
                        ? "#04141a"
                        : "#fff"
                      : "var(--fg2)",
                  fontWeight: range === r.value ? 600 : 400,
                }}
              >
                {r.value === "7d" ? "7 days" : r.value === "24h" ? "24 h" : "30 days"}
              </button>
            ))}
          </div>
        </div>
      </div>
      <ActivityChart
        buckets={buckets}
        range={range as ActivityRange}
        type={chartType}
        hasChannelSplit={false}
        hint="Per-channel split arrives with the next server update"
        avgLine={
          range === "7d" && s_len(buckets) > 0
            ? Math.round(
                buckets.reduce((a, b) => a + b.total, 0) / Math.max(1, buckets.length),
              )
            : undefined
        }
        reportHref={`/events?range=${range === "24h" ? "24h" : range === "30d" ? "30d" : "7d"}`}
        loading={loading}
        empty={empty && !loading}
        height={270}
      />
    </div>
  );
}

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
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
        <h2 className="card-title">Open incidents</h2>
        <Link to="/incidents" className="ovc-link">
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
          <div style={{ display: "flex", alignItems: "baseline", gap: 10, margin: "10px 0 16px" }}>
            <span
              style={{
                fontSize: 40, fontWeight: 600, letterSpacing: "-0.03em",
                fontVariantNumeric: "tabular-nums", lineHeight: 1,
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
          <div style={{ fontSize: 12, fontWeight: 600, color: "var(--fg2)", marginBottom: 8 }}>
            Open incidents by risk
          </div>
          <div
            role="img"
            aria-label={BANDS.map(([key, label]) => `${label} ${bands[key] ?? 0}`).join(", ")}
            style={{
              display: "flex", height: 10, borderRadius: 5, overflow: "hidden",
              margin: "0 0 8px", background: "var(--muted)", gap: 1,
            }}
          >
            {BANDS.filter(([key]) => (bands[key] ?? 0) > 0).map(([key, label]) => (
              <i
                key={key}
                data-band={key}
                title={`${label}: ${bands[key]}`}
                style={{ width: seg(bands[key] ?? 0), background: BAND_COLORS[key] }}
              />
            ))}
          </div>
          <div>
            {BANDS.map(([key, label]) => {
              const n = bands[key] ?? 0;
              return (
                <div
                  key={key}
                  style={{
                    display: "grid", gridTemplateColumns: "12px 1fr auto",
                    gap: 10, alignItems: "center", padding: "7px 0",
                    borderTop: "1px solid var(--bd)", fontSize: 13.5,
                  }}
                >
                  <i
                    style={{ width: 10, height: 10, borderRadius: 3, background: BAND_COLORS[key], display: "block" }}
                    aria-hidden="true"
                  />
                  <span>{label}</span>
                  <b
                    style={{
                      fontWeight: 600, fontVariantNumeric: "tabular-nums",
                      color: n > 0 ? "var(--fg)" : "var(--fg3)",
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
              display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 8,
              marginTop: 16, paddingTop: 14, borderTop: "1px solid var(--bd)",
            }}
          >
            <div>
              <div className="muted" style={{ fontSize: 12 }}>Unassigned</div>
              <b style={{ fontSize: 18, fontWeight: 600, fontVariantNumeric: "tabular-nums" }}>{fig(stats?.unassigned)}</b>
            </div>
            <div>
              <div className="muted" style={{ fontSize: 12 }}>Assigned to you</div>
              <b style={{ fontSize: 18, fontWeight: 600, fontVariantNumeric: "tabular-nums" }}>{fig(stats?.assignedToYou)}</b>
            </div>
            <div>
              <div className="muted" style={{ fontSize: 12 }}>Oldest open</div>
              <b style={{ fontSize: 18, fontWeight: 600, fontVariantNumeric: "tabular-nums" }}>{fig(stats?.oldest)}</b>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

/* --- Newest open incidents (the pre-revamp Home's table) ---------------- */

function NewestIncidents({
  top,
  loading,
  error,
  onRetry,
}: {
  top: ReturnType<typeof newIncidents>;
  loading: boolean;
  error?: string;
  onRetry: () => void;
}) {
  return (
    <div className="card" style={{ padding: 0, marginTop: 20 }}>
      <div className="ovc-sec-h" style={{ padding: "16px 18px 12px" }}>
        <h2 className="card-title" style={{ margin: 0 }}>
          Newest open incidents
        </h2>
        {top.length > 0 ? (
          <Link to="/incidents" className="ovc-link">
            All incidents →
          </Link>
        ) : null}
      </div>
      {loading ? (
        <div style={{ padding: "0 18px 16px" }}>
          <BlockSkeleton rows={4} />
        </div>
      ) : error && top.length === 0 ? (
        <ErrorState what="incidents" hint={error} onRetry={onRetry} />
      ) : top.length === 0 ? (
        <EmptyState
          title="Nothing open."
          hint="Either the fleet is quiet or nothing is being detected — check that a bundle is published."
        />
      ) : (
        <table className="table-cards">
          <thead>
            <tr>
              <th>Risk</th>
              <th>User</th>
              <th>Channel</th>
              <th className="num">Events</th>
              <th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {top.map((incident) => (
              <tr key={incident.id}>
                <td data-label="Risk">
                  <RiskBadge score={incident.risk_score} />
                </td>
                <td data-label="User">
                  <UserName
                    className="path"
                    user={incident.user_ref}
                    pseudonymous={incident.user_pseudonymous}
                    max={28}
                  />
                </td>
                <td data-label="Channel" className="muted">
                  <ChannelTag channel={incident.channel} />
                </td>
                <td data-label="Events" className="num">
                  {incident.event_count}
                </td>
                <td
                  data-label="Last seen"
                  className="muted"
                  title={absoluteTime(incident.last_seen)}
                >
                  {relativeTime(incident.last_seen)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

/* --- Needs your attention (index-home §4.5: every needsYou row kept) ---- */

function NeedsAttentionCard({
  needs,
}: {
  needs: ReturnType<typeof needsYou>;
}) {
  return (
    <div className="card" id="needs-you">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
        <h2 className="card-title">Needs your attention</h2>
        <span className="muted" style={{ fontSize: 12 }}>
          {needs.length === 0
            ? "nothing waiting on a decision"
            : `${needs.length} ${pluralize(needs.length, "item")} · worst first`}
        </span>
      </div>
      {needs.length === 0 ? (
        <EmptyState title="Nothing is waiting on you." />
      ) : (
        needs.map((n) => (
          <Link
            key={n.key}
            to={n.href}
            className="ovc-att"
            style={{ gridTemplateColumns: "auto minmax(0, 1fr) auto" }}
          >
            {/* The row's state in words ("Overdue", "Failing", "Held"…),
                not a colour alone. */}
            <StatusChip tone={statusToneOf(n.tone)}>{n.label}</StatusChip>
            <span style={{ minWidth: 0 }}>
              <strong style={{ fontSize: 13.5, fontWeight: 600, display: "block" }}>
                {n.title}
              </strong>
              <span className="muted" style={{ fontSize: 12.5, display: "block", marginTop: 2 }}>
                {n.sub}
              </span>
            </span>
            <span className="ovc-att-link">{n.action} →</span>
          </Link>
        ))
      )}
    </div>
  );
}

/* --- Protection (the pre-revamp Home's card) ---------------------------- */

/** The Protection card's two less obvious rows (lib/protection.ts fleetMode
 *  counts live devices by their set mode; the stop is its own card). */
export const FLEET_MODE_HINT =
  "What the devices checking in are set to do: Enforcing when at least one is set to enforce and Monitoring when every one only records, while the Devices page shows which actually block.";
export const EMERGENCY_STOP_ROW_HINT =
  "The workspace-wide switch on the Emergency stop card near the top of this page: while it is engaged no agent blocks anything, and every agent keeps reporting.";

function ProtectionCard({
  summary: s,
  mode,
  stop,
  stopEngaged,
}: {
  summary: RangedSummary;
  mode?: ReturnType<typeof fleetMode>;
  stop?: ReturnType<typeof emergencyStop>;
  stopEngaged: boolean;
}) {
  return (
    <div className="card">
      <h2 className="card-title">Protection</h2>
      <dl style={{ margin: "10px 0 0", display: "grid", gap: 0 }}>
        <Row label="Enabled policies" value={String(s.policies_enabled)} />
        <Row
          label="Distributed bundle"
          value={s.bundle_version > 0 ? `v${s.bundle_version}` : "none published"}
        />
        <Row
          label="Resolved this week"
          value={String(s.incidents_resolved_week)}
        />
        {mode ? (
          <Row label="Fleet mode" value={mode.label} hint={FLEET_MODE_HINT} />
        ) : null}
        {stop ? (
          <Row
            label="Emergency stop"
            value={stop.label}
            attention={stopEngaged}
            hint={EMERGENCY_STOP_ROW_HINT}
          />
        ) : null}
      </dl>
      {s.policies_enabled === 0 ? (
        <p className="tile-note" style={{ marginTop: 14 }}>
          No policies are enabled, so agents are reporting but nothing is
          being evaluated. <Link to="/policies">Review &amp; publish</Link>.
        </p>
      ) : (
        <p style={{ margin: "14px 0 0", fontSize: 12.5, fontWeight: 600 }}>
          <Link to="/policies" className="ovc-link">
            Review policies →
          </Link>
        </p>
      )}
    </div>
  );
}

function Row({
  label,
  value,
  attention,
  hint,
}: {
  label: string;
  value: string;
  attention?: boolean;
  /** A one-sentence tooltip on the label, on hover and focus. */
  hint?: string;
}) {
  return (
    <div
      style={{
        display: "flex", justifyContent: "space-between", gap: 12,
        padding: "8px 0", borderTop: "1px solid var(--bd)", fontSize: 13.5,
      }}
    >
      <dt style={{ color: "var(--fg2)" }}>
        {hint ? (
          <Hint text={hint}>
            <span tabIndex={0} className="cursor-help">
              {label}
            </span>
          </Hint>
        ) : (
          label
        )}
      </dt>
      <dd
        style={{
          margin: 0,
          fontWeight: 600,
          fontVariantNumeric: "tabular-nums",
          color: attention ? "var(--tone-danger-fg)" : undefined,
        }}
      >
        {value}
      </dd>
    </div>
  );
}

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
        <div className="ovc-sec-h">
          <h2 className="card-title">Patch posture</h2>
        </div>
        <BlockSkeleton rows={3} />
      </div>
    );
  if (error && !compliance)
    return (
      <div className="card">
        <div className="ovc-sec-h">
          <h2 className="card-title">Patch posture</h2>
        </div>
        <ErrorState what="patch compliance" onRetry={onRetry} />
      </div>
    );
  if (!compliance) return null;
  const percent = compliance.percent;
  // The top packages come from the needed list: the most severe missing
  // fixes first, with their KB id when the server carries one.
  const topPackages = (needed?.approved_packages ?? []).slice(0, 2);
  return (
    <div className="card">
      <div className="ovc-sec-h">
        <h2 className="card-title">Patch posture</h2>
        <Link to="/patches" className="ovc-link">Patches</Link>
      </div>
      {compliance.total === 0 ? (
        <EmptyState title="No patch inventory yet." />
      ) : (
        <>
          <div style={{ display: "flex", gap: 16, alignItems: "center", margin: "10px 0" }}>
            <span
              role="img"
              aria-label={`Patch compliance ${percent ?? 0} percent`}
              style={{
                width: 52, height: 52, borderRadius: "50%", flex: "none",
                background: `conic-gradient(var(--tone-success-dot) ${(percent ?? 0) * 3.6}deg, var(--muted) 0deg)`,
                display: "grid", placeItems: "center",
              }}
            >
              <span
                style={{
                  width: 40, height: 40, borderRadius: "50%",
                  background: "var(--card)", display: "grid", placeItems: "center",
                  fontSize: 12, fontWeight: 600, fontVariantNumeric: "tabular-nums",
                }}
              >
                {percent ?? 0}%
              </span>
            </span>
            <div>
              <b style={{ fontWeight: 600, fontSize: 13.5 }}>
                {compliance.compliant} of {compliance.total} fully patched
              </b>
              <div className="muted" style={{ fontSize: 12.5 }}>
                {compliance.missing > 0 ? `${compliance.missing} missing` : "none missing"}
                {compliance.kev_outstanding > 0
                  ? `, ${compliance.kev_outstanding} known to be exploited`
                  : ""}
              </div>
            </div>
          </div>
          {topPackages.map((p) => (
            <div
              key={p.package_id}
              style={{
                display: "flex", gap: 10, alignItems: "center",
                padding: "8px 0", borderTop: "1px solid var(--bd)",
                fontSize: 13.5,
              }}
            >
              <StatusChip
                tone={p.severity === "critical" ? "danger" : "warning"}
                variant="tint"
                dot={false}
              >
                {p.severity === "critical" ? "KEV" : p.severity.charAt(0).toUpperCase() + p.severity.slice(1)}
              </StatusChip>
              <span>
                <b style={{ fontWeight: 500 }}>{p.title}</b>{" "}
                {p.kb ? <span className="mono muted" style={{ fontSize: 12 }}>{p.kb}</span> : null}
              </span>
            </div>
          ))}
        </>
      )}
    </div>
  );
}

/* --- What the fleet can block (index-home §4.9; GA7 → one fleet bar) --- */

function WhatFleetCanBlock({
  capability,
  monitorOnly,
  loading,
  error,
}: {
  capability?: EnforcementCapability;
  monitorOnly: boolean;
  loading: boolean;
  error?: string;
}) {
  if (loading)
    return (
      <div className="card">
        <h2 className="card-title">What your fleet can block</h2>
        <BlockSkeleton rows={2} />
      </div>
    );
  if (error && !capability)
    return (
      <div className="card">
        <h2 className="card-title">What your fleet can block</h2>
        <EmptyState title="Couldn't load the capability counts." />
      </div>
    );
  if (!capability) return null;
  const blocking = capability.blocking;
  const silent = capability.silent;
  const total = blocking + silent;
  const pct = total > 0 ? Math.round((blocking / total) * 100) : 0;
  return (
    <div className="card">
      <h2 className="card-title">What your fleet can block</h2>
      {total === 0 ? (
        <EmptyState
          title="No enforcement capability reported yet."
          hint="Devices report whether their operating system can block at all; nothing has checked in."
        />
      ) : (
        <>
          <div
            role="img"
            aria-label={`${blocking} of ${total} reporting devices can block; ${silent} only record`}
            style={{
              display: "flex", height: 8, borderRadius: 4, overflow: "hidden",
              margin: "12px 0 8px", background: "var(--muted)",
            }}
          >
            <i style={{ width: `${pct}%`, background: "var(--tone-success-dot)" }} />
            <i style={{ width: `${100 - pct}%`, background: "var(--bd2)" }} />
          </div>
          <div style={{ display: "flex", gap: 16, fontSize: 12, color: "var(--fg3)" }}>
            <span style={{ display: "flex", gap: 6, alignItems: "center" }}>
              <i style={{ width: 8, height: 8, borderRadius: 2, background: "var(--tone-success-dot)", display: "inline-block" }} aria-hidden="true" />
              Can block
            </span>
            <span style={{ display: "flex", gap: 6, alignItems: "center" }}>
              <i style={{ width: 8, height: 8, borderRadius: 2, background: "var(--bd2)", display: "inline-block" }} aria-hidden="true" />
              Records only · needs signed driver
            </span>
          </div>
          <p className="muted" style={{ fontSize: 12, margin: "10px 0 0" }}>
            The per-OS split arrives with the next server update; today the
            fleet total is what the server reports.
            {monitorOnly
              ? " The whole fleet is in Monitor mode, so nothing is enforced regardless."
              : ""}
          </p>
        </>
      )}
    </div>
  );
}


/* --- Posture cards (the pre-revamp Home's four) ------------------------- */

/** Four numbers that say how protected the workspace is, each a link to the
 *  list behind it. */
function PostureRow({ cards }: { cards: PostureCard[] }) {
  return (
    <div className="posture-row" style={{ marginTop: 20 }}>
      {cards.map((c) => (
        <Link
          key={c.id}
          to={c.href}
          className="card posture-card"
          data-tone={c.tone}
          style={{ margin: 0 }}
        >
          <span className="posture-label">{c.label}</span>
          <span className="posture-value">{c.value}</span>
          {c.percent !== undefined ? (
            <span
              className="posture-meter"
              role="img"
              aria-label={`${c.percent}%`}
            >
              <span style={{ width: `${c.percent}%` }} />
            </span>
          ) : null}
          {c.hint ? (
            <Hint text={c.hint}>
              <span className="posture-sub" tabIndex={0}>
                {c.sub}
              </span>
            </Hint>
          ) : (
            <span className="posture-sub">{c.sub}</span>
          )}
        </Link>
      ))}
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
          {done} of {steps.length} done · about 15 minutes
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
          margin: "10px 0 0", padding: 0, listStyle: "none",
          display: "grid", gap: 6,
        }}
      >
        {steps.map((x, i) => (
          <li
            key={x.id}
            style={{ display: "flex", gap: 10, alignItems: "center", fontSize: 13.5 }}
          >
            <span
              aria-hidden="true"
              style={{
                width: 18, textAlign: "center",
                color: x.done ? "var(--tone-success-dot)" : "var(--fg3)",
              }}
            >
              {x.done ? "✓" : i + 1}
            </span>
            <span style={{ flex: 1, minWidth: 0 }}>
              <strong style={{ fontWeight: x.done ? 400 : 500 }}>{x.title}</strong>{" "}
              <span className="muted">{x.done ? x.detail || "Done" : x.sub}</span>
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
