import { useContext, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Activity,
  BarChart2,
  BarChart3,
  ChartArea,
  ChartLine,
  ShieldCheck,
  Timer,
  UserRoundSearch,
} from "lucide-react";
import {
  api,
  type EnforcementCapability,
  type PatchNeeded,
  type SessionInfo,
  type SummaryRange,
} from "../lib/api";
import { type PatchCompliance } from "../lib/patchLive";
import { emergencyStop, fleetMode } from "../lib/protection";
import { coverageApi } from "../lib/coverage";
import { patchLiveApi } from "../lib/patchLive";
import { PlanContext } from "../components/PlanNotice";
import {
  checklist,
  fleetFigures,
  outdatedCount,
  showsChecklist,
} from "../lib/home";
import {
  RANGES,
  needsYou,
  rangeLabel,
} from "../lib/dashboard";
import {
  firstName,
  greeting,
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
import { StatusChip } from "@/components/ui/status-chip";
import { Button, buttonVariants } from "@/components/ui/button";
import { Hint } from "@/components/ui/hint";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { KpiRow, type KpiCell } from "../components/KpiRow";
import {
  EmergencyStop,
  EmergencyStopMenu,
  useEmergencyStop,
  type EmergencyStopControl,
} from "../components/EmergencyStop";
import { absoluteTime, relativeTime } from "../lib/format";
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
 * Every figure on the page reads one source: the KPI row, the chart and
 * the Events stat band all come off the same `summaryRange` call, and the
 * Open incidents card off the same `incidents` load the queue uses, so the
 * 218 / 41 / 6 / 4 figures agree across screens (docs/screens/_index-A.md).
 *
 * Gaps, honestly: the G2 posture score is not the ring's value (the ring
 * is the protected share of the live fleet, no invented score, no grade
 * pill), the G1 per-channel split is not the chart's (single teal series
 * plus the module's hint, no fake split), G3 has no MTTR figure (the KPI
 * cell is "Resolved this week"), and the G4 people and G5 destination
 * widgets are absent until their data lands.
 */
export function Dashboard({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  // The window lives in the URL (?range=24h|7d|30d) so "View report" can
  // carry it on to /events and a reloaded tab shows the same numbers.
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

  const summary = useAsync(() => api.summaryRange(range), [range], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  const incidents = useAsync(() => api.incidents(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  const enforcement = useAsync(() => api.enforcementCapability(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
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
  const onboarding = useAsync(
    () =>
      session.role === "owner" || session.role === "admin"
        ? api.onboarding()
        : Promise.resolve(undefined),
    [],
    { refreshMs: POLL_MS, onUnauthenticated },
  );
  const devices = useAsync(() => api.devices(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  const home = useAsync(() => api.home(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  const coverage = useAsync(() => coverageApi.coverageGaps(), [], {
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

  // When the numbers on screen were last fetched; the stamp in the hero's
  // ⋯ menu owns its own clock (EmergencyStopMenu).
  const [updatedAt, setUpdatedAt] = useState<number | undefined>();
  useEffect(() => {
    if (summary.data) setUpdatedAt(Date.now());
  }, [summary.data]);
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
        <KpiRow state="loading" cells={KPI_SLOTS} />
        <BlockSkeleton size="lg" label="Loading the overview" />
      </div>
    );
  }
  if (summary.error && !s) {
    return <ErrorState what="the overview" onRetry={refresh} />;
  }
  if (!s) return null;

  const monitorOnly =
    enforcement.data !== undefined && enforcement.data.in_enforce === 0;
  const fleet = home.data ? fleetFigures(home.data.counts) : undefined;
  const protectedCount = fleet?.protected ?? 0;
  const fleetCount = fleet?.fleet ?? 0;

  const openStats = openIncidentStats(
    incidents.data ?? [],
    session.user_id,
    now,
  );
  const stop = emergencyStop(rollout.data?.enforcement);
  const mode = fleetMode(enforcement.data);
  const isAdmin = session.role === "owner" || session.role === "admin";

  const needs = needsYou({
    summary: {
      ...s,
      devices: fleet ? fleet.fleet : s.devices,
      devices_seen_today: fleet ? fleet.reporting : s.devices_seen_today,
    },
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

  // The chart's data: the server's per-bucket totals, one series until G1
  // carries a channel split. The KPI's number and the Events band's tile
  // read `s.events_day` of this same call.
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

  const kpi: KpiCell[] = [
    {
      key: "events",
      icon: <Activity aria-hidden="true" />,
      label: "Sensitive events",
      value: s.events_day,
      // The G1 delta chip (vs the previous period) arrives with the
      // per-channel series; until then the cell shows the window's own
      // figure and the sparkline of the same series — no invented
      // comparison.
      foot: `in the ${rangeLabel(range).replace(/^last /, "")}`,
      spark: s.events_series.length >= 2 ? s.events_series.slice(-7) : undefined,
    },
    {
      key: "devices",
      icon: <ShieldCheck aria-hidden="true" />,
      label: "Devices protected",
      value: protectedCount,
      unit: fleet ? ` / ${fleet.fleet}` : undefined,
      foot:
        fleet && fleetCount > 0
          ? `${fleet.reporting} reporting today` +
            (fleet.offline > 0 ? ` · ${fleet.offline} silent` : "")
          : "waiting for the fleet's next check-in",
      // GA5: no daily "devices protected" series exists, so no sparkline.
    },
    {
      key: "resolved",
      icon: <Timer aria-hidden="true" />,
      // G3: no MTTR figure yet. The honest cell is what closed, when —
      // not a made-up average.
      label: "Resolved this week",
      value: s.incidents_resolved_week,
      foot: "closed incidents, last 7 days",
    },
    {
      key: "exceptions",
      icon: <UserRoundSearch aria-hidden="true" />,
      label: "Exception requests",
      value: exceptions.data ? pendingExceptions : undefined,
      unit: exceptions.data ? "pending" : undefined,
      foot:
        decided.data === undefined
          ? undefined
          : decidedThisWeek > 0
            ? `${decidedThisWeek} decided this week`
            : "none decided yet",
      // GA5: no daily pending-requests series, so no sparkline.
    },
  ];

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
        monitorOnly={monitorOnly}
        mode={mode}
        wouldBlock={s.events_block_day}
        activeRollout={rollout.data?.active}
        overdue={s.incidents_overdue}
        policiesEnabled={s.policies_enabled}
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

      <KpiRow
        cells={kpi}
        state={exceptions.data === undefined ? "loading" : undefined}
      />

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

        <OpenIncidentsCard
          stats={openStats}
          loading={incidents.loading && !incidents.data}
          error={incidents.error}
          onRetry={incidents.reload}
        />
      </div>

      <div className="ovc-grid ovc-r2">
        <NeedsAttentionCard needs={needs} />
        {/* People with the most risk (G4) and Where data tried to go
            (G5) have no server source yet: the cards are hidden, not
            faked. */}
      </div>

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

/** The four KPI slots, so the loading skeleton has the same shape. */
export const KPI_SLOTS: KpiCell[] = [
  { key: "events", icon: null, label: "Sensitive events" },
  { key: "devices", icon: null, label: "Devices protected" },
  { key: "resolved", icon: null, label: "Resolved this week" },
  { key: "exceptions", icon: null, label: "Exception requests" },
];

/* --- The hero: the only page with one (index-home §4.1) ---------------- */

function Hero(props: {
  session: SessionInfo;
  protectedCount: number;
  fleetCount: number;
  monitorOnly: boolean;
  mode?: ReturnType<typeof fleetMode>;
  wouldBlock: number;
  activeRollout?: { bundle_version: number; ring_name: string };
  overdue: number;
  policiesEnabled: number;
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
    mode,
    wouldBlock,
    activeRollout,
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

  // Each clause is conditional on a real fact, in the spec's order: the
  // mode clause from the fleet's own capability counts, the bundle clause
  // only while a rollout is active, the would-block clause only when > 0.
  // The G2 "lifts your score" clause is out (no score exists).
  const lede: string[] = [];
  if (mode?.label === "Monitoring" && fleetCount > 0)
    lede.push(
      `all ${fleetCount} reporting device${fleetCount === 1 ? "" : "s"} are in Monitor mode, so nothing is blocked yet`,
    );
  if (activeRollout)
    lede.push(
      `bundle v${activeRollout.bundle_version} is at the ${activeRollout.ring_name} ring`,
    );
  if (wouldBlock > 0)
    lede.push(
      `${wouldBlock} transfer${wouldBlock === 1 ? "" : "s"} would have been stopped in this window`,
    );

  return (
    <section
      aria-label="Overview hero"
      className="ovc-hero card"
    >
      <div className="ovc-hero-grid">
        <PostureGauge
          value={protectedCount}
          total={fleetCount}
          percent={sharePct}
        />
        <div style={{ minWidth: 0 }}>
          <h2 className="ovc-headline">
            {greeting(new Date().getHours())}, {who}. Your data is{" "}
            <em className="grad-text">{phrase}</em>.
          </h2>
          {lede.length > 0 ? (
            <p className="ovc-lede">{lede.join("; ")}. </p>
          ) : null}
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
          {isAdmin ? (
            <Hint text="Opens Policies sorted by what would have been blocked this week; nothing changes until you publish.">
              <Link to="/policies" className={buttonVariants({ intent: "neutral" })}>
                <ShieldCheck size={15} aria-hidden="true" /> Review policies
              </Link>
            </Hint>
          ) : null}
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

/* --- Open incidents (index-home §4.4; C9 + the newest list) ------------ */

const SEV_COLORS: Record<string, string> = {
  critical: "var(--band-critical)",
  high: "var(--band-high)",
  medium: "var(--band-medium)",
  low: "var(--band-low)",
};

function OpenIncidentsCard({
  stats,
  loading,
  error,
  onRetry,
}: {
  stats: ReturnType<typeof openIncidentStats>;
  loading: boolean;
  error?: string;
  onRetry: () => void;
}) {
  if (loading)
    return (
      <div className="card" aria-busy="true">
        <h2 className="card-title">Open incidents</h2>
        <BlockSkeleton rows={4} />
      </div>
    );
  if (error && !stats.newest.length)
    return (
      <div className="card">
        <h2 className="card-title">Open incidents</h2>
        <ErrorState what="open incidents" onRetry={onRetry} />
      </div>
    );
  const total = Math.max(1, stats.open);
  const seg = (n: number) => `${(n / total) * 100}%`;
  return (
    <div className="card" style={{ minHeight: 420 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
        <h2 className="card-title">Open incidents</h2>
        <Link to="/incidents" className="ovc-link">
          View queue
        </Link>
      </div>
      {stats.open === 0 ? (
        <EmptyState
          title="No open incidents."
          hint="Policies in Monitor mode create incidents when they match."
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
              {stats.open}
            </span>
            <span className="muted" style={{ fontSize: 13 }}>
              open ·{" "}
              {stats.overdue > 0 ? (
                <b style={{ fontWeight: 600, color: "var(--tone-danger-fg)" }}>
                  {stats.overdue} overdue
                </b>
              ) : (
                "none overdue"
              )}
            </span>
          </div>
          <div
            role="img"
            aria-label={`Severity split of the open incidents: ${stats.severity.critical} critical, ${stats.severity.high} high, ${stats.severity.medium} medium, ${stats.severity.low} low`}
            style={{
              display: "flex", height: 10, borderRadius: 5, overflow: "hidden",
              margin: "0 0 8px", background: "var(--muted)",
            }}
          >
            {(
              [
                ["critical", stats.severity.critical],
                ["high", stats.severity.high],
                ["medium", stats.severity.medium],
                ["low", stats.severity.low],
              ] as const
            )
              .filter(([, n]) => n > 0)
              .map(([key, n]) => (
                <i key={key} style={{ width: seg(n), background: SEV_COLORS[key] }} />
              ))}
          </div>
          <div>
            {(
              [
                ["critical", "Critical", stats.severity.critical],
                ["high", "High", stats.severity.high],
                ["medium", "Medium", stats.severity.medium],
                ["low", "Low", stats.severity.low],
              ] as const
            ).map(([key, label, n]) => (
              <div
                key={key}
                style={{
                  display: "grid", gridTemplateColumns: "12px 1fr auto",
                  gap: 10, alignItems: "center", padding: "7px 0",
                  borderTop: "1px solid var(--bd)", fontSize: 13.5,
                }}
              >
                <i
                  style={{ width: 10, height: 10, borderRadius: 3, background: SEV_COLORS[key], display: "block" }}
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
            ))}
          </div>
          <div
            style={{
              display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 8,
              marginTop: 16, paddingTop: 14, borderTop: "1px solid var(--bd)",
            }}
          >
            <div>
              <div className="muted" style={{ fontSize: 12 }}>Unassigned</div>
              <b style={{ fontSize: 18, fontWeight: 600, fontVariantNumeric: "tabular-nums" }}>{stats.unassigned}</b>
            </div>
            <div>
              <div className="muted" style={{ fontSize: 12 }}>Assigned to you</div>
              <b style={{ fontSize: 18, fontWeight: 600, fontVariantNumeric: "tabular-nums" }}>{stats.assignedToYou}</b>
            </div>
            <div>
              <div className="muted" style={{ fontSize: 12 }}>Oldest open</div>
              <b style={{ fontSize: 18, fontWeight: 600, fontVariantNumeric: "tabular-nums" }}>{stats.oldest ?? "—"}</b>
            </div>
          </div>
          <div style={{ marginTop: 18 }}>
            <div style={{ fontSize: 12, fontWeight: 600, color: "var(--fg2)", marginBottom: 8 }}>
              Newest
            </div>
            {stats.newest.map((i) => {
              const sev = i.severity.toLowerCase() in SEV_COLORS ? i.severity.toLowerCase() : "low";
              const overdueBadge = i.sla_due_at && new Date(i.sla_due_at).getTime() < Date.now();
              return (
                <Link
                  key={i.id}
                  to={`/incidents/${i.id}`}
                  className="ovc-nw-row"
                >
                  <span
                    style={{ width: 4, alignSelf: "stretch", borderRadius: 2, background: SEV_COLORS[sev] }}
                    aria-hidden="true"
                  />
                  <span style={{ minWidth: 0, flex: 1 }}>
                    <b style={{
                      display: "block", fontSize: 13, fontWeight: 600,
                      whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis",
                    }}>
                      {i.policy_name
                        ? `${i.policy_name} · ${i.event_count} event${i.event_count === 1 ? "" : "s"}`
                        : `${i.event_count} event${i.event_count === 1 ? "" : "s"} on ${i.channel ?? "a channel"}`}
                    </b>
                    <span className="muted" style={{ display: "block", fontSize: 12, marginTop: 2 }}>
                      <UserName user={i.user_ref} pseudonymous={i.user_pseudonymous} max={28} /> ·{" "}
                      {relativeTime(i.first_seen)}
                    </span>
                  </span>
                  {overdueBadge ? (
                    <StatusChip tone="danger" title={`Past its SLA: it was due ${absoluteTime(i.sla_due_at!)}`}>
                      Overdue
                    </StatusChip>
                  ) : (
                    <StatusChip tone={i.status === "investigating" ? "info" : i.status === "waiting" ? "warning" : "neutral"}>
                      {i.status === "waiting"
                        ? "Waiting on someone"
                        : i.status.charAt(0).toUpperCase() + i.status.slice(1)}
                    </StatusChip>
                  )}
                </Link>
              );
            })}
          </div>
        </>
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
            : `${needs.length} ${needs.length === 1 ? "item" : "items"} · worst first`}
        </span>
      </div>
      {needs.length === 0 ? (
        <EmptyState title="Nothing is waiting on you." />
      ) : (
        needs.map((n) => (
          <Link key={n.key} to={n.href} className="ovc-att">
            <span
              style={{
                width: 10, height: 10, borderRadius: "50%",
                background:
                  n.tone === "critical"
                    ? "var(--tone-danger-dot)"
                    : n.tone === "info"
                      ? "var(--primary)"
                      : "var(--tone-warning-dot)",
              }}
              aria-hidden="true"
            />
            <span style={{ minWidth: 0 }}>
              <strong style={{ fontSize: 13.5, fontWeight: 600, display: "block" }}>
                {n.title}
              </strong>
              <span className="muted" style={{ fontSize: 12.5, display: "block", marginTop: 2 }}>
                {n.sub}
              </span>
            </span>
            <span className="ovc-att-link">{n.action}</span>
          </Link>
        ))
      )}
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
