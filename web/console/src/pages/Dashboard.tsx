import { useContext, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Ban,
  CloudOff,
  Laptop,
  RefreshCw,
  ShieldAlert,
  TimerOff,
} from "lucide-react";
import { api, type SessionInfo, type SummaryRange } from "../lib/api";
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
import { EmergencyStop } from "../components/EmergencyStop";
import { absoluteTime, pluralize, relativeTime } from "../lib/format";
import {
  RANGES,
  blockTileLabel,
  needsYou,
  peakLabel,
  rangeLabel,
  seriesAlt,
  seriesPath,
  seriesScale,
  seriesTicks,
  updatedLabel,
} from "../lib/dashboard";
import { useAsync } from "../lib/useAsync";
import { UserName } from "../components/UserName";
import { Badge } from "@/components/ui/badge";
import { Hint } from "@/components/ui/hint";
import { buttonVariants } from "@/components/ui/button";
import { Hint } from "@/components/ui/hint";
import {
  EmptyState,
  LoadError,
  Loading,
  PageHead,
  RiskBadge,
  RiskDistribution,
  Segmented,
  StatTile,
  ChannelTag,
} from "../components/ui";

const POLL_MS = 30_000;

export function Dashboard({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [range, setRange] = useState<SummaryRange>("24h");
  // A dashboard is the page people leave open, so it refreshes itself -- but
  // only while the tab is visible (see useAsync).
  const summary = useAsync(() => api.summaryRange(range), [range], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  // Every status, not just "new": an incident somebody picked up and then
  // left is still open and can still be past its SLA, and the "Overdue" row
  // below has to be able to name it. The table of newest open incidents
  // takes the new ones out of the same answer.
  const incidents = useAsync(() => api.incidents(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  // Whether anything in the fleet can block at all. While every device is in
  // monitor mode a "blocked" count is a count of verdicts nobody enforced, and
  // the tile should say so rather than imply data was stopped.
  const enforcement = useAsync(() => api.enforcementCapability(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  // The feeds behind "Needs you". Each is a page's own list, read here only
  // to say whether that page wants a decision; one failing to load drops
  // its row rather than the strip.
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
  const isAdminRole = session.role === "owner" || session.role === "admin";
  const onboarding = useAsync(
    () => (isAdminRole ? api.onboarding() : Promise.resolve(undefined)),
    [isAdminRole],
    { refreshMs: POLL_MS, onUnauthenticated },
  );
  const devices = useAsync(() => api.devices(), [], {
    refreshMs: POLL_MS,
    onUnauthenticated,
  });
  // The fleet's protection picture, computed once on the server so the posture
  // card says "Protected" the same way the Devices page does.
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
  const holdsPatcher = !!useContext(PlanContext).account?.products?.patcher;
  const patches = useAsync(
    () =>
      holdsPatcher ? patchLiveApi.compliance() : Promise.resolve(undefined),
    [holdsPatcher],
    { refreshMs: POLL_MS, onUnauthenticated },
  );

  // When the numbers on screen were last fetched. The stamp that counts up
  // from it owns its own clock (UpdatedStamp), so the tick re-renders one
  // span and not the page; the data does not move until the next poll.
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
    patches.reload();
  };

  if (summary.loading && !summary.data) return <Loading />;
  if (summary.error && !summary.data)
    return (
      <>
        <PageHead title="Overview" />
        <LoadError message={summary.error} onRetry={refresh} />
      </>
    );
  if (!summary.data) return null;

  const s = summary.data;
  const monitorOnly =
    enforcement.data !== undefined && enforcement.data.in_enforce === 0;
  const top = (incidents.data ?? [])
    .filter((i) => i.status === "new")
    .slice(0, 8);
  // One denominator for the header, the reporting tile and the protected
  // card: the enrolled fleet from GET /home, uninstalled devices left out.
  // Until it loads, the older summary figures.
  const fleet = home.data ? fleetFigures(home.data.counts) : undefined;
  const enrolled = fleet ? fleet.fleet : s.devices;
  const reporting = fleet ? fleet.reporting : s.devices_seen_today;
  const staleFleet = enrolled > 0 && reporting < enrolled;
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
  const stop = emergencyStop(rollout.data?.enforcement);
  const mode = fleetMode(enforcement.data);
  const isAdmin = session.role === "owner" || session.role === "admin";

  return (
    <>
      {summary.error ? (
        <LoadError message={summary.error} onRetry={refresh} stale />
      ) : null}
      <PageHead
        title="Home"
        subtitle={`${enrolled} ${pluralize(enrolled, "device")} enrolled · policy bundle v${s.bundle_version}`}
        actions={
          <div className="page-tools">
            <Segmented
              kind="tabs"
              label="Time range"
              value={range}
              onChange={setRange}
              options={RANGES}
            />
            <UpdatedStamp updatedAt={updatedAt} pollMs={POLL_MS} />
            <button
              type="button"
              className={buttonVariants({ variant: "outline", size: "sm" })}
              onClick={refresh}
            >
              <RefreshCw size={14} strokeWidth={2.25} aria-hidden="true" />{" "}
              Refresh
            </button>
          </div>
        }
      />

      <EmergencyStop
        isAdmin={isAdmin}
        onUnauthenticated={onUnauthenticated}
        onChanged={rollout.reload}
      />

      {showsChecklist(onboarding.data) ? (
        <GetStarted state={onboarding.data!} />
      ) : null}

      {cards.length > 0 ? <PostureRow cards={cards} /> : null}

      <div className="card needs" id="needs-you">
        <div className="needs-head">
          <h2 className="card-title">Needs you</h2>
          <span className="muted" style={{ fontSize: 12 }}>
            {needs.length === 0
              ? "nothing waiting on a decision"
              : `${needs.length} ${pluralize(needs.length, "item")} · worst first`}
          </span>
        </div>
        {needs.map((n) => (
          <Link key={n.key} to={n.href} className="needs-row">
            <Badge className="badge" data-tone={n.tone}>
              <span className="badge-dot" aria-hidden="true" />
              {n.label}
            </Badge>
            <span>
              <strong>{n.title}</strong> <span className="muted">{n.sub}</span>
            </span>
            <span className="needs-row-action">{n.action} →</span>
          </Link>
        ))}
      </div>

      <div className="tile-row">
        <StatTile
          label="New incidents"
          icon={<ShieldAlert size={16} strokeWidth={2} />}
          value={s.incidents_open}
          note={
            `${s.incidents_opened} opened ${rangeLabel(s.range)}` +
            (s.incidents_investigating > 0
              ? ` · ${s.incidents_investigating} under investigation`
              : "")
          }
        />
        <StatTile
          label={blockTileLabel(s.range, monitorOnly)}
          icon={<Ban size={16} strokeWidth={2} />}
          value={s.events_block_day}
          note={
            `of ${s.events_day.toLocaleString()} ${pluralize(s.events_day, "event")}` +
            (monitorOnly ? " · fleet is monitoring" : "")
          }
        />
        <StatTile
          label="Overdue"
          icon={<TimerOff size={16} strokeWidth={2} />}
          value={s.incidents_overdue}
          note={s.incidents_overdue > 0 ? "past SLA, still open" : "none"}
          attention={s.incidents_overdue > 0}
        />
        <StatTile
          label="Devices reporting"
          icon={<Laptop size={16} strokeWidth={2} />}
          value={`${reporting}/${enrolled}`}
          note={
            staleFleet
              ? "some have not checked in"
              : fleet
                ? "all checked in within a day"
                : "all checked in today"
          }
          attention={staleFleet}
        />
        <StatTile
          label="Quarantined"
          icon={<CloudOff size={16} strokeWidth={2} />}
          value={s.devices_quarantined}
          note={s.devices_quarantined > 0 ? "no contact for 60 days" : "none"}
          attention={s.devices_quarantined > 0}
        />
      </div>

      <div className="grid-3">
        <EventsTrend
          series={s.events_series}
          range={s.range}
          now={new Date(now)}
        />

        <RiskDistribution counts={s.risk_bands} />

        <div className="card">
          <h2 className="card-title">Protection</h2>
          <dl style={{ margin: 0, display: "grid", gap: 10 }}>
            <Row label="Enabled policies" value={String(s.policies_enabled)} />
            <Row
              label="Distributed bundle"
              value={
                s.bundle_version > 0 ? `v${s.bundle_version}` : "none published"
              }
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
                attention={rollout.data?.enforcement.disabled}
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
              <Link to="/policies">Review policies →</Link>
            </p>
          )}
        </div>
      </div>

      <div className="card" style={{ padding: 0 }}>
        <div style={{ padding: "16px 18px 12px" }}>
          <h2 className="card-title" style={{ margin: 0 }}>
            Newest open incidents
          </h2>
        </div>

        {top.length === 0 ? (
          <EmptyState>
            Nothing open. Either the fleet is quiet or nothing is being detected
            — check that a bundle is published.
          </EmptyState>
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

        {top.length > 0 ? (
          <div style={{ padding: "12px 18px" }}>
            <Link to="/incidents">All incidents →</Link>
          </div>
        ) : null}
      </div>
    </>
  );
}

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
 * Events over the chosen window: one line, labelled axes, two gridlines.
 *
 * A line rather than bars because the question it answers is "is today
 * unusual", which is a shape, and the y-axis is labelled because a sparkline
 * with no scale cannot tell twelve events from twelve hundred.
 */
function EventsTrend({
  series,
  range,
  now,
}: {
  series: number[];
  range: SummaryRange;
  now: Date;
}) {
  const W = 400;
  const H = 96;
  const scale = seriesScale(series);
  const line = seriesPath(series, scale.max, W, H);
  const ticks = seriesTicks(range, series.length, now);
  return (
    <div className="card">
      <div className="trend-head">
        <h2 className="card-title">Events, {rangeLabel(range)}</h2>
        <span className="muted" style={{ fontSize: 12 }}>
          {peakLabel(series, range, now)}
        </span>
      </div>
      <div className="trend">
        <div className="trend-axis" aria-hidden="true">
          <span>{scale.max.toLocaleString()}</span>
          <span>{scale.half.toLocaleString()}</span>
          <span>0</span>
        </div>
        <svg
          role="img"
          aria-label={seriesAlt(series, range, now)}
          viewBox={`0 0 ${W} ${H}`}
          preserveAspectRatio="none"
        >
          <line
            className="trend-grid"
            x1="0"
            y1={H / 2}
            x2={W}
            y2={H / 2}
            vectorEffect="non-scaling-stroke"
          />
          <line
            className="trend-base"
            x1="0"
            y1={H - 0.5}
            x2={W}
            y2={H - 0.5}
            vectorEffect="non-scaling-stroke"
          />
          {line ? (
            <>
              <path className="trend-area" d={`${line} L${W} ${H} L0 ${H} Z`} />
              <path
                className="trend-line"
                d={line}
                vectorEffect="non-scaling-stroke"
              />
            </>
          ) : null}
        </svg>
      </div>
      <div className="trend-ticks" aria-hidden="true">
        {ticks.map((t, i) => (
          <span key={i}>{t}</span>
        ))}
        <span>now</span>
      </div>
    </div>
  );
}

/** The Protection card's two less obvious rows (lib/protection.ts fleetMode
 *  counts live devices by their set mode; the stop is the card above). */
export const FLEET_MODE_HINT =
  "What the devices checking in are set to do: Enforcing when at least one is set to enforce and Monitoring when every one only records, while the Devices page shows which actually block.";
export const EMERGENCY_STOP_ROW_HINT =
  "The workspace-wide switch on the card at the top of this page: while it is engaged no agent blocks anything, and every agent keeps reporting.";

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
    <div style={{ display: "flex", justifyContent: "space-between", gap: 12 }}>
      <dt style={{ color: "var(--text-secondary)" }}>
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
          fontWeight: 550,
          fontVariantNumeric: "tabular-nums",
          color: attention ? "var(--critical-text)" : undefined,
        }}
      >
        {value}
      </dd>
    </div>
  );
}

/** The first-run checklist, on Home until every step is done. */
function GetStarted({
  state,
}: {
  state: NonNullable<Parameters<typeof checklist>[0]>;
}) {
  const steps = checklist(state);
  const done = steps.filter((x) => x.done).length;
  const next = steps.find((x) => !x.done);
  return (
    <section className="card get-started" aria-labelledby="get-started-title">
      <div className="get-started-head">
        <h2 className="card-title" id="get-started-title">
          Get started
        </h2>
        <span className="muted">
          {done} of {steps.length} done · about 15 minutes
        </span>
        <Link className="get-started-skip" to="/welcome">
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
      <ol className="get-started-steps">
        {steps.map((x, i) => (
          <li key={x.id} data-done={x.done} data-next={x === next}>
            <span className="get-started-n" aria-hidden="true">
              {x.done ? "✓" : i + 1}
            </span>
            <span className="get-started-text">
              <strong>{x.title}</strong>
              <span className="muted">
                {x.done ? x.detail || "Done" : x.sub}
              </span>
            </span>
            {x.done ? (
              <span className="sr-only">Done</span>
            ) : (
              <Link
                className={
                  x === next
                    ? buttonVariants({ variant: "default", size: "sm" })
                    : buttonVariants({ variant: "outline", size: "sm" })
                }
                to={x.href}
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

/** Four numbers that say how protected the workspace is, each a link to the
 *  list behind it. */
function PostureRow({ cards }: { cards: PostureCard[] }) {
  return (
    <div className="posture-row">
      {cards.map((c) => (
        <Link
          key={c.id}
          to={c.href}
          className="card posture-card"
          data-tone={c.tone}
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
