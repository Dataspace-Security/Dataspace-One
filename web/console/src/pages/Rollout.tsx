import { useState } from "react";
import { Link } from "react-router-dom";
import {
  api,
  type DeviceGroup,
  type RollingRollout,
  type RolloutImpact,
  type RolloutRow,
  type RolloutStatus,
  type RolloutWindow,
  type SessionInfo,
} from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { emergencyStop } from "../lib/protection";
import {
  hhmm,
  impactComparison,
  METRIC_LABEL,
  parseHHMM,
  perDeviceDay,
  ringCutoffHint,
  ringShareLabel,
  rolloutState,
  SPEED_INFO,
  WEEKDAYS,
  windowSummary,
} from "../lib/stages";
import { useAsync } from "../lib/useAsync";
import { AgentVersionCard } from "../components/AgentVersionCard";
import { RingAwaitingDevices } from "../components/RingAwaitingDevices";
import {
  PROMOTE_BUNDLE_THROUGH_RINGS_HINT,
  PromoteThroughRingsButton,
  canWalkRings,
  walkNotice,
} from "../components/PromoteThroughRings";
import { Badge } from "@/components/ui/badge";
import { Hint } from "@/components/ui/hint";
import { Input } from "@/components/ui/input";
import { Button, buttonVariants } from "@/components/ui/button";
import {
  ConfirmReason,
  EmptyState,
  Loading,
  Notice,
  PageHead,
} from "../components/ui";

/**
 * Staged rollout (ADR-0004 §3).
 *
 * How far the current policy bundle has spread, whether it may widen, and the
 * three things an operator can do about it: promote it, halt it, or roll it
 * back to the version before. The emergency stop is not here any more -- it
 * is one control, on the Overview -- but its state is, because it is the
 * first thing to rule out when a rollout looks wrong.
 */
export function Rollout({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  // Thirty seconds: a rollout moves on a half-hour soak, so this is fast enough
  // to watch a promotion land and slow enough not to poll a fleet's health into
  // the ground.
  const status = useAsync(() => api.rolloutStatus(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  const [error, setError] = useState<string | undefined>();
  const [notice, setNotice] = useState<string | undefined>();
  const [busy, setBusy] = useState<string | undefined>();
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });

  const isAdmin = session.role === "owner" || session.role === "admin";
  const data = status.data;
  // Every scope rolls on its own; a server from before that sends only the
  // newest as "active".
  const rolling: RollingRollout[] =
    data?.rolling ??
    (data?.active ? [{ ...data.active, assessment: data.assessment }] : []);

  const rollBack = (row: RolloutRow, note: string) =>
    act("rollback", async () => {
      const result = await api.rollbackRollout(row.id, note);
      return `Rolled back: v${result.version} carries v${result.restored_from}'s content and starts at the pilot ring. v${row.bundle_version} is no longer offered to devices that have not taken it.`;
    });
  // A halted rollout is no longer "active", but it is the one most likely to
  // need rolling back: offer it while nothing newer has been published.
  const halted =
    rolling.length > 0
      ? undefined
      : (data?.recent ?? []).find(
          (r) => r.status === "halted" && r.rollback_to !== undefined,
        );

  const act = async (label: string, fn: () => Promise<string>) => {
    setBusy(label);
    setError(undefined);
    setNotice(undefined);
    try {
      setNotice(await fn());
      status.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(undefined);
    }
  };

  if (status.loading && !data) return <Loading />;
  if (status.error && !data) return <Notice>{status.error}</Notice>;
  if (!data) return null;

  return (
    <>
      <PageHead
        title="Policy rollout"
        subtitle="Every bundle starts on the pilot machines and widens only if the fleet's own telemetry says it is safe."
      />

      {error ? <Notice>{error}</Notice> : null}
      {notice ? <Notice tone="success">{notice}</Notice> : null}

      <div className="split-layout">
        <div className="split-main">
          {rolling.map((row) => (
            <ActiveRollout
              key={row.id}
              row={row}
              scope={scopeLabel(groups.data ?? [], row.device_group_id)}
              isAdmin={isAdmin}
              canPromote={data.can_promote ?? isAdmin}
              busy={busy}
              onPromote={(force) =>
                act("promote", async () => {
                  const result = await api.promoteRollout(row.id, force);
                  return `Bundle v${row.bundle_version} is now at the ${result.ring_name} ring.`;
                })
              }
              onPromoteAll={() =>
                act("promote-all", async () =>
                  walkNotice(
                    `Bundle v${row.bundle_version}`,
                    await api.promoteRolloutThroughRings(row.id),
                  ),
                )
              }
              onHalt={(reason) =>
                act("halt", async () => {
                  await api.haltRollout(row.id, reason);
                  return `Rollout halted. Rings that already have v${row.bundle_version} keep it until you roll back or publish again.`;
                })
              }
              onRollBack={(note) => rollBack(row, note)}
            />
          ))}
          {halted ? (
            <HaltedRollout
              row={halted}
              isAdmin={isAdmin}
              busy={busy}
              onRollBack={(note) => rollBack(halted, note)}
            />
          ) : null}
          <RingLadder data={data} />
          <AgentVersionCard
            isAdmin={isAdmin}
            onUnauthenticated={onUnauthenticated}
          />
        </div>
        <div className="split-aside">
          <PromotionWindow
            isAdmin={isAdmin}
            onUnauthenticated={onUnauthenticated}
            onChanged={status.reload}
          />
          <StopState state={data.enforcement} />
        </div>
      </div>

      <RolloutHistory data={data} />
    </>
  );
}

/* --- When rollouts may widen ---------------------------------------------- */

function PromotionWindow({
  isAdmin,
  onUnauthenticated,
  onChanged,
}: {
  isAdmin: boolean;
  onUnauthenticated: () => void;
  onChanged: () => void;
}) {
  const win = useAsync(() => api.rolloutWindow(), [], {
    refreshMs: 60_000,
    onUnauthenticated,
  });
  const [editing, setEditing] = useState(false);
  const w = win.data;
  if (!w) return null;
  const frozen = !!w.freeze_until && new Date(w.freeze_until) > new Date();

  return (
    <div className="card" style={{ marginBottom: 16 }}>
      <h2 className="card-title">Promotion window</h2>
      <Badge
        className="badge"
        data-tone={w.open_now ? "good" : frozen ? "critical" : "warning"}
      >
        <span className="badge-dot" aria-hidden="true" />
        {w.open_now ? "Open now" : frozen ? "Frozen" : "Closed now"}
      </Badge>
      <p className="tile-note" style={{ marginTop: 8 }}>
        {windowSummary(w)}
        {frozen
          ? ` Frozen until ${absoluteTime(w.freeze_until!)}${w.freeze_reason ? `: ${w.freeze_reason}` : ""}.`
          : ""}
        {!w.open_now && w.opens_at
          ? ` Next opens ${relativeTime(w.opens_at)}.`
          : ""}{" "}
        New bundles still start at the pilot ring, and you can promote by hand
        at any time{frozen ? " (during a freeze, with Promote anyway)" : ""}.
        Emergency rollouts ignore the window.
      </p>
      {isAdmin && !editing ? (
        <button
          className={buttonVariants({ variant: "outline", size: "sm" })}
          onClick={() => setEditing(true)}
        >
          Change
        </button>
      ) : null}
      {editing ? (
        <WindowForm
          initial={w}
          onCancel={() => setEditing(false)}
          onSaved={() => {
            setEditing(false);
            win.reload();
            onChanged();
          }}
        />
      ) : null}
    </div>
  );
}

function WindowForm({
  initial,
  onCancel,
  onSaved,
}: {
  initial: RolloutWindow;
  onCancel: () => void;
  onSaved: () => void;
}) {
  const [enabled, setEnabled] = useState(initial.enabled);
  const [days, setDays] = useState(initial.days || 31);
  const [start, setStart] = useState(hhmm(initial.start_minute));
  const [end, setEnd] = useState(hhmm(initial.end_minute));
  const [zone, setZone] = useState(
    initial.updated_at
      ? initial.timezone
      : Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC",
  );
  const [freeze, setFreeze] = useState(
    initial.freeze_until ? initial.freeze_until.slice(0, 10) : "",
  );
  const [reason, setReason] = useState(initial.freeze_reason ?? "");
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);

  const save = async () => {
    const s = parseHHMM(start);
    const e = parseHHMM(end);
    if (s === undefined || e === undefined || s >= e) {
      setError("Give the window a start before its end, as HH:MM.");
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      await api.setRolloutWindow({
        enabled,
        start_minute: s,
        end_minute: e,
        days,
        timezone: zone.trim(),
        // The freeze lasts through the chosen day, in the window's zone's
        // terms as near as a date input allows: until the next midnight UTC.
        freeze_until: freeze
          ? new Date(`${freeze}T23:59:59Z`).toISOString()
          : undefined,
        freeze_reason: freeze ? reason.trim() : undefined,
      });
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="window-form">
      {error ? <Notice>{error}</Notice> : null}
      <label className="checkbox-row">
        <input
          type="checkbox"
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
        />
        Only widen rollouts automatically inside a window
      </label>
      <fieldset className="day-picker" disabled={!enabled}>
        <legend>Days</legend>
        {WEEKDAYS.map((d, i) => (
          <label key={d} className="day-chip" data-on={!!(days & (1 << i))}>
            <input
              type="checkbox"
              checked={!!(days & (1 << i))}
              onChange={(e) =>
                setDays(e.target.checked ? days | (1 << i) : days & ~(1 << i))
              }
            />
            {d}
          </label>
        ))}
      </fieldset>
      <div className="window-times">
        <div className="field" style={{ margin: 0 }}>
          <label htmlFor="window-start">From</label>
          <Input
            id="window-start"
            value={start}
            disabled={!enabled}
            onChange={(e) => setStart(e.target.value)}
          />
        </div>
        <div className="field" style={{ margin: 0 }}>
          <label htmlFor="window-end">Until</label>
          <Input
            id="window-end"
            value={end}
            disabled={!enabled}
            onChange={(e) => setEnd(e.target.value)}
          />
        </div>
      </div>
      <div className="field" style={{ margin: 0 }}>
        <label htmlFor="window-zone">Timezone</label>
        <Input
          id="window-zone"
          value={zone}
          disabled={!enabled}
          onChange={(e) => setZone(e.target.value)}
          placeholder="Asia/Kolkata"
        />
      </div>
      <div className="field" style={{ margin: 0 }}>
        <label htmlFor="window-freeze">
          Freeze all promotion until (optional)
        </label>
        <Input
          id="window-freeze"
          type="date"
          value={freeze}
          onChange={(e) => setFreeze(e.target.value)}
        />
      </div>
      {freeze ? (
        <div className="field" style={{ margin: 0 }}>
          <label htmlFor="window-reason">Why</label>
          <Input
            id="window-reason"
            value={reason}
            maxLength={500}
            onChange={(e) => setReason(e.target.value)}
            placeholder="e.g. quarter-end close"
          />
        </div>
      ) : null}
      <div className="triage-actions">
        <button
          className={buttonVariants({ variant: "default", size: "sm" })}
          onClick={save}
          disabled={busy || (enabled && days === 0)}
        >
          {busy ? "Saving…" : "Save"}
        </button>
        <button
          className={buttonVariants({ variant: "outline", size: "sm" })}
          onClick={onCancel}
          disabled={busy}
        >
          Cancel
        </button>
      </div>
    </div>
  );
}

/* --- The emergency stop, read-only here ---------------------------------- */

function StopState({ state }: { state: RolloutStatus["enforcement"] }) {
  const badge = emergencyStop(state)!;
  return (
    <div className={state.disabled ? "card card-alarm" : "card"}>
      <h2 className="card-title">Emergency stop</h2>
      <p style={{ margin: 0 }}>
        <Badge className="badge" data-tone={badge.tone}>
          <span className="badge-dot" aria-hidden="true" />
          {badge.label}
        </Badge>
      </p>
      <p className="tile-note">
        {state.disabled
          ? `Nothing is being blocked anywhere, whatever this rollout delivers${state.reason ? `. Reason given: ${state.reason}` : ""}.`
          : "When engaged, it stops all blocking across the fleet within one heartbeat. Use it when enforcement itself is the incident; to undo one bundle, roll it back instead."}{" "}
        <Link to="/#emergency">
          {state.disabled
            ? "Release it on the Overview"
            : "It is on the Overview"}
        </Link>
        .
      </p>
    </div>
  );
}

/* --- Roll back ------------------------------------------------------------- */

function RollBackControl({
  row,
  busy,
  onRollBack,
}: {
  row: RolloutRow;
  busy: string | undefined;
  onRollBack: (note: string) => void;
}) {
  const [open, setOpen] = useState(false);
  if (row.rollback_to === undefined) {
    return (
      <p className="tile-note">
        v{row.bundle_version} is the first bundle published for this scope, so
        there is no earlier version to roll back to. Halt it, or disable the
        policy and publish.
      </p>
    );
  }
  return (
    <>
      {!open ? (
        <Button
          variant="destructive-outline"
          onClick={() => setOpen(true)}
          disabled={busy !== undefined}
        >
          Roll back to v{row.rollback_to}
        </Button>
      ) : (
        <ConfirmReason
          title={`Roll back v${row.bundle_version}?`}
          body={`v${row.bundle_version}'s rollout stops and it is offered to no more devices. v${row.rollback_to}'s content is published as a new version and starts at the pilot ring, then canary, like any publish: agents only accept a newer version, so devices that already took v${row.bundle_version} move off it as the new one reaches their ring.`}
          confirmLabel={`Roll back to v${row.rollback_to}`}
          busy={busy === "rollback"}
          onConfirm={(note) => {
            onRollBack(note);
            setOpen(false);
          }}
          onCancel={() => setOpen(false)}
        />
      )}
    </>
  );
}

function HaltedRollout({
  row,
  isAdmin,
  busy,
  onRollBack,
}: {
  row: RolloutRow;
  isAdmin: boolean;
  busy: string | undefined;
  onRollBack: (note: string) => void;
}) {
  return (
    <div className="card card-alarm">
      <h2 className="card-title">
        Bundle v{row.bundle_version} · halted at the {row.ring_name} ring
      </h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        {row.halt_reason ? `${row.halt_reason}. ` : ""}Rings it already reached
        keep it until it is rolled back or something newer is published.
      </p>
      {isAdmin ? (
        <RollBackControl row={row} busy={busy} onRollBack={onRollBack} />
      ) : (
        <p className="tile-note">Rolling back requires an admin role.</p>
      )}
    </div>
  );
}

/* --- The ring ladder ------------------------------------------------------ */

/**
 * How far the current bundle has spread, ring by ring.
 *
 * "Reached" is a state, not a magnitude, so it is a filled/unfilled track with
 * the state written out beside it rather than a colour ramp. Each ring is
 * labelled with its device count and its real share of the fleet — an empty
 * canary ring and a healthy canary ring must not look the same, and a ring's
 * hash cutoff (in its Hint) is not its share.
 */
export function RingLadder({ data }: { data: RolloutStatus }) {
  const reachedThrough = data.active
    ? data.active.ring
    : (data.recent ?? []).find((r) => r.status === "complete")
      ? 4
      : -1;
  const total = data.rings.reduce((sum, r) => sum + r.devices, 0);

  return (
    <div className="card">
      <h2 className="card-title">Rings</h2>
      <table className="ring-table table-cards">
        <thead>
          <tr>
            <th>Ring</th>
            <th>Share of fleet</th>
            <th>Current bundle</th>
          </tr>
        </thead>
        <tbody>
          {data.rings.map((ring) => {
            const reached = ring.ring <= reachedThrough;
            const share = total === 0 ? 0 : (ring.devices / total) * 100;
            const label = ringShareLabel(ring, total);
            const hint = ringCutoffHint(ring.ring);
            return (
              <tr key={ring.ring}>
                <td data-label="Ring" data-wide>
                  {hint ? (
                    <Hint text={hint}>
                      <span className="cursor-help" tabIndex={0}>
                        {label}
                      </span>
                    </Hint>
                  ) : (
                    label
                  )}
                  {ring.pinned > 0 ? (
                    <span className="muted"> · {ring.pinned} pinned</span>
                  ) : null}
                </td>
                <td data-label="Share of fleet">
                  <span className="ring-track" aria-hidden="true">
                    <span
                      className="ring-fill"
                      style={{
                        width: `${Math.max(share, share > 0 ? 2 : 0)}%`,
                      }}
                    />
                  </span>
                </td>
                <td data-label="Current bundle">
                  <Badge
                    className="badge"
                    data-tone={reached ? "good" : "neutral"}
                  >
                    <span className="badge-dot" aria-hidden="true" />
                    {reached ? "delivered" : "waiting"}
                  </Badge>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <p className="tile-note" style={{ marginTop: 12 }}>
        A device's ring is derived from its id and does not change between
        releases, so a clean canary means the same machines were clean again.
        The pilot ring is filled by hand from the Devices page.
      </p>
    </div>
  );
}

/* --- The active rollout --------------------------------------------------- */

function scopeLabel(groups: readonly DeviceGroup[], id?: string): string {
  if (!id) return "All devices";
  return groups.find((g) => g.ID === id)?.Name ?? "a device group";
}

/** Pilot, canary, early, broad and general (store.MaxRing + 1). */
const ROLLOUT_RINGS = 5;

function ActiveRollout({
  row,
  scope,
  isAdmin,
  canPromote,
  busy,
  onPromote,
  onPromoteAll,
  onHalt,
  onRollBack,
}: {
  row: RollingRollout;
  scope: string;
  isAdmin: boolean;
  canPromote: boolean;
  busy: string | undefined;
  onPromote: (force: boolean) => void;
  onPromoteAll: () => void;
  onHalt: (reason: string) => void;
  onRollBack: (note: string) => void;
}) {
  const assessment = row.assessment;
  const health = assessment?.health;
  const state = rolloutState(row);
  const speed = row.speed ?? "standard";

  return (
    <div className="card">
      <h2 className="card-title">
        Bundle v{row.bundle_version} · {scope} · {row.ring_name}
        {speed !== "standard" ? (
          <Badge
            className="badge"
            data-tone={speed === "emergency" ? "critical" : "info"}
            title={SPEED_INFO[speed].description}
            style={{ marginLeft: 8 }}
          >
            <span className="badge-dot" aria-hidden="true" />
            {SPEED_INFO[speed].label}
          </Badge>
        ) : null}
      </h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        In this ring since{" "}
        <span title={absoluteTime(row.ring_entered_at)}>
          {relativeTime(row.ring_entered_at)}
        </span>
        . Started{" "}
        <span title={absoluteTime(row.started_at)}>
          {relativeTime(row.started_at)}
        </span>
        .
      </p>

      {assessment?.awaiting_devices ? (
        <RingAwaitingDevices
          ringName={row.ring_name}
          reportingNeeded={assessment.reporting_needed}
          canPromote={canPromote}
          busy={busy !== undefined}
          onPromote={() => onPromote(false)}
        />
      ) : assessment ? (
        <Notice tone={state.tone}>{state.text}</Notice>
      ) : null}

      {health ? (
        <div className="tile-row" style={{ marginBottom: 0 }}>
          <div className="tile">
            <div className="tile-label">On this bundle</div>
            <div className="tile-value">{health.on_version}</div>
            <div className="tile-note">
              of {health.devices} in the ring · {health.reporting} reporting
            </div>
          </div>
          <div className="tile">
            <div className="tile-label">Agents that crashed</div>
            <div className="tile-value">{health.crashed_devices}</div>
            <div
              className={
                health.crashed_devices > 0 ? "tile-note attention" : "tile-note"
              }
            >
              {health.total_crashes} crashes in total
            </div>
          </div>
          <div className="tile">
            <div className="tile-label">Verdict timeouts</div>
            <div className="tile-value">{health.verdict_timeouts}</div>
            <div className="tile-note">a timeout fails open</div>
          </div>
          <div className="tile">
            <div className="tile-label">Able to block</div>
            <div className="tile-value">
              {health.enforcing
                ? `${health.blocking ?? 0}/${health.enforcing}`
                : "—"}
            </div>
            <div
              className={
                health.enforcing &&
                (health.blocking ?? 0) < health.enforcing * 0.8
                  ? "tile-note attention"
                  : "tile-note"
              }
            >
              {health.enforcing
                ? "enforcing devices with the hook attached"
                : "no device here is set to enforce"}
            </div>
          </div>
          <div className="tile">
            <div className="tile-label">Peak memory</div>
            <div className="tile-value">
              {health.on_version > 0
                ? `${Math.round(health.max_rss_bytes / (1 << 20))} MB`
                : "—"}
            </div>
            <div className="tile-note">
              {health.on_version > 0
                ? `${health.avg_cpu_percent.toFixed(1)}% CPU average`
                : "no device has taken this bundle yet"}
            </div>
          </div>
        </div>
      ) : null}

      {assessment?.impact ? <ImpactTable impact={assessment.impact} /> : null}

      {isAdmin ? (
        <RolloutControls
          row={row}
          showPromote={!(assessment?.awaiting_devices && canPromote)}
          showPromoteAll={canPromote && canWalkRings(row.ring, ROLLOUT_RINGS)}
          canPromoteCleanly={
            assessment?.promote !== false ||
            !!assessment?.awaiting_devices ||
            (!!assessment?.outside_window && !assessment.frozen)
          }
          soaked={assessment?.soaked ?? false}
          held={assessment?.hold ?? false}
          frozen={assessment?.frozen ?? false}
          busy={busy}
          onPromote={onPromote}
          onPromoteAll={onPromoteAll}
          onHalt={onHalt}
          onRollBack={onRollBack}
        />
      ) : (
        <p className="tile-note">
          Promoting, halting or rolling back a rollout requires an admin role.
        </p>
      )}
    </div>
  );
}

/** What devices on this bundle do, against the same ring on the versions
 *  before it: the policy-impact gate's reading. */
function ImpactTable({ impact }: { impact: RolloutImpact }) {
  if (!impact.checked)
    return (
      <p className="tile-note" style={{ marginTop: 12 }}>
        Policy impact not checked: {impact.skipped}.
      </p>
    );
  return (
    <div className="impact-gate">
      <h3 className="card-title">Policy impact in this ring</h3>
      <table className="table-cards">
        <thead>
          <tr>
            <th>Measure</th>
            <th className="num">Count</th>
            <th className="num">Per device / day</th>
            <th className="num">Before</th>
          </tr>
        </thead>
        <tbody>
          {(impact.metrics ?? []).map((m) => (
            <tr key={m.name} data-tripped={m.tripped || undefined}>
              <td data-label="Measure" data-wide>
                <div>{METRIC_LABEL[m.name] ?? m.name}</div>
                {m.tripped ? (
                  <Badge className="badge" data-tone="warning">
                    <span className="badge-dot" aria-hidden="true" />
                    {impactComparison(m)}
                  </Badge>
                ) : (
                  <span className="tile-note" style={{ margin: 0 }}>
                    {impactComparison(m)}
                  </span>
                )}
              </td>
              <td data-label="Count" className="num">
                {m.count.toLocaleString()}
              </td>
              <td data-label="Per device / day" className="num">
                {perDeviceDay(m.rate)}
              </td>
              <td data-label="Before (7 days)" className="num">
                {perDeviceDay(m.baseline_rate)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="tile-note">
        "Before" is the same ring on earlier versions over the 7 days before
        this rollout started. A measure more than three times that rate, and
        above a small floor, holds the rollout for review instead of widening
        it.
      </p>
    </div>
  );
}

function RolloutControls({
  row,
  showPromote,
  showPromoteAll,
  canPromoteCleanly,
  soaked,
  held,
  frozen,
  busy,
  onPromote,
  onPromoteAll,
  onHalt,
  onRollBack,
}: {
  row: RolloutRow;
  /** "Promote through all remaining rings": once the pilot ring has passed
   *  and a later ring is left, for a caller who may promote. */
  showPromoteAll: boolean;
  onPromoteAll: () => void;
  /** False when "Promote now" is already offered above (a ring waiting for
   *  reporting devices), so the card has one promote button, not two. */
  showPromote: boolean;
  canPromoteCleanly: boolean;
  soaked: boolean;
  held: boolean;
  frozen: boolean;
  busy: string | undefined;
  onPromote: (force: boolean) => void;
  onHalt: (reason: string) => void;
  onRollBack: (note: string) => void;
}) {
  const [halting, setHalting] = useState(false);
  const [reason, setReason] = useState("");

  // Overriding a health failure is a separate, deliberate act. Overriding an
  // unelapsed soak is not: the operator watching is the evidence.
  const needsForce = soaked && !canPromoteCleanly;

  return (
    <div style={{ marginTop: 16 }}>
      <div className="rollout-actions">
        {showPromote ? (
          <button
            className={buttonVariants({ variant: "default" })}
            onClick={() => onPromote(false)}
            disabled={busy !== undefined || needsForce}
          >
            {busy === "promote" ? "Promoting…" : "Promote to the next ring"}
          </button>
        ) : null}
        {showPromoteAll ? (
          <PromoteThroughRingsButton
            hint={PROMOTE_BUNDLE_THROUGH_RINGS_HINT}
            busy={busy === "promote-all"}
            disabled={busy !== undefined}
            onClick={onPromoteAll}
          />
        ) : null}
        <button
          className={buttonVariants({ variant: "outline" })}
          onClick={() => setHalting((open) => !open)}
          disabled={busy !== undefined}
        >
          Halt this rollout
        </button>
      </div>

      {needsForce ? (
        <p className="tile-note attention" style={{ marginTop: 8 }}>
          {frozen
            ? "Promotion is frozen. Promoting anyway is recorded as an override in the audit log."
            : held
              ? "Policy impact is well above earlier versions. If that is what this change was meant to do, promote it anyway; it is recorded as an override in the audit log."
              : "The fleet's health is over a threshold. Promoting anyway is recorded as an override in the audit log."}{" "}
          <button
            className={buttonVariants({ variant: "destructive", size: "sm" })}
            onClick={() => onPromote(true)}
            disabled={busy !== undefined}
          >
            Promote anyway
          </button>
        </p>
      ) : null}

      {halting ? (
        <form
          className="inline-form"
          style={{ marginTop: 12 }}
          onSubmit={(event) => {
            event.preventDefault();
            onHalt(reason.trim() || "halted from the console");
            setHalting(false);
            setReason("");
          }}
        >
          <div className="field" style={{ margin: 0, flex: 1 }}>
            <label htmlFor="halt-reason">What did you see?</label>
            <Input
              id="halt-reason"
              type="text"
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              placeholder="e.g. agents restarting on the finance laptops"
            />
          </div>
          <button className={buttonVariants({ variant: "destructive" })} type="submit">
            Halt
          </button>
        </form>
      ) : null}

      <p className="tile-note" style={{ marginTop: 12 }}>
        Halting stops the bundle spreading further; rings that already received
        it keep it. Rolling back also stops it, and publishes the version before
        it again as a new version.
      </p>
      <div style={{ marginTop: 12 }}>
        <RollBackControl row={row} busy={busy} onRollBack={onRollBack} />
      </div>
    </div>
  );
}

/* --- History -------------------------------------------------------------- */

function RolloutHistory({ data }: { data: RolloutStatus }) {
  const rows = data.recent ?? [];

  return (
    <div className="table-wrap">
      {rows.length === 0 ? (
        <EmptyState>
          No bundle has been published yet, so nothing is rolling out.
        </EmptyState>
      ) : (
        <table className="table-cards">
          <thead>
            <tr>
              <th className="num">Bundle</th>
              <th>Status</th>
              <th>Reached</th>
              <th>Started</th>
              <th>Note</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.id}>
                <td data-label="Bundle" className="num">
                  v{row.bundle_version}
                </td>
                <td data-label="Status">
                  <Badge
                    className="badge"
                    data-tone={
                      row.status === "complete"
                        ? "good"
                        : row.status === "rolling" ||
                            row.status === "superseded"
                          ? "neutral"
                          : "critical"
                    }
                    title={
                      row.status === "superseded"
                        ? "A newer bundle was published before this one finished rolling out; the newer one carries every rule this one did."
                        : undefined
                    }
                  >
                    <span className="badge-dot" aria-hidden="true" />
                    {row.status === "superseded"
                      ? "superseded by a newer bundle"
                      : row.status === "rolled_back"
                        ? "rolled back"
                        : row.status}
                  </Badge>
                </td>
                <td data-label="Reached" className="muted">
                  {row.status === "complete" ? "every ring" : row.ring_name}
                </td>
                <td
                  data-label="Started"
                  className="muted"
                  title={absoluteTime(row.started_at)}
                >
                  {relativeTime(row.started_at)}
                </td>
                <td data-label="Note" data-wide className="muted">
                  {row.halt_reason ?? "—"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
