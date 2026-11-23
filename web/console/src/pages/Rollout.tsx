import { useState } from "react";
import { Link } from "react-router-dom";
import {
  api,
  type RolloutRow,
  type RolloutStatus,
  type SessionInfo,
} from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { emergencyStop } from "../lib/protection";
import { useAsync } from "../lib/useAsync";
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

  const isAdmin = session.role === "owner" || session.role === "admin";
  const data = status.data;

  const rollBack = (row: RolloutRow, note: string) =>
    act("rollback", async () => {
      const result = await api.rollbackRollout(row.id, note);
      return `Rolled back: v${result.version} carries v${result.restored_from}'s content and starts at the pilot ring. v${row.bundle_version} is no longer offered to devices that have not taken it.`;
    });
  // A halted rollout is no longer "active", but it is the one most likely to
  // need rolling back: offer it while nothing newer has been published.
  const halted = data?.active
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
          {data.active ? (
            <ActiveRollout
              data={data}
              isAdmin={isAdmin}
              busy={busy}
              onPromote={(force) =>
                act("promote", async () => {
                  const result = await api.promoteRollout(
                    data.active!.id,
                    force,
                  );
                  return `Bundle v${data.active!.bundle_version} is now at the ${result.ring_name} ring.`;
                })
              }
              onHalt={(reason) =>
                act("halt", async () => {
                  await api.haltRollout(data.active!.id, reason);
                  return `Rollout halted. Rings that already have v${data.active!.bundle_version} keep it until you roll back or publish again.`;
                })
              }
              onRollBack={(note) => rollBack(data.active!, note)}
            />
          ) : null}
          {halted ? (
            <HaltedRollout
              row={halted}
              isAdmin={isAdmin}
              busy={busy}
              onRollBack={(note) => rollBack(halted, note)}
            />
          ) : null}
          <RingLadder data={data} />
        </div>
        <div className="split-aside">
          <StopState state={data.enforcement} />
        </div>
      </div>

      <RolloutHistory data={data} />
    </>
  );
}

/* --- The emergency stop, read-only here ---------------------------------- */

function StopState({ state }: { state: RolloutStatus["enforcement"] }) {
  const badge = emergencyStop(state)!;
  return (
    <div className={state.disabled ? "card card-alarm" : "card"}>
      <h2 className="card-title">Emergency stop</h2>
      <p style={{ margin: 0 }}>
        <span className="badge" data-tone={badge.tone}>
          <span className="badge-dot" aria-hidden="true" />
          {badge.label}
        </span>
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
        <button
          type="button"
          className="button button-danger"
          onClick={() => setOpen(true)}
          disabled={busy !== undefined}
        >
          Roll back to v{row.rollback_to}
        </button>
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
 * the state written out beside it rather than a colour ramp. Device counts are
 * the numbers next to it — an empty canary ring and a healthy canary ring must
 * not look the same.
 */
function RingLadder({ data }: { data: RolloutStatus }) {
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
            <th className="num">Devices</th>
            <th>Share of fleet</th>
            <th>Current bundle</th>
          </tr>
        </thead>
        <tbody>
          {data.rings.map((ring) => {
            const reached = ring.ring <= reachedThrough;
            const share = total === 0 ? 0 : (ring.devices / total) * 100;
            return (
              <tr key={ring.ring}>
                <td data-label="Ring" data-wide>
                  {ring.name}
                  {ring.pinned > 0 ? (
                    <span className="muted"> · {ring.pinned} pinned</span>
                  ) : null}
                </td>
                <td data-label="Devices" className="num">
                  {ring.devices}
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
                  <span className="muted"> {share.toFixed(0)}%</span>
                </td>
                <td data-label="Current bundle">
                  <span
                    className="badge"
                    data-tone={reached ? "good" : "neutral"}
                  >
                    <span className="badge-dot" aria-hidden="true" />
                    {reached ? "delivered" : "waiting"}
                  </span>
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

function ActiveRollout({
  data,
  isAdmin,
  busy,
  onPromote,
  onHalt,
  onRollBack,
}: {
  data: RolloutStatus;
  isAdmin: boolean;
  busy: string | undefined;
  onPromote: (force: boolean) => void;
  onHalt: (reason: string) => void;
  onRollBack: (note: string) => void;
}) {
  const active = data.active!;
  const assessment = data.assessment;
  const health = assessment?.health;

  return (
    <div className="card">
      <h2 className="card-title">
        Bundle v{active.bundle_version} · {active.ring_name}
      </h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        In this ring since{" "}
        <span title={absoluteTime(active.ring_entered_at)}>
          {relativeTime(active.ring_entered_at)}
        </span>
        . Started{" "}
        <span title={absoluteTime(active.started_at)}>
          {relativeTime(active.started_at)}
        </span>
        .
      </p>

      {assessment ? (
        <Notice tone={assessment.promote ? "success" : "warning"}>
          {assessment.promote
            ? `Ready to widen: ${assessment.reason}.`
            : assessment.soaked
              ? `Held back: ${assessment.reason}.`
              : `Waiting: ${assessment.reason}.`}
        </Notice>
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
            <div className="tile-label">Peak memory</div>
            <div className="tile-value">
              {Math.round(health.max_rss_bytes / (1 << 20))} MB
            </div>
            <div className="tile-note">
              {health.avg_cpu_percent.toFixed(1)}% CPU average
            </div>
          </div>
        </div>
      ) : null}

      {isAdmin ? (
        <RolloutControls
          row={active}
          canPromoteCleanly={assessment?.promote !== false}
          soaked={assessment?.soaked ?? false}
          busy={busy}
          onPromote={onPromote}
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

function RolloutControls({
  row,
  canPromoteCleanly,
  soaked,
  busy,
  onPromote,
  onHalt,
  onRollBack,
}: {
  row: RolloutRow;
  canPromoteCleanly: boolean;
  soaked: boolean;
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
        <button
          className="button button-primary"
          onClick={() => onPromote(false)}
          disabled={busy !== undefined || needsForce}
        >
          {busy === "promote" ? "Promoting…" : "Promote to the next ring"}
        </button>
        <button
          className="button"
          onClick={() => setHalting((open) => !open)}
          disabled={busy !== undefined}
        >
          Halt this rollout
        </button>
      </div>

      {needsForce ? (
        <p className="tile-note attention" style={{ marginTop: 8 }}>
          The fleet's health is over a threshold. Promoting anyway is recorded
          as an override in the audit log.{" "}
          <button
            className="button button-small button-danger"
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
            <input
              id="halt-reason"
              className="input"
              type="text"
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              placeholder="e.g. agents restarting on the finance laptops"
            />
          </div>
          <button className="button button-danger" type="submit">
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
                  <span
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
                  </span>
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
