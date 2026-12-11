import { useState } from "react";
import { agentSecurityDetailApi } from "../lib/api-p8";
import { UpdateModeControl } from "../pages/securityExtras";
import {
  AGENT_SPEED_INFO,
  AGENT_SPEEDS,
  agentPromoteImpact,
  agentRingRows,
  agentUpdateApi,
  agentUpdateState,
  autoUpdateLine,
  managedFor,
  notSeenRingNote,
  startableVersions,
  type AgentUpdateActive,
  type AgentUpdateRow,
  type AgentUpdateSpeed,
  type AgentUpdateStatus,
} from "../lib/agentUpdate";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { ConfirmReason, Notice, Switch } from "./ui";
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  PROMOTE_AGENT_THROUGH_RINGS_HINT,
  PromoteThroughRingsButton,
  canWalkRings,
  walkNotice,
} from "./PromoteThroughRings";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Hint } from "@/components/ui/hint";
import { waitingForApproval } from "../lib/api-p8";

/** The update controls' tooltips (agentupdate.PromoteByHand, Rollback and
 *  HaltAgentUpdate): a promote by hand skips the soak and an open window,
 *  never a failed health check or a freeze without force. */
export const PROMOTE_HINT =
  "Offers this version to the next ring now, even before the soak ends or outside the promotion window; a failed health check or a freeze needs Promote anyway instead.";
export const PROMOTE_ANYWAY_HINT =
  "Widens this update to the next ring despite the failed health check or the freeze, and the audit log records the promotion as forced.";
export const HALT_HINT =
  "Asks what you saw, then stops this update widening to any further ring; devices that already took it keep it until you roll back.";
// Maps the domain tone names (lib/*.ts) onto shadcn badge variants, so a
// status badge keeps its meaning on the new primitives.
function badgeVariant(
  tone: string,
): "success" | "warning" | "destructive" | "muted" | "secondary" | "info" {
  switch (tone) {
    case "good":
    case "success":
      return "success";
    case "warning":
    case "serious":
      return "warning";
    case "critical":
      return "destructive";
    case "info":
      return "info";
    default:
      return "muted";
  }
}

/**
 * "Agent version", on Publish & rollout: which agent versions the fleet runs
 * ring by ring, and a new version rolled out through the same rings as
 * policy -- pilot first, an hour's soak in each, halting on its own when the
 * devices that took it fail to come back.
 *
 * Reading is open to everyone who can read rollouts; starting, promoting,
 * halting and rolling back need rollout.manage, the same as a policy
 * rollout, and every one is audited.
 */
export function AgentVersionCard({
  isAdmin,
  onUnauthenticated,
}: {
  isAdmin: boolean;
  onUnauthenticated?: () => void;
}) {
  const status = useAsync(() => agentUpdateApi.status(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  const detail = useAsync(() => agentSecurityDetailApi.get(), [], {
    onUnauthenticated,
  });
  const [busy, setBusy] = useState<string>();
  const [error, setError] = useState<string>();
  const [notice, setNotice] = useState<string>();
  // The promote waiting on its confirmation and reason (FL-5 for agents).
  const [confirm, setConfirm] = useState<
    { kind: "promote"; force: boolean } | { kind: "promote-all" } | undefined
  >();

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

  const s = status.data;
  if (!s) {
    return status.error ? (
      <Card className="card" style={{ marginTop: 16 }}>
        <h2 className="card-title">Agent version</h2>
        <p className="text-xs font-semibold text-destructive mt-1.5">
          {status.error}
        </p>
      </Card>
    ) : null;
  }

  const rows = agentRingRows(s);
  const active = s.active;
  const newest: AgentUpdateRow | undefined = s.recent[0];
  // The newest update, while it has an earlier version to go back to and is
  // not the one already shown with its controls.
  const rollbackable =
    newest && newest.rollback_to && newest.id !== active?.id
      ? newest
      : undefined;
  const startable = startableVersions(s);

  return (
    <Card id="agent-version" className="card" style={{ marginTop: 16 }}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <h2 className="card-title">Agent version</h2>
        <UpdateModeControl
          detail={detail.data}
          canChange={isAdmin}
          onChanged={(text) => {
            setNotice(text);
            setError(undefined);
            detail.reload();
          }}
          onError={(text) => {
            setError(text);
            setNotice(undefined);
          }}
        />
      </div>
      <p
        className="text-xs text-muted-foreground mt-1.5"
        style={{ marginTop: -6 }}
      >
        {s.general_version
          ? `The general ring is on ${s.general_version}. `
          : "No device has reported an agent version yet. "}
        New versions roll out through the same rings as policy.
      </p>
      <AutoUpdateControl
        status={s}
        canChange={isAdmin}
        busy={busy === "auto"}
        onChange={(enabled) =>
          act("auto", async () => {
            await agentUpdateApi.setAuto(enabled);
            return enabled
              ? "Automatic agent updates are on: new versions start in the pilot ring by themselves and widen as each ring stays healthy."
              : "Automatic agent updates are off: new versions wait for someone to choose Update.";
          })
        }
      />

      {error ? <Notice>{error}</Notice> : null}
      {notice ? <Notice tone="success">{notice}</Notice> : null}

      {active ? (
        <ActiveUpdate
          row={active}
          managed={managedFor(s, active.version)}
          isAdmin={isAdmin}
          busy={busy}
          onPromote={(force) => setConfirm({ kind: "promote", force })}
          onPromoteAll={() => setConfirm({ kind: "promote-all" })}
          onHalt={(reason) =>
            act("halt", async () => {
              await agentUpdateApi.halt(active.id, reason);
              return `Halted. Rings that already have ${active.version} keep it until you roll back.`;
            })
          }
          onRollBack={() =>
            act("rollback", async () => {
              const r = await agentUpdateApi.rollback(active.id);
              return `Rolling every ring back to ${r.version}.`;
            })
          }
          onResume={() =>
            act("resume", async () => {
              await agentUpdateApi.resume(active.id);
              return `Resumed. Agent ${active.version} carries on from the ${active.ring_name} ring.`;
            })
          }
        />
      ) : null}

      {active && confirm ? (
        <Dialog
          open
          onOpenChange={(o) => (o || busy ? null : setConfirm(undefined))}
        >
          <DialogContent showCloseButton={false} className="p-0 sm:max-w-lg">
            {(() => {
              const impact = agentPromoteImpact(s.rings, active, {
                all: confirm.kind === "promote-all",
                force: confirm.kind === "promote" && confirm.force,
              });
              return (
                <>
                  <DialogTitle className="sr-only">{impact.title}</DialogTitle>
                  <ConfirmReason
                    title={impact.title}
                    body={impact.body}
                    confirmLabel={impact.confirmLabel}
                    busy={busy === confirm.kind}
                    onCancel={() => setConfirm(undefined)}
                    onConfirm={(reason) => {
                      const c = confirm;
                      void act(c.kind, async () => {
                        try {
                          if (c.kind === "promote-all")
                            return walkNotice(
                              `Agent ${active.version}`,
                              await agentUpdateApi.promoteAll(
                                active.id,
                                reason,
                              ),
                            );
                          const r = await agentUpdateApi.promote(
                            active.id,
                            c.force,
                            reason,
                          );
                          return `Agent ${active.version} is now offered to the ${r.ring_name} ring.`;
                        } finally {
                          setConfirm(undefined);
                        }
                      });
                    }}
                  />
                </>
              );
            })()}
          </DialogContent>
        </Dialog>
      ) : null}

      {rollbackable ? (
        <div style={{ marginTop: 12 }}>
          <p
            className="text-xs text-muted-foreground mt-1.5"
            style={{ margin: 0 }}
          >
            Agent {rollbackable.version}{" "}
            {rollbackable.status === "halted"
              ? `was halted at the ${rollbackable.ring_name} ring${rollbackable.halt_reason ? `: ${rollbackable.halt_reason}` : ""}.`
              : "reached every ring."}
          </p>
          {isAdmin ? (
            <RollBack
              version={rollbackable.version}
              to={rollbackable.rollback_to!}
              busy={busy}
              onConfirm={() =>
                act("rollback", async () => {
                  const r = await agentUpdateApi.rollback(rollbackable.id);
                  return `Rolling every ring back to ${r.version}.`;
                })
              }
            />
          ) : null}
        </div>
      ) : null}

      <table className="ring-table table-cards" style={{ marginTop: 12 }}>
        <thead>
          <tr>
            <th>Ring</th>
            <th className="num">Devices</th>
            <th>Agent versions</th>
            <th>On the offered version</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.ring}>
              <td data-label="Ring" data-wide>
                {r.name}
              </td>
              <td data-label="Devices" className="num">
                {r.devices}
              </td>
              <td data-label="Agent versions">
                <span className="muted">{r.versions}</span>
              </td>
              <td data-label="On the offered version">
                {r.target ? (
                  <>
                    <span className="ring-track" aria-hidden="true">
                      <span
                        className="ring-fill"
                        style={{
                          width: `${Math.max(r.percent, r.percent > 0 ? 2 : 0)}%`,
                        }}
                      />
                    </span>
                    <span className="muted">
                      {" "}
                      {r.onTarget}/{r.devices} on {r.target}
                    </span>
                  </>
                ) : (
                  <Badge variant="muted">
                    <span
                      className="size-1.5 shrink-0 rounded-full bg-current"
                      aria-hidden="true"
                    />
                    no update offered
                  </Badge>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {notSeenRingNote(s) ? (
        <p className="text-xs text-muted-foreground" style={{ marginTop: 6 }}>
          {notSeenRingNote(s)}
        </p>
      ) : null}

      {!s.configured ? (
        <p
          className="text-xs text-muted-foreground mt-1.5"
          style={{ marginTop: 12 }}
        >
          This server has no agent releases to offer. Put the release binaries
          and their SHA256SUMS in the server's agent distribution directory to
          start an update from here.
        </p>
      ) : isAdmin && !active ? (
        <StartUpdate
          versions={startable}
          busy={busy}
          onStart={(version, speed) =>
            act("start", async () => {
              const r = await agentUpdateApi.start(version, speed);
              // An emergency start (or any start, in a workspace that approves
              // them) waits for a second person: the answer is the held
              // request, not an update.
              const held = waitingForApproval(r);
              if (held) return held;
              return `Agent ${r.version} is now offered to the ${r.ring_name} ring.`;
            })
          }
        />
      ) : !isAdmin ? (
        <p
          className="text-xs text-muted-foreground mt-1.5"
          style={{ marginTop: 12 }}
        >
          Updating, promoting, halting or rolling back the agent requires an
          admin role.
        </p>
      ) : null}
    </Card>
  );
}

/** Pilot, canary, early, broad and general: the policy rollout's rings. */
const AGENT_RINGS = 5;

function ActiveUpdate({
  row,
  managed,
  isAdmin,
  busy,
  onPromote,
  onPromoteAll,
  onHalt,
  onRollBack,
  onResume,
}: {
  row: AgentUpdateActive;
  managed: number;
  isAdmin: boolean;
  busy: string | undefined;
  onPromote: (force: boolean) => void;
  /** Promote through every remaining ring (pilot passed, a later ring left). */
  onPromoteAll: () => void;
  onHalt: (reason: string) => void;
  onRollBack: () => void;
  /** Resume a paused update (paused by a person or by a failed check). */
  onResume: () => void;
}) {
  const [halting, setHalting] = useState(false);
  const [reason, setReason] = useState("");
  const a = row.assessment;
  const h = a?.health;
  const state = agentUpdateState(a);
  // A failed health check or a freeze needs a deliberate override; an
  // unfinished soak does not -- the person watching is the evidence.
  const needsForce = !!a && (a.unhealthy || !!a.frozen);

  return (
    <section aria-label="Agent update in progress" style={{ marginTop: 12 }}>
      <h3 className="card-title">
        Agent {row.version} · {row.ring_name}
        {row.speed !== "standard" ? (
          <Badge
            variant={badgeVariant(
              row.speed === "emergency" ? "critical" : "info",
            )}
            title={AGENT_SPEED_INFO[row.speed].description}
            style={{ marginLeft: 8 }}
          >
            <span
              className="size-1.5 shrink-0 rounded-full bg-current"
              aria-hidden="true"
            />
            {AGENT_SPEED_INFO[row.speed].label}
          </Badge>
        ) : null}
      </h3>
      <p
        className="text-xs text-muted-foreground mt-1.5"
        style={{ marginTop: -6 }}
      >
        In this ring since{" "}
        <span title={absoluteTime(row.ring_entered_at)}>
          {relativeTime(row.ring_entered_at)}
        </span>
        {row.previous_version ? `, replacing ${row.previous_version}` : ""}.
      </p>
      <Notice tone={state.tone}>{state.text}</Notice>
      {h ? (
        <div className="tile-row" style={{ marginBottom: 0 }}>
          <div className="tile">
            <div className="tile-label">On this version</div>
            <div className="tile-value">{h.on_version}</div>
            <div className="text-xs text-muted-foreground mt-1.5">
              of {h.devices} in the ring · {h.updating} updating
            </div>
          </div>
          <div className="tile">
            <div className="tile-label">Failed or silent</div>
            <div className="tile-value">{h.failed + h.silent}</div>
            <div
              className={
                h.failed + h.silent > 0 ? "tile-note attention" : "tile-note"
              }
            >
              {h.failed} failed · {h.silent} never came back
            </div>
          </div>
          <div className="tile">
            <div className="tile-label">Agents that crashed</div>
            <div className="tile-value">{h.crashed_devices}</div>
            <div className="text-xs text-muted-foreground mt-1.5">
              {h.others_crashed} of {h.others} on other versions
            </div>
          </div>
          {(h.managed ?? managed) > 0 || h.refused > 0 ? (
            <div className="tile">
              <div className="tile-label">Not updating themselves</div>
              <div className="tile-value">
                {(h.managed ?? managed) + h.refused}
              </div>
              <div className="text-xs text-muted-foreground mt-1.5">
                {(h.managed ?? managed) > 0
                  ? `${h.managed ?? managed} older package agent${(h.managed ?? managed) === 1 ? "" : "s"}: install this version once with the package manager, then they update in one click`
                  : ""}
                {(h.managed ?? managed) > 0 && h.refused > 0 ? " · " : ""}
                {h.refused > 0
                  ? `${h.refused} per-user or unsupervised install${h.refused === 1 ? "" : "s"}`
                  : ""}
                ; not counted for or against it
              </div>
            </div>
          ) : null}
        </div>
      ) : null}

      {row.status === "paused" ? (
        <Notice tone="warning">
          Paused{row.pause_reason ? `: ${row.pause_reason}` : ""}. It stops
          widening; rings it reached keep {row.version}.{" "}
          {isAdmin ? (
            <Button size="sm" onClick={onResume} disabled={busy !== undefined}>
              {busy === "resume" ? "Resuming…" : "Resume"}
            </Button>
          ) : null}
        </Notice>
      ) : null}

      {isAdmin ? (
        <div style={{ marginTop: 12 }}>
          <div className="rollout-actions">
            <Hint text={PROMOTE_HINT}>
              <span
                className="inline-flex"
                tabIndex={busy !== undefined || needsForce ? 0 : undefined}
              >
                <Button
                  variant="default"
                  onClick={() => onPromote(false)}
                  disabled={busy !== undefined || needsForce}
                >
                  {busy === "promote"
                    ? "Promoting…"
                    : "Promote to the next ring"}
                </Button>
              </span>
            </Hint>
            {canWalkRings(row.ring, AGENT_RINGS) ? (
              <PromoteThroughRingsButton
                hint={PROMOTE_AGENT_THROUGH_RINGS_HINT}
                busy={busy === "promote-all"}
                disabled={busy !== undefined}
                onClick={onPromoteAll}
              />
            ) : null}
            <Hint text={HALT_HINT}>
              <Button
                variant="outline"
                onClick={() => setHalting((open) => !open)}
                disabled={busy !== undefined}
              >
                Halt this update
              </Button>
            </Hint>
          </div>
          {needsForce ? (
            <p
              className="text-xs font-semibold text-destructive mt-1.5"
              style={{ marginTop: 8 }}
            >
              {a?.frozen
                ? "Promotion is frozen. Promoting anyway is recorded as an override in the audit log."
                : "This ring failed its health check. Promoting anyway is recorded as an override in the audit log."}{" "}
              <Hint text={PROMOTE_ANYWAY_HINT}>
                <Button
                  variant="destructive"
                  size="sm"
                  onClick={() => onPromote(true)}
                  disabled={busy !== undefined}
                >
                  Promote anyway
                </Button>
              </Hint>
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
                <label htmlFor="agent-halt-reason">What did you see?</label>
                <Input
                  id="agent-halt-reason"
                  type="text"
                  value={reason}
                  onChange={(event) => setReason(event.target.value)}
                  placeholder="e.g. agents not coming back on the finance laptops"
                />
              </div>
              <Button variant="destructive" type="submit">
                Halt
              </Button>
            </form>
          ) : null}
          {row.rollback_to ? (
            <RollBack
              version={row.version}
              to={row.rollback_to}
              busy={busy}
              onConfirm={onRollBack}
            />
          ) : null}
        </div>
      ) : null}
    </section>
  );
}

/** Roll back: names what it does, and asks once. */
function RollBack({
  version,
  to,
  busy,
  onConfirm,
}: {
  version: string;
  to: string;
  busy: string | undefined;
  onConfirm: () => void;
}) {
  const [asking, setAsking] = useState(false);
  if (!asking)
    return (
      <p
        className="text-xs text-muted-foreground mt-1.5"
        style={{ marginTop: 12 }}
      >
        <Hint
          text={`Asks once, then offers every ring ${to} again as a signed rollback, which agents accept although it is older, and closes this update.`}
        >
          <Button
            variant="destructive-outline"
            size="sm"
            onClick={() => setAsking(true)}
            disabled={busy !== undefined}
          >
            Roll back to {to}
          </Button>
        </Hint>
      </p>
    );
  return (
    <div
      className="notice notice-warning"
      role="group"
      aria-label="Confirm roll back"
    >
      <span>
        Every ring is offered {to} again and {version} is withdrawn. Devices
        that kept {to} on disk restore it; the rest download it.
      </span>{" "}
      <Button
        variant="destructive"
        size="sm"
        onClick={() => {
          setAsking(false);
          onConfirm();
        }}
        disabled={busy !== undefined}
      >
        {busy === "rollback" ? "Rolling back…" : `Roll back to ${to}`}
      </Button>{" "}
      <Button variant="outline" size="sm" onClick={() => setAsking(false)}>
        Cancel
      </Button>
    </div>
  );
}

function StartUpdate({
  versions,
  busy,
  onStart,
}: {
  versions: string[];
  busy: string | undefined;
  onStart: (version: string, speed: AgentUpdateSpeed) => void;
}) {
  const [version, setVersion] = useState(versions[0] ?? "");
  const [speed, setSpeed] = useState<AgentUpdateSpeed>("standard");
  const [asking, setAsking] = useState(false);
  const chosen = versions.includes(version) ? version : (versions[0] ?? "");

  if (versions.length === 0)
    return (
      <p
        className="text-xs text-muted-foreground mt-1.5"
        style={{ marginTop: 12 }}
      >
        Every agent release on this server is already offered to the whole
        fleet.
      </p>
    );

  return (
    <section aria-label="Update the agent" style={{ marginTop: 12 }}>
      <div className="approval-actions">
        <Select
          value={chosen}
          onValueChange={(v) => {
            setVersion(v);
            setAsking(false);
          }}
        >
          <SelectTrigger
            aria-label="Agent version"
            className="w-fit min-w-[120px]"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {versions.map((v) => (
              <SelectItem key={v} value={v}>
                {v}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select
          value={speed}
          onValueChange={(v) => {
            setSpeed(v as AgentUpdateSpeed);
            setAsking(false);
          }}
        >
          <SelectTrigger aria-label="Speed" className="w-fit min-w-[140px]">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {AGENT_SPEEDS.map((s) => (
              <SelectItem key={s} value={s}>
                {AGENT_SPEED_INFO[s].label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button
          variant="outline"
          size="sm"
          onClick={() => setAsking(true)}
          disabled={busy !== undefined || !chosen}
        >
          Update
        </Button>
      </div>
      <p
        className="text-xs text-muted-foreground mt-1.5"
        style={{ marginTop: 6 }}
      >
        {AGENT_SPEED_INFO[speed].description}
      </p>
      {asking ? (
        <div
          className="notice notice-warning"
          role="group"
          aria-label="Confirm agent update"
        >
          <span>
            Update to agent {chosen}, starting with the pilot ring now, at{" "}
            {speed} speed? Each device downloads it and checks it against the
            signed release, then installs it the way the agent was installed:
            its own binary swapped in, or its .deb, .rpm, .msi or .pkg through
            the system installer. Then it restarts.
          </span>{" "}
          <Button
            variant="default"
            size="sm"
            onClick={() => {
              setAsking(false);
              onStart(chosen, speed);
            }}
            disabled={busy !== undefined}
          >
            {busy === "start" ? "Starting…" : `Update to ${chosen}`}
          </Button>{" "}
          <Button variant="outline" size="sm" onClick={() => setAsking(false)}>
            Cancel
          </Button>
        </div>
      ) : null}
    </section>
  );
}

/** "Automatic agent updates": the workspace switch and what it does next. */
function AutoUpdateControl({
  status,
  canChange,
  busy,
  onChange,
}: {
  status: AgentUpdateStatus;
  canChange: boolean;
  busy: boolean;
  onChange: (enabled: boolean) => void;
}) {
  const on = status.auto?.enabled ?? false;
  return (
    <section
      aria-label="Automatic agent updates"
      className="flex flex-col gap-1"
      style={{ marginTop: 8 }}
    >
      <Switch
        name="agent-auto-update"
        checked={on}
        disabled={!canChange || busy}
        title={
          canChange
            ? undefined
            : "Changing it needs the rollout permission (owners and admins)."
        }
        onChange={onChange}
        label="Automatic agent updates"
      />
      <p className="text-xs text-muted-foreground" style={{ margin: 0 }}>
        {autoUpdateLine(status)} Each device can follow this, always update
        automatically, or hold its version, on its own page.
      </p>
    </section>
  );
}
