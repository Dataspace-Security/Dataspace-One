import {
  Fragment,
  useEffect,
  useState,
  type CSSProperties,
  type ReactNode,
} from "react";
import { Link } from "react-router-dom";
import {
  Bird,
  Building2,
  ChevronsRight,
  CircleAlert,
  CircleCheck,
  CircleDot,
  Clock,
  Cpu,
  FlaskConical,
  Hand,
  History,
  Laptop,
  Layers,
  LockOpen,
  MoreHorizontal,
  OctagonX,
  Pause,
  Play,
  Settings,
  ShieldAlert,
  Sunrise,
  Undo2,
  Users,
  Zap,
  type LucideIcon,
  ArrowRight,
} from "lucide-react";
import {
  api,
  type BundleSummary,
  type DeviceGroup,
  type RingHealth,
  type RingSummary,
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
  cannotSelfPromote,
  soakLeftWords,
  SPEED_INFO,
  WEEKDAYS,
  windowSummary,
  ringStage,
  RING_STAGE_CHIP,
} from "../lib/stages";
import { useAsync } from "../lib/useAsync";
import { resultTone, waitingForApproval } from "../lib/api-p8";
import { promoteImpact } from "../lib/rolloutPromote";
import { useMediaQuery } from "../lib/useMediaQuery";
import {
  ringGates,
  rolloutDevices,
  type RingGate,
  type RolloutDevices,
} from "../lib/api-p5";
import {
  MoveHistory,
  RingDevices,
  RingGatesCard,
  RingLoadLines,
  effectiveGate,
  ringDeviceMap,
} from "./rolloutGaps";
import { AgentVersionCard } from "../components/AgentVersionCard";
import { ReleaseChannelCard } from "../components/ReleaseChannelCard";
import { RingAwaitingDevices } from "../components/RingAwaitingDevices";
import {
  PROMOTE_BUNDLE_THROUGH_RINGS_HINT,
  PromoteThroughRingsButton,
  canWalkRings,
  walkNotice,
} from "../components/PromoteThroughRings";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import { Hint } from "@/components/ui/hint";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import {
  StatusChip,
  statusToneOf,
  type StatusTone,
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
import { ConfirmReason, Loading, Notice } from "../components/ui";
import { ChangeList } from "./PolicyPublish";
import { cn } from "@/lib/utils";

/** The card look shared by every block on this page (DESIGN-SYSTEM §3). */
const CARD = "rounded-lg border border-border bg-card shadow-sm";

/** The dialog the page has open, for which rollout. */
type OpenDialog =
  | { kind: "halt"; row: RolloutRow }
  | { kind: "pause"; row: RolloutRow }
  | { kind: "resume"; row: RolloutRow }
  | { kind: "rollback"; row: RolloutRow }
  | { kind: "promote"; row: RollingRollout; force: boolean }
  | { kind: "promote-all"; row: RollingRollout }
  | undefined;

/**
 * Staged rollout (ADR-0004 §3).
 *
 * How far the current policy bundle has spread, whether it may widen, and the
 * three things an operator can do about it: promote it, halt it, or roll it
 * back to the version before. The emergency stop is not here any more -- it
 * is one control, on the Overview -- but its state is, because it is the
 * first thing to rule out when a rollout looks wrong.
 *
 * Laid out as the rollout mockup (header with the rollout's actions and a ⋯
 * menu, a stat band, the ring pipeline, then the gate, the window and the
 * emergency-stop state beside the history). Every scope still rolls on its
 * own: with one rollout moving its controls sit in the page header; with
 * several, each scope's section carries its own.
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
  const [dialog, setDialog] = useState<OpenDialog>();
  const [windowEditing, setWindowEditing] = useState(false);
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });
  // The single moving rollout's devices one by one (GA27), re-read with
  // every status poll, and the gate after each ring (GA29).
  const onlyRolling = rollingOf(status.data);
  const detailId = onlyRolling.length === 1 ? onlyRolling[0]!.id : undefined;
  const detail = useAsync(
    () => (detailId ? rolloutDevices(detailId) : Promise.resolve(undefined)),
    [detailId, status.data],
    { onUnauthenticated },
  );
  const gates = useAsync(() => ringGates(), [], { onUnauthenticated });
  const narrowHistory = useMediaQuery("(max-width: 767.98px)");
  // A deep link from the update banner (/rollout#agent-version) lands here
  // once the status has loaded; bring the agent card into view so the click
  // visibly did something (the same move the Policies history makes).
  useEffect(() => {
    if (!status.data) return;
    const id = window.location.hash.slice(1);
    if (id) document.getElementById(id)?.scrollIntoView({ block: "start" });
    // Read once per load; the hash does not change on this page.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status.data]);

  const isAdmin = session.role === "owner" || session.role === "admin";
  const data = status.data;
  // Every scope rolls on its own; a server from before that sends only the
  // newest as "active".
  const rolling: RollingRollout[] = rollingOf(data);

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

  const rollBack = (row: RolloutRow, note: string) =>
    act("rollback", () => rollBackRollout(row, note));
  // Every promote by hand is confirmed first (FL-5): the dialog names the
  // ring, the devices it reaches and that it can be rolled back, and takes
  // the reason the audit row records.
  const promote = (row: RollingRollout, force: boolean) =>
    setDialog({ kind: "promote", row, force });
  const promoteAll = (row: RollingRollout) =>
    setDialog({ kind: "promote-all", row });
  const confirmPromote = (open: NonNullable<OpenDialog>, reason: string) => {
    setDialog(undefined);
    if (open.kind === "promote")
      void act("promote", () => promoteRollout(open.row, open.force, reason));
    else if (open.kind === "promote-all")
      void act("promote-all", async () =>
        walkNotice(
          `Bundle v${open.row.bundle_version}`,
          await api.promoteRolloutThroughRings(open.row.id, reason),
        ),
      );
  };
  const halt = (row: RolloutRow, reason: string) =>
    act("halt", async () => {
      await api.haltRollout(row.id, reason);
      return `Rollout halted. Rings that already have v${row.bundle_version} keep it until you roll back or publish again.`;
    });
  const confirmPauseResume = (
    open: { kind: "pause" | "resume"; row: RolloutRow },
    reason: string,
  ) => {
    setDialog(undefined);
    void act(open.kind, () =>
      open.kind === "pause"
        ? pauseRollout(open.row, reason)
        : resumeRollout(open.row, reason),
    );
  };

  // A halted rollout is no longer "active", but it is the one most likely to
  // need rolling back: offer it while nothing newer has been published.
  const halted =
    rolling.length > 0
      ? undefined
      : (data?.recent ?? []).find(
          (r) => r.status === "halted" && r.rollback_to !== undefined,
        );

  const header = (actions?: ReactNode) => (
    <PageHeader
      title="Rollout"
      description="Every bundle starts on the pilot machines and widens only if the fleet's own telemetry says it is safe."
      actions={actions}
    />
  );

  if (status.loading && !data)
    return (
      <div className="flex flex-col gap-4">
        {header()}
        <BlockSkeleton size="sm" rows={1} className="h-[82px]" />
        <BlockSkeleton label="Loading the rollout" rows={6} size="lg" />
      </div>
    );
  if (status.error && !data)
    return (
      <div className="flex flex-col gap-4">
        {header()}
        <div className={CARD}>
          <ErrorState
            what="the rollout"
            hint={status.error}
            onRetry={status.reload}
          />
        </div>
      </div>
    );
  if (!data) return null;

  const canPromote = data.can_promote ?? isAdmin;
  const single = rolling.length === 1 ? rolling[0] : undefined;
  const openWindowEditor = () => {
    setWindowEditing(true);
    // After the menu has closed and handed focus back to its trigger: then
    // bring the window card into view and put focus in its form.
    window.setTimeout(() => {
      const card = document.getElementById("promotion-window");
      card?.scrollIntoView({ behavior: "smooth", block: "center" });
      card
        ?.querySelector<HTMLInputElement>("input")
        ?.focus({ preventScroll: true });
    }, 80);
  };
  const actionsFor = (row: RollingRollout) =>
    isAdmin ? (
      <ScopeActions
        row={row}
        canPromote={canPromote}
        nextRing={nextRingName(data, row)}
        busy={busy}
        onPromote={() => promote(row, false)}
        onPause={() => setDialog({ kind: "pause", row })}
        onResume={() => setDialog({ kind: "resume", row })}
        onHalt={() => setDialog({ kind: "halt", row })}
        onRollBack={() => setDialog({ kind: "rollback", row })}
        onWindow={openWindowEditor}
      />
    ) : null;

  return (
    <div className="flex flex-col gap-4">
      {header(single ? actionsFor(single) : undefined)}

      {error ? <Notice>{error}</Notice> : null}
      {notice ? <Notice tone={resultTone(notice)}>{notice}</Notice> : null}

      {data.enforcement.disabled ? (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-[10px] border border-tone-danger-dot/40 bg-tone-danger-bg px-3.5 py-[11px] text-[13px] text-tone-danger-fg"
        >
          <ShieldAlert
            size={16}
            aria-hidden="true"
            className="mt-0.5 shrink-0"
          />
          <span>
            <strong className="font-semibold">Emergency stop engaged.</strong>{" "}
            Nothing is being blocked anywhere, whatever this rollout delivers.{" "}
            <Link to="/#emergency" className="font-medium underline">
              Release it on the Overview
            </Link>
          </span>
        </div>
      ) : null}

      <StatBand cells={statCells(data, rolling)} />

      {halted ? (
        <HaltedRollout
          row={halted}
          isAdmin={isAdmin}
          busy={busy}
          onRollBack={() => setDialog({ kind: "rollback", row: halted })}
        />
      ) : null}

      {rolling.length === 0 ? (
        <SectionHead title="Rings" meta="No bundle is rolling out right now." />
      ) : (
        rolling.map((row) => (
          <SectionHead
            key={row.id}
            title={`Bundle v${row.bundle_version} pipeline`}
            meta={
              <>
                {scopeLabel(groups.data ?? [], row.device_group_id)} · at the{" "}
                {row.ring_name} ring since{" "}
                <span title={absoluteTime(row.ring_entered_at)}>
                  {relativeTime(row.ring_entered_at)}
                </span>{" "}
                · started{" "}
                <span title={absoluteTime(row.started_at)}>
                  {relativeTime(row.started_at)}
                </span>
                {(row.speed ?? "standard") !== "standard" ? (
                  <InfoTooltip text={SPEED_INFO[row.speed!].description}>
                    <span tabIndex={0} className="ml-2 inline-flex">
                      <StatusChip
                        tone={row.speed === "emergency" ? "danger" : "info"}
                      >
                        {SPEED_INFO[row.speed!].label}
                      </StatusChip>
                    </span>
                  </InfoTooltip>
                ) : null}
                {row.status === "paused" ? <PausedChip row={row} /> : null}
              </>
            }
            actions={single ? undefined : actionsFor(row)}
          />
        ))
      )}

      <RingLadder
        data={data}
        health={single?.assessment?.health}
        detail={single ? detail.data : undefined}
      />

      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_400px]">
        <div className="flex min-w-0 flex-col gap-4">
          {rolling.map((row) =>
            !single && row.assessment?.health ? (
              <section key={`h-${row.id}`} className={cn(CARD, "p-5")}>
                <h3 className="m-0 text-[15px] font-semibold">
                  Bundle v{row.bundle_version} · health in the {row.ring_name}{" "}
                  ring
                </h3>
                <HealthChecklist health={row.assessment.health} />
              </section>
            ) : null,
          )}
          {rolling.map((row) =>
            row.assessment?.impact ? (
              <ImpactCard
                key={`i-${row.id}`}
                row={row}
                impact={row.assessment.impact}
              />
            ) : null,
          )}
          <MoveHistory
            refreshKey={status.data}
            narrow={narrowHistory}
            fallback={<RolloutHistory data={data} />}
          />
        </div>

        <div className="flex min-w-0 flex-col gap-4">
          {single ? (
            <WhatChanged row={single} onUnauthenticated={onUnauthenticated} />
          ) : null}
          {rolling.map((row) => (
            <GateCard
              key={`g-${row.id}`}
              row={row}
              scope={
                single
                  ? undefined
                  : scopeLabel(groups.data ?? [], row.device_group_id)
              }
              isAdmin={isAdmin}
              canPromote={canPromote}
              busy={busy}
              onPromote={(force) => promote(row, force)}
              onPromoteAll={() => promoteAll(row)}
              gate={gates.data?.gates.find((g) => g.ring === row.ring)}
              defaultSoak={gates.data?.default_soak_seconds ?? 1800}
            />
          ))}
          <RingGatesCard
            gates={gates.data}
            onChanged={() => {
              gates.reload();
              status.reload();
            }}
            ringDevices={ringDeviceMap(data.rings)}
          />
          <PromotionWindow
            isAdmin={isAdmin}
            editing={windowEditing}
            setEditing={setWindowEditing}
            onUnauthenticated={onUnauthenticated}
            onChanged={status.reload}
          />
          <StopState state={data.enforcement} />
        </div>
      </div>

      <AgentVersionCard
        isAdmin={isAdmin}
        onUnauthenticated={onUnauthenticated}
      />

      <ReleaseChannelCard canEdit={isAdmin} />

      <HaltDialog
        row={dialog?.kind === "halt" ? dialog.row : undefined}
        onClose={() => setDialog(undefined)}
        onHalt={(row, reason) => {
          halt(row, reason);
          setDialog(undefined);
        }}
      />
      <PauseResumeDialog
        open={
          dialog?.kind === "pause" || dialog?.kind === "resume"
            ? dialog
            : undefined
        }
        busy={busy}
        onClose={() => setDialog(undefined)}
        onConfirm={confirmPauseResume}
      />
      <PromoteDialog
        open={
          dialog?.kind === "promote" || dialog?.kind === "promote-all"
            ? dialog
            : undefined
        }
        rings={data.rings}
        busy={busy}
        onClose={() => setDialog(undefined)}
        onConfirm={confirmPromote}
      />
      <RollBackDialog
        row={dialog?.kind === "rollback" ? dialog.row : undefined}
        busy={busy}
        onClose={() => setDialog(undefined)}
        onRollBack={(row, note) => {
          rollBack(row, note);
          setDialog(undefined);
        }}
      />
    </div>
  );
}

/* --- The actions, shared with the Policies rollout card -------------------- */

/** Every rollout still moving; a server from before per-scope rollouts
 *  sends only the newest as "active", with the shared assessment. */
export function rollingOf(data: RolloutStatus | undefined): RollingRollout[] {
  return (
    data?.rolling ??
    (data?.active ? [{ ...data.active, assessment: data.assessment }] : [])
  );
}

/** Promote one ring, and the sentence that says where it landed -- or, for
 *  a 202 held for a second person, the held sentence (resultTone: amber). */
export async function promoteRollout(
  row: RolloutRow,
  force: boolean,
  reason = "",
): Promise<string> {
  const result = await api.promoteRollout(row.id, force, reason);
  const held = waitingForApproval(result);
  if (held) return held;
  return `Bundle v${row.bundle_version} is now at the ${result.ring_name} ring.`;
}

/** Roll back with the operator's reason, and the sentence that says what
 *  was published. */
export async function rollBackRollout(
  row: RolloutRow,
  note: string,
): Promise<string> {
  const result = await api.rollbackRollout(row.id, note);
  return `Rolled back: v${result.version} carries v${result.restored_from}'s content and starts at the pilot ring. v${row.bundle_version} is no longer offered to devices that have not taken it.`;
}

/** Pause one rollout with the operator's reason, and the sentence that says
 *  what that means. A pause is never held for a second person. */
export async function pauseRollout(
  row: RolloutRow,
  reason: string,
): Promise<string> {
  await api.pauseRollout(row.id, reason);
  return `Paused v${row.bundle_version} at the ${row.ring_name} ring. It will not widen, and its soak clock is stopped, until someone resumes it; the rings it reached keep it.`;
}

/** Resume a paused rollout, and the sentence that says where it continues
 *  -- or, for a 202 held for a second person, the held sentence
 *  (resultTone: amber). */
export async function resumeRollout(
  row: RolloutRow,
  reason: string,
): Promise<string> {
  const result = await api.resumeRollout(row.id, reason);
  const held = waitingForApproval(result);
  if (held) return held;
  return `Resumed v${row.bundle_version}: it continues from the ${result.ring_name ?? row.ring_name} ring, with the soak time it had left.`;
}

/** The tooltips of Pause, Resume and Halt, shared with the Policies card. */
export const PAUSE_HINT = (row: RolloutRow) =>
  `Stops v${row.bundle_version} widening past the ${row.ring_name} ring for now, without taking it back from any ring; the soak clock stops until someone resumes it. Asks for a reason first.`;
export const RESUME_HINT = (row: RolloutRow) =>
  `Continues v${row.bundle_version} from the ${row.ring_name} ring, where it was paused, with the soak time it had left. Asks for a reason first.`;
export const HALT_HINT =
  "Stops this rollout for good: a halt cannot be resumed. To stop it for a while, use Pause instead.";

/** The "Paused" chip, with since when and why in its tooltip. */
export function PausedChip({ row }: { row: RolloutRow }) {
  return (
    <InfoTooltip
      text={`Paused${row.paused_at ? ` ${relativeTime(row.paused_at)}` : ""}${row.pause_reason ? `: ${row.pause_reason}` : ""}. It does not widen and its soak clock is stopped until someone resumes it; the rings it reached keep it.`}
    >
      <span tabIndex={0} className="ml-2 inline-flex">
        <StatusChip tone="warning">Paused</StatusChip>
      </span>
    </InfoTooltip>
  );
}

/** The ring after the one the rollout is in, by the server's own list;
 *  undefined at the last ring. */
export function nextRingName(
  data: RolloutStatus,
  row: RolloutRow,
): string | undefined {
  return [...data.rings]
    .sort((a, b) => a.ring - b.ring)
    .find((r) => r.ring > row.ring)?.name;
}

/* --- Header pieces ---------------------------------------------------------- */

function SectionHead({
  title,
  meta,
  actions,
}: {
  title: string;
  meta?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="mt-2 flex flex-wrap items-end justify-between gap-3">
      <div className="min-w-0">
        <h2 className="m-0 text-base leading-normal font-semibold">{title}</h2>
        {meta ? (
          <p className="m-0 mt-0.5 flex flex-wrap items-center text-[12.5px] text-muted-foreground">
            <span>{meta}</span>
          </p>
        ) : null}
      </div>
      {actions ? (
        <div className="flex flex-wrap items-center gap-2">{actions}</div>
      ) : null}
    </div>
  );
}

/**
 * One rollout's controls: Roll back (amber, undo), Promote (primary) and a
 * ⋯ menu with Halt and the promotion window. "Promote to the next ring" is
 * left out while the gate card offers "Promote now" for a ring waiting on
 * reporting devices, so a rollout has one promote button, not two; it is
 * disabled while promoting needs the deliberate "Promote anyway".
 */
function ScopeActions({
  row,
  canPromote,
  nextRing,
  busy,
  onPromote,
  onPause,
  onResume,
  onHalt,
  onRollBack,
  onWindow,
}: {
  row: RollingRollout;
  canPromote: boolean;
  /** The ring a promote moves it to, named on the button. */
  nextRing?: string;
  busy: string | undefined;
  onPromote: () => void;
  onPause: () => void;
  onResume: () => void;
  onHalt: () => void;
  onRollBack: () => void;
  onWindow: () => void;
}) {
  const a = row.assessment;
  const paused = row.status === "paused";
  const showPromote =
    !paused && !((a?.awaiting_devices || cannotSelfPromote(row)) && canPromote);
  const needsForce = needsForceOf(row);
  return (
    <>
      {row.rollback_to !== undefined ? (
        <InfoTooltip
          text={`Stops v${row.bundle_version} and publishes v${row.rollback_to}'s content again as a new version, starting at the pilot ring; asks for a reason first.`}
        >
          <Button
            variant="secondary"
            intent="undo"
            onClick={onRollBack}
            disabled={busy !== undefined}
          >
            <Undo2 aria-hidden="true" />
            Roll back to v{row.rollback_to}…
          </Button>
        </InfoTooltip>
      ) : null}
      {/* The promote button and the ⋯ menu stay on one line, so the menu
          never wraps onto a line of its own on a phone. */}
      <span className="inline-flex flex-nowrap items-center gap-2">
        {paused ? (
          <InfoTooltip text={RESUME_HINT(row)}>
            <Button onClick={onResume} disabled={busy !== undefined}>
              <Play aria-hidden="true" />
              {busy === "resume"
                ? "Resuming…"
                : `Resume from ${row.ring_name}…`}
            </Button>
          </InfoTooltip>
        ) : (
          <InfoTooltip text={PAUSE_HINT(row)}>
            <Button
              variant="secondary"
              intent="neutral"
              onClick={onPause}
              disabled={busy !== undefined}
            >
              <Pause aria-hidden="true" />
              {busy === "pause" ? "Pausing…" : "Pause…"}
            </Button>
          </InfoTooltip>
        )}
        {showPromote ? (
          <InfoTooltip
            text={`Moves bundle v${row.bundle_version} from the ${row.ring_name} ring to the ${nextRing ? `${nextRing} ring` : "next ring"} now.`}
          >
            <Button
              onClick={onPromote}
              disabled={busy !== undefined || needsForce}
            >
              <ChevronsRight aria-hidden="true" />
              {busy === "promote"
                ? "Promoting…"
                : nextRing
                  ? `Promote to ${nextRing}`
                  : "Promote to the next ring"}
            </Button>
          </InfoTooltip>
        ) : null}
        <DropdownMenu modal={false}>
          <DropdownMenuTrigger asChild>
            <Button
              variant="ghost"
              size="icon"
              aria-label="More rollout actions"
              disabled={busy !== undefined}
            >
              <MoreHorizontal aria-hidden="true" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-60">
            <DropdownMenuItem onSelect={onHalt} title={HALT_HINT}>
              <Hand
                aria-hidden="true"
                className="text-intent-undo-foreground"
              />
              <span className="flex flex-col">
                <span>Halt this rollout…</span>
                <span className="text-[11.5px] text-muted-foreground">
                  One-way; Pause stops it for a while
                </span>
              </span>
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={onWindow}>
              <Settings
                aria-hidden="true"
                className="text-intent-configure-foreground"
              />
              Promotion window…
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </span>
    </>
  );
}

/** Overriding a health failure is a separate, deliberate act. Overriding an
 *  unelapsed soak is not: the operator watching is the evidence. */
export function needsForceOf(row: RollingRollout): boolean {
  // Paused: nothing promotes it, forced or not, until it is resumed.
  if (row.status === "paused") return false;
  const a = row.assessment;
  const canPromoteCleanly =
    a?.promote !== false ||
    !!a?.awaiting_devices ||
    (!!a?.outside_window && !a.frozen);
  return (a?.soaked ?? false) && !canPromoteCleanly;
}

/* --- The stat band ---------------------------------------------------------- */

/** Four figures from the status already on the page; a figure the status
 *  cannot give is a dash, never a guess. */
function statCells(data: RolloutStatus, rolling: RollingRollout[]): StatCell[] {
  const single = rolling.length === 1 ? rolling[0] : undefined;
  const health = single?.assessment?.health;
  const total = data.rings.reduce((sum, r) => sum + r.devices, 0);
  const complete = (data.recent ?? []).find((r) => r.status === "complete");

  const bundle: StatCell = single
    ? {
        key: "bundle",
        icon: <Layers aria-hidden="true" />,
        tileTone: "indigo",
        valueLabel: `v${single.bundle_version}`,
        label: `bundle at the ${single.ring_name} ring`,
      }
    : rolling.length > 1
      ? {
          key: "bundle",
          icon: <Layers aria-hidden="true" />,
          tileTone: "indigo",
          value: rolling.length,
          label: "rollouts moving, one per scope",
        }
      : {
          key: "bundle",
          icon: <Layers aria-hidden="true" />,
          tileTone: "indigo",
          valueLabel: complete ? `v${complete.bundle_version}` : "—",
          label: complete
            ? "bundle that reached every ring"
            : "no bundle is rolling out",
        };

  const onVersion: StatCell = {
    key: "on-version",
    icon: <Laptop aria-hidden="true" />,
    tileTone: "orange",
    valueLabel: health ? `${health.on_version}/${health.devices}` : "—",
    label: single
      ? `${single.ring_name} devices on v${single.bundle_version}`
      : "devices on the moving bundle",
    hint: health
      ? `Devices in the ${single!.ring_name} ring running v${single!.bundle_version}, of all devices in that ring; ${health.reporting} reporting.`
      : "Shown while one rollout is moving and its ring has been checked.",
  };

  // Ring counts are fleet-wide, so the figure is only this rollout's own
  // for a tenant-wide bundle; a scoped one shows the fleet total instead.
  const notYet =
    single && !single.device_group_id
      ? data.rings
          .filter((r) => r.ring > single.ring)
          .reduce((sum, r) => sum + r.devices, 0)
      : undefined;
  const waiting: StatCell =
    notYet !== undefined
      ? {
          key: "waiting",
          icon: <History aria-hidden="true" />,
          tileTone: "sky",
          value: notYet,
          label: `devices not offered v${single!.bundle_version} yet`,
          hint: `Devices in the rings after ${single!.ring_name}; they stay on an earlier bundle until v${single!.bundle_version} reaches their ring.`,
        }
      : {
          key: "waiting",
          icon: <History aria-hidden="true" />,
          tileTone: "sky",
          value: total,
          label: "devices across the rings",
        };

  const crashed: StatCell = {
    key: "crashed",
    icon: <CircleCheck aria-hidden="true" />,
    tileTone: "emerald",
    valueLabel: health ? String(health.crashed_devices) : "—",
    label: single
      ? `agents crashed on v${single.bundle_version}`
      : "agents crashed on the moving bundle",
    hint: health
      ? `${health.total_crashes} crashes in total in the ${single!.ring_name} ring.`
      : undefined,
  };

  return [bundle, onVersion, waiting, crashed];
}

/* --- When rollouts may widen ---------------------------------------------- */

function PromotionWindow({
  isAdmin,
  editing,
  setEditing,
  onUnauthenticated,
  onChanged,
}: {
  isAdmin: boolean;
  editing: boolean;
  setEditing: (v: boolean) => void;
  onUnauthenticated: () => void;
  onChanged: () => void;
}) {
  const win = useAsync(() => api.rolloutWindow(), [], {
    refreshMs: 60_000,
    onUnauthenticated,
  });
  const w = win.data;
  if (!w) return null;
  const frozen = !!w.freeze_until && new Date(w.freeze_until) > new Date();

  return (
    <section id="promotion-window" className={cn(CARD, "p-5")}>
      <div className="flex items-center justify-between gap-3">
        <h3 className="m-0 flex items-center gap-2 text-[15px] font-semibold">
          <Clock
            size={16}
            aria-hidden="true"
            className="text-intent-configure-foreground"
          />
          Promotion window
        </h3>
        <StatusChip
          tone={w.open_now ? "success" : frozen ? "danger" : "warning"}
        >
          {w.open_now ? "Open now" : frozen ? "Frozen" : "Closed now"}
        </StatusChip>
      </div>
      <p className="m-0 mt-2 text-[13px] leading-relaxed text-foreground-secondary">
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
        <Button
          variant="secondary"
          intent="configure"
          size="sm"
          className="mt-3"
          onClick={() => setEditing(true)}
        >
          <Settings aria-hidden="true" />
          Change
        </Button>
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
    </section>
  );
}

export function WindowForm({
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

  const label = "mb-1 block text-[12.5px] font-medium text-foreground";
  return (
    <div className="window-form mt-4 grid gap-3 border-t border-border pt-4">
      {error ? <Notice>{error}</Notice> : null}
      <label className="checkbox-row text-[13px]">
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
          <label
            key={d}
            className={cn(
              "day-chip rounded-md px-2.5 py-1 font-medium",
              days & (1 << i)
                ? "border-primary bg-selection text-selection-foreground"
                : "bg-card text-foreground-secondary",
            )}
            data-on={!!(days & (1 << i))}
          >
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
        <div>
          <label htmlFor="window-start" className={label}>
            From
          </label>
          <Input
            id="window-start"
            value={start}
            disabled={!enabled}
            onChange={(e) => setStart(e.target.value)}
          />
        </div>
        <div>
          <label htmlFor="window-end" className={label}>
            Until
          </label>
          <Input
            id="window-end"
            value={end}
            disabled={!enabled}
            onChange={(e) => setEnd(e.target.value)}
          />
        </div>
      </div>
      <div>
        <label htmlFor="window-zone" className={label}>
          Timezone
        </label>
        <Input
          id="window-zone"
          value={zone}
          disabled={!enabled}
          onChange={(e) => setZone(e.target.value)}
          placeholder="Asia/Kolkata"
        />
      </div>
      <div>
        <label htmlFor="window-freeze" className={label}>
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
        <div>
          <label htmlFor="window-reason" className={label}>
            Why
          </label>
          <Input
            id="window-reason"
            value={reason}
            maxLength={500}
            onChange={(e) => setReason(e.target.value)}
            placeholder="e.g. quarter-end close"
          />
        </div>
      ) : null}
      <div className="flex flex-wrap gap-2">
        <Button
          size="sm"
          onClick={save}
          disabled={busy || (enabled && days === 0)}
        >
          {busy ? "Saving…" : "Save"}
        </Button>
        <Button
          variant="secondary"
          intent="neutral"
          size="sm"
          onClick={onCancel}
          disabled={busy}
        >
          Cancel
        </Button>
      </div>
    </div>
  );
}

/* --- The emergency stop, read-only here ---------------------------------- */

function StopState({ state }: { state: RolloutStatus["enforcement"] }) {
  const badge = emergencyStop(state)!;
  return (
    <section
      className={cn(
        CARD,
        "p-5",
        state.disabled && "border-tone-danger-dot/50 bg-tone-danger-bg/40",
      )}
    >
      <div className="flex items-center justify-between gap-3">
        <h3 className="m-0 flex items-center gap-2 text-[15px] font-semibold">
          <OctagonX
            size={16}
            aria-hidden="true"
            className="text-intent-danger-foreground"
          />
          Emergency stop
        </h3>
        <StatusChip tone={statusToneOf(badge.tone)} title={badge.title}>
          {badge.label}
        </StatusChip>
      </div>
      <p className="m-0 mt-2 text-[13px] leading-relaxed text-foreground-secondary">
        {state.disabled
          ? `Nothing is being blocked anywhere, whatever this rollout delivers${state.reason ? `. Reason given: ${state.reason}` : ""}.`
          : "When engaged, it stops all blocking across the fleet within one heartbeat. Use it when enforcement itself is the incident; to undo one bundle, roll it back instead."}{" "}
        <Link
          to="/#emergency"
          className="font-medium text-link hover:underline"
        >
          {state.disabled
            ? "Release it on the Overview"
            : "It is on the Overview"}
        </Link>
        .
      </p>
    </section>
  );
}

/* --- Roll back and halt (dialogs) ------------------------------------------ */

/**
 * The Promote confirmation (FL-5): which ring, how many devices, the ring's
 * evidence, that it can be rolled back, and the reason the audit row keeps.
 * Shared by Promote, Promote now, Promote anyway and Promote through all
 * remaining rings.
 */
export function PromoteDialog({
  open,
  rings,
  busy,
  onClose,
  onConfirm,
}: {
  open:
    | { kind: "promote"; row: RollingRollout; force: boolean }
    | { kind: "promote-all"; row: RollingRollout }
    | undefined;
  rings: RingSummary[];
  busy: string | undefined;
  onClose: () => void;
  onConfirm: (
    open:
      | { kind: "promote"; row: RollingRollout; force: boolean }
      | { kind: "promote-all"; row: RollingRollout },
    reason: string,
  ) => void;
}) {
  const impact = open
    ? promoteImpact(rings, open.row, {
        all: open.kind === "promote-all",
        force: open.kind === "promote" && open.force,
      })
    : undefined;
  return (
    <Dialog open={!!open} onOpenChange={(o) => (o ? null : onClose())}>
      <DialogContent showCloseButton={false} className="p-0 sm:max-w-lg">
        <DialogTitle className="sr-only">
          {impact?.title ?? "Promote"}
        </DialogTitle>
        {open && impact ? (
          <ConfirmReason
            title={impact.title}
            body={impact.body}
            confirmLabel={impact.confirmLabel}
            busy={busy === open.kind}
            onConfirm={(reason) => onConfirm(open, reason)}
            onCancel={onClose}
          />
        ) : null}
      </DialogContent>
    </Dialog>
  );
}

/**
 * The Pause and Resume confirmations: what stops or continues, from which
 * ring, what happens to the soak clock, and the reason the audit row and the
 * rollout history keep (required). Shared with the Policies rollout card.
 */
export function PauseResumeDialog({
  open,
  busy,
  onClose,
  onConfirm,
}: {
  open: { kind: "pause" | "resume"; row: RolloutRow } | undefined;
  busy: string | undefined;
  onClose: () => void;
  onConfirm: (
    open: { kind: "pause" | "resume"; row: RolloutRow },
    reason: string,
  ) => void;
}) {
  const row = open?.row;
  const left = row ? soakLeftWords(row) : undefined;
  const title = !open
    ? "Pause"
    : open.kind === "pause"
      ? `Pause bundle v${open.row.bundle_version}?`
      : `Resume bundle v${open.row.bundle_version}?`;
  const body =
    !open || !row
      ? null
      : open.kind === "pause"
        ? `v${row.bundle_version} stops widening at the ${row.ring_name} ring until someone resumes it. Nothing is taken back: the rings it already reached keep being served v${row.bundle_version}, and no ring after the ${row.ring_name} ring is offered it. The ${row.ring_name} ring's soak clock stops${left ? ` with ${left} left` : ""}, so the paused time does not count towards it. Resume continues from the ${row.ring_name} ring; while paused it can still be halted or rolled back.`
        : `v${row.bundle_version} continues from the ${row.ring_name} ring, where it was paused${row.pause_reason ? ` (${row.pause_reason})` : ""}. Its soak carries on${left ? ` with ${left} left` : ""}, since paused time is not counted, and it widens again as its speed and gates allow.${row.ring === 0 ? " Where widening past the pilot ring needs a second person, resuming here waits for one too." : ""}`;
  return (
    <Dialog open={!!open} onOpenChange={(o) => (o ? null : onClose())}>
      <DialogContent showCloseButton={false} className="p-0 sm:max-w-lg">
        <DialogTitle className="sr-only">{title}</DialogTitle>
        {open && row ? (
          <ConfirmReason
            title={title}
            body={body}
            confirmLabel={
              open.kind === "pause" ? "Pause" : `Resume from ${row.ring_name}`
            }
            busy={busy === open.kind}
            onConfirm={(reason) => onConfirm(open, reason)}
            onCancel={onClose}
          />
        ) : null}
      </DialogContent>
    </Dialog>
  );
}

export function RollBackDialog({
  row,
  busy,
  onClose,
  onRollBack,
}: {
  row: RolloutRow | undefined;
  busy: string | undefined;
  onClose: () => void;
  onRollBack: (row: RolloutRow, note: string) => void;
}) {
  return (
    <Dialog open={!!row} onOpenChange={(open) => (open ? null : onClose())}>
      <DialogContent showCloseButton={false} className="p-0 sm:max-w-lg">
        <DialogTitle className="sr-only">
          {row ? `Roll back bundle v${row.bundle_version}` : "Roll back"}
        </DialogTitle>
        {row && row.rollback_to !== undefined ? (
          <ConfirmReason
            title={`Roll back v${row.bundle_version}?`}
            body={`v${row.bundle_version}'s rollout stops and it is offered to no more devices. v${row.rollback_to}'s content is published as a new version and starts at the pilot ring, then canary, like any publish: agents only accept a newer version, so devices that already took v${row.bundle_version} move off it as the new one reaches their ring.`}
            confirmLabel={`Roll back to v${row.rollback_to}`}
            busy={busy === "rollback"}
            onConfirm={(note) => onRollBack(row, note)}
            onCancel={onClose}
          />
        ) : null}
      </DialogContent>
    </Dialog>
  );
}

function HaltDialog({
  row,
  onClose,
  onHalt,
}: {
  row: RolloutRow | undefined;
  onClose: () => void;
  onHalt: (row: RolloutRow, reason: string) => void;
}) {
  const [reason, setReason] = useState("");
  return (
    <Dialog
      open={!!row}
      onOpenChange={(open) => {
        if (!open) {
          setReason("");
          onClose();
        }
      }}
    >
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>
            {row ? `Halt bundle v${row.bundle_version}?` : "Halt"}
          </DialogTitle>
          <DialogDescription>
            Halting is a one-way emergency stop: the bundle spreads no further,
            rings that already received it keep it, and a halt cannot be
            resumed.{" "}
            {row?.rollback_to !== undefined
              ? `To move on, roll back to v${row.rollback_to} or publish again, and either starts again at the pilot ring.`
              : "To move on, publish again, which starts again at the pilot ring."}{" "}
            To stop it only for a while, cancel and use Pause instead, which
            keeps its ring and can be resumed. The reason is recorded in the
            audit log.
          </DialogDescription>
        </DialogHeader>
        <form
          className="grid gap-3"
          onSubmit={(event) => {
            event.preventDefault();
            if (!row || !reason.trim()) return;
            onHalt(row, reason.trim());
            setReason("");
          }}
        >
          <div>
            <label
              htmlFor="halt-reason"
              className="mb-1 block text-[12.5px] font-medium"
            >
              What did you see? (required)
            </label>
            <Input
              id="halt-reason"
              type="text"
              required
              autoFocus
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              placeholder="e.g. agents restarting on the finance laptops"
            />
          </div>
          <DialogFooter>
            <Button
              type="button"
              variant="secondary"
              intent="neutral"
              onClick={() => {
                setReason("");
                onClose();
              }}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              variant="destructive"
              disabled={!reason.trim()}
            >
              Halt
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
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
  onRollBack: () => void;
}) {
  return (
    <section
      className={cn(
        CARD,
        "flex flex-wrap items-start justify-between gap-4 border-tone-danger-dot/50 bg-tone-danger-bg/40 p-5",
      )}
    >
      <div className="min-w-0 flex-1">
        <h2 className="m-0 flex flex-wrap items-center gap-2 text-[15px] font-semibold">
          Bundle v{row.bundle_version} · halted at the {row.ring_name} ring
          <StatusChip tone="danger">halted</StatusChip>
        </h2>
        <p className="m-0 mt-1.5 text-[13px] text-foreground-secondary">
          {row.halt_reason ? `${row.halt_reason}. ` : ""}Rings it already
          reached keep it until it is rolled back or something newer is
          published.
        </p>
        {!isAdmin ? (
          <p className="m-0 mt-1.5 text-[13px] text-foreground-secondary">
            Rolling back requires an admin role.
          </p>
        ) : null}
      </div>
      {isAdmin ? (
        <Button
          variant="secondary"
          intent="undo"
          onClick={onRollBack}
          disabled={busy !== undefined}
        >
          <Undo2 aria-hidden="true" />
          Roll back to v{row.rollback_to}
        </Button>
      ) : null}
    </section>
  );
}

/* --- The ring pipeline ------------------------------------------------------ */

const RING_ICON: Record<number, LucideIcon> = {
  0: FlaskConical,
  1: Bird,
  2: Sunrise,
  3: Users,
  4: Building2,
};

/**
 * How far the current bundle has spread, ring by ring: the rollout
 * pipeline, one stage per ring the server reports (all five, empty ones
 * included), the current ring in the teal current-step look.
 *
 * "Reached" is a state, not a magnitude, so it is written out on each
 * stage rather than read off a colour ramp. Each ring is labelled with its
 * device count and its real share of the fleet — an empty canary ring and
 * a healthy canary ring must not look the same, and a ring's hash cutoff
 * (in its Hint) is not its share. With `health`, the current ring's stage
 * carries its health checklist.
 */
export function RingLadder({
  data,
  health,
  detail,
}: {
  data: RolloutStatus;
  health?: RingHealth;
  /** The rollout's devices one by one (GA27): rows in the current ring, a
   *  count and names in the others, and the load and events lines. */
  detail?: RolloutDevices;
}) {
  const complete = (data.recent ?? []).find((r) => r.status === "complete");
  const liveVersion = data.active?.bundle_version ?? complete?.bundle_version;
  const current = data.active?.ring;
  const total = data.rings.reduce((sum, r) => sum + r.devices, 0);
  const cols = data.rings
    .map((r) =>
      r.ring === current && health ? "minmax(0,1.7fr)" : "minmax(0,1fr)",
    )
    .join(" ");

  return (
    <section aria-label="Rings" className={cn(CARD, "overflow-hidden")}>
      <div
        className="grid grid-cols-1 gap-px bg-border sm:grid-cols-2 xl:grid-cols-(--pipe-cols)"
        style={{ "--pipe-cols": cols } as CSSProperties}
      >
        {data.rings.map((ring) => {
          const stage = ringStage(data, ring.ring);
          const reached = stage !== "waiting";
          const isCurrent = ring.ring === current;
          const share = total === 0 ? 0 : (ring.devices / total) * 100;
          const label = ringShareLabel(ring, total);
          const hint = ringCutoffHint(ring.ring);
          const Icon = RING_ICON[ring.ring] ?? CircleDot;
          return (
            <div
              key={ring.ring}
              data-current={isCurrent || undefined}
              className={cn(
                "flex min-w-0 flex-col gap-2.5 bg-card px-[18px] py-4",
                // The current ring's tint takes muted text under 4.5:1, so
                // inside it the quiet lines use the secondary ink instead.
                isCurrent &&
                  "bg-[color-mix(in_srgb,var(--primary)_9%,var(--card))] shadow-[inset_0_0_0_1.5px_color-mix(in_srgb,var(--primary)_70%,transparent)] [&_.text-muted-foreground]:text-foreground-secondary",
              )}
            >
              <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1.5">
                <Icon
                  size={18}
                  aria-hidden="true"
                  className={cn(
                    "shrink-0",
                    isCurrent ? "text-primary" : "text-muted-foreground",
                  )}
                />
                <span
                  className={cn(
                    "shrink-0 text-[15px] font-semibold capitalize",
                    isCurrent && "text-link",
                  )}
                >
                  {ring.name}
                </span>
                {reached && liveVersion !== undefined ? (
                  <span className="shrink-0 rounded-md border border-border px-1.5 font-mono text-xs">
                    v{liveVersion}
                  </span>
                ) : null}
                <span className="ml-auto shrink-0">
                  {/* The mockup's three words: the ring the bundle is in
                      is being checked, rings before it have it, rings
                      after it wait. */}
                  <StatusChip tone={RING_STAGE_CHIP[stage].tone}>
                    {RING_STAGE_CHIP[stage].label}
                  </StatusChip>
                </span>
              </div>
              <div className="text-[13px] text-foreground-secondary">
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
                  <span className="text-muted-foreground">
                    {" "}
                    · {ring.pinned} pinned
                  </span>
                ) : null}
              </div>
              <span
                aria-hidden="true"
                className="block h-[5px] overflow-hidden rounded-full bg-muted"
              >
                <span
                  className="block h-full rounded-full bg-primary"
                  style={{
                    width: `${Math.max(share, share > 0 ? 2 : 0)}%`,
                  }}
                />
              </span>
              {detail
                ? (() => {
                    const devs = detail.devices.filter(
                      (d) => d.ring === ring.ring,
                    );
                    if (devs.length === 0) return null;
                    const on = devs.filter((d) => d.on_version).length;
                    return isCurrent ? (
                      <RingDevices
                        devices={devs}
                        version={detail.bundle_version}
                      />
                    ) : (
                      <p className="m-0 text-[12.5px] text-foreground-secondary">
                        {on} of {devs.length} on v{detail.bundle_version} ·{" "}
                        {devs.slice(0, 3).map((d, i) => (
                          <Fragment key={d.id}>
                            {i > 0 ? ", " : ""}
                            <Link
                              to={`/devices/${d.id}`}
                              className="text-foreground hover:text-link hover:underline"
                            >
                              {d.hostname}
                            </Link>
                          </Fragment>
                        ))}
                        {devs.length > 3 ? ` and ${devs.length - 3} more` : ""}
                      </p>
                    );
                  })()
                : null}
              {isCurrent && detail ? (
                <RingLoadLines detail={detail} ring={ring.ring} />
              ) : null}
              {isCurrent && health ? <HealthChecklist health={health} /> : null}
            </div>
          );
        })}
      </div>
      <p className="m-0 border-t border-border px-[18px] py-3 text-[12.5px] text-foreground-secondary">
        A device's ring is derived from its id and does not change between
        releases, so a clean canary means the same machines were clean again.
        The pilot ring is filled by hand from the Devices page.
      </p>
    </section>
  );
}

/** A ring's health as the mockup's checklist: what was measured, the
 *  figure on the right, a warn icon where the figure needs a look. */
function HealthChecklist({ health }: { health: RingHealth }) {
  const blockingLow =
    !!health.enforcing && (health.blocking ?? 0) < health.enforcing * 0.8;
  const items: {
    icon: LucideIcon;
    tone: StatusTone;
    label: string;
    value: string;
    note: string;
  }[] = [
    {
      icon:
        health.on_version === health.devices && health.devices > 0
          ? CircleCheck
          : CircleAlert,
      tone:
        health.on_version === health.devices && health.devices > 0
          ? "success"
          : "warning",
      label: "On this bundle",
      value: String(health.on_version),
      note: `of ${health.devices} in the ring · ${health.reporting} reporting`,
    },
    {
      icon: health.crashed_devices > 0 ? CircleAlert : CircleCheck,
      tone: health.crashed_devices > 0 ? "warning" : "success",
      label: "Agents that crashed",
      value: String(health.crashed_devices),
      note: `${health.total_crashes} crashes in total`,
    },
    {
      icon: Clock,
      tone: "neutral",
      label: "Verdict timeouts",
      value: String(health.verdict_timeouts),
      note: "a timeout fails open",
    },
    {
      icon: blockingLow ? CircleAlert : ShieldAlert,
      tone: blockingLow ? "warning" : "neutral",
      label: "Able to block",
      value: health.enforcing
        ? `${health.blocking ?? 0}/${health.enforcing}`
        : "—",
      note: health.enforcing
        ? "enforcing devices with the hook attached"
        : "no device here is set to enforce",
    },
    {
      icon: Cpu,
      tone: "neutral",
      label: "Peak memory",
      value:
        health.on_version > 0
          ? `${Math.round(health.max_rss_bytes / (1 << 20))} MB`
          : "—",
      note:
        health.on_version > 0
          ? `${health.avg_cpu_percent.toFixed(1)}% CPU average`
          : "no device has taken this bundle yet",
    },
  ];
  const toneClass: Record<StatusTone, string> = {
    success: "text-tone-success-dot",
    warning: "text-tone-warning-dot",
    danger: "text-tone-danger-dot",
    info: "text-primary",
    neutral: "text-muted-foreground",
  };
  return (
    <ul className="m-0 mt-1 flex list-none flex-col gap-2 border-t border-border p-0 pt-3 text-[13px]">
      {items.map((it) => (
        <li key={it.label} className="flex items-start gap-2">
          <it.icon
            size={16}
            aria-hidden="true"
            className={cn("mt-px shrink-0", toneClass[it.tone])}
          />
          <span className="min-w-0 flex-1">
            <span className="text-foreground">{it.label}</span>
            <span className="block text-[12px] text-muted-foreground">
              {it.note}
            </span>
          </span>
          <span className="font-medium tabular-nums text-foreground">
            {it.value}
          </span>
        </li>
      ))}
    </ul>
  );
}

/* --- The gate to the next ring --------------------------------------------- */

function scopeLabel(groups: readonly DeviceGroup[], id?: string): string {
  if (!id) return "All devices";
  return groups.find((g) => g.ID === id)?.Name ?? "a device group";
}

/** Pilot, canary, early, broad and general (store.MaxRing + 1). */
export const ROLLOUT_RINGS = 5;

/** "30 min", "2 h", "1 h 30 min". */
function duration(seconds: number): string {
  const m = Math.round(seconds / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  const rest = m % 60;
  return rest ? `${h} h ${rest} min` : `${h} h`;
}

/**
 * What stands between this rollout and the next ring (the mockup's gate
 * card): how it widens (automatic, by hand, no waiting) and the ring's
 * soak, the assessment's own sentence, a ring waiting for reporting
 * devices (with "Promote now"), the deliberate "Promote anyway" when a
 * gate failed, and "Promote through all remaining rings".
 */
function GateCard({
  row,
  scope,
  isAdmin,
  canPromote,
  busy,
  onPromote,
  onPromoteAll,
  gate,
  defaultSoak = 1800,
}: {
  row: RollingRollout;
  scope?: string;
  isAdmin: boolean;
  canPromote: boolean;
  busy: string | undefined;
  onPromote: (force: boolean) => void;
  onPromoteAll: () => void;
  /** The ring's gate setting (GA29), applied to the rollout's speed. */
  gate?: RingGate;
  defaultSoak?: number;
}) {
  const assessment = row.assessment;
  const state = rolloutState(row);
  const speed = row.speed ?? "standard";
  const needsForce = needsForceOf(row);
  const paused = row.status === "paused";
  const showPromoteAll =
    !paused && canPromote && canWalkRings(row.ring, ROLLOUT_RINGS);
  const frozen = assessment?.frozen ?? false;
  const held = assessment?.hold ?? false;

  const eff = effectiveGate(row, gate, defaultSoak);
  // FL-6: a ring that can never gather its reporting floor does not promote
  // by itself, so the card must not promise it will or count down a soak.
  const stuck = speed !== "emergency" && cannotSelfPromote(row);
  const mode = paused
    ? { icon: Pause, label: "Paused" }
    : speed === "emergency"
      ? { icon: Zap, label: "No waiting" }
      : eff.automatic && !stuck
        ? { icon: LockOpen, label: "Automatic" }
        : { icon: Hand, label: "By hand" };
  const soak = speed === "emergency" ? (row.soak_seconds ?? 0) : eff.soak;
  // The server's own count when it sends one: it leaves paused time out,
  // and stands still while the rollout is paused.
  const remaining = assessment?.soak_remaining_seconds;
  const elapsed =
    remaining !== undefined
      ? Math.max(0, soak - remaining)
      : Math.max(
          0,
          (Date.now() - new Date(row.ring_entered_at).getTime()) / 1000,
        );
  const soakPct = Math.min(100, (elapsed / soak) * 100);

  return (
    <section className={cn(CARD, "p-5")}>
      <div className="flex items-center gap-2.5">
        <span className="flex size-[30px] items-center justify-center rounded-full border border-border bg-muted text-foreground-secondary">
          <mode.icon size={15} aria-hidden="true" />
        </span>
        <h3 className="m-0 text-xs font-semibold tracking-[0.06em] text-foreground-secondary uppercase">
          Next ring · {mode.label}
          {scope ? ` · ${scope}` : ""}
        </h3>
      </div>
      <p className="m-0 mt-2.5 text-[13px] leading-relaxed text-foreground-secondary">
        {stuck && assessment
          ? `${eff.automatic ? "Promoting by itself" : "Promoting"} needs ${assessment.reporting_needed} ${row.ring_name} devices to report for ${duration(soak)} with no errors, and this ring has ${
              assessment.health.devices === 0
                ? "none"
                : `only ${assessment.health.devices}`
            }.`
          : speed !== "emergency" && assessment
            ? `${eff.automatic ? "Promotes by itself" : "An owner or admin promotes"} when ${
                assessment.reporting_needed
              } ${row.ring_name} ${assessment.reporting_needed === 1 ? "device has" : "devices have"} reported for ${duration(soak)} with no errors.`
            : SPEED_INFO[speed].description}
        {eff.fromGate ? " Set by this ring's gate." : ""}
      </p>
      {speed !== "emergency" && !stuck ? (
        <div className="mt-3">
          <span
            className="block h-[5px] overflow-hidden rounded-full bg-muted"
            title={`In the ${row.ring_name} ring for ${duration(Math.min(elapsed, soak))} of its ${duration(soak)} soak.`}
            aria-hidden="true"
          >
            <span
              className={cn(
                "block h-full rounded-full",
                assessment?.soaked
                  ? "bg-tone-success-dot"
                  : "bg-tone-warning-dot",
              )}
              style={{ width: `${soakPct}%` }}
            />
          </span>
          <p className="m-0 mt-1.5 text-[12.5px] text-muted-foreground">
            {duration(soak)} soak in{" "}
            {eff.fromGate ? `the ${row.ring_name} ring` : "each ring"}
            {assessment?.soaked
              ? " · this ring's soak is over"
              : paused
                ? ` · stopped while paused${soakLeftWords(row) ? `, ${soakLeftWords(row)} left` : ""}`
                : assessment?.soak_ends_at
                  ? ` · ends ${relativeTime(assessment.soak_ends_at)}`
                  : ""}
          </p>
        </div>
      ) : null}

      <div className="mt-3 flex flex-col gap-3 empty:hidden">
        {assessment && (assessment.awaiting_devices || stuck) ? (
          <RingAwaitingDevices
            ringName={row.ring_name}
            reportingNeeded={assessment.reporting_needed}
            canPromote={canPromote}
            busy={busy !== undefined}
            onPromote={() => onPromote(false)}
            text={stuck ? state.text : undefined}
          />
        ) : assessment ? (
          <Notice tone={state.tone}>{state.text}</Notice>
        ) : null}

        {isAdmin && needsForce ? (
          <div className="rounded-lg border border-tone-warning-dot/40 bg-tone-warning-bg p-3 text-[13px] text-tone-warning-fg">
            {frozen
              ? "Promotion is frozen. Promoting anyway is recorded as an override in the audit log."
              : held
                ? "Policy impact is well above earlier versions. If that is what this change was meant to do, promote it anyway; it is recorded as an override in the audit log."
                : "The fleet's health is over a threshold. Promoting anyway is recorded as an override in the audit log."}{" "}
            <Button
              variant="destructive"
              size="sm"
              className="mt-2"
              onClick={() => onPromote(true)}
              disabled={busy !== undefined}
            >
              Promote anyway
            </Button>
          </div>
        ) : null}

        {isAdmin && showPromoteAll ? (
          <div>
            <PromoteThroughRingsButton
              hint={PROMOTE_BUNDLE_THROUGH_RINGS_HINT}
              busy={busy === "promote-all"}
              disabled={busy !== undefined}
              size="sm"
              onClick={onPromoteAll}
            />
          </div>
        ) : null}
      </div>

      <div className="mt-3 border-t border-border pt-3 text-[12.5px] leading-relaxed text-muted-foreground">
        {isAdmin ? (
          <>
            Pause stops the bundle widening for a while and Resume continues it
            from the same ring. Halt is a one-way emergency stop: rings that
            already received the bundle keep it, and a halt cannot be resumed.
            Rolling back also stops it, and publishes the version before it
            again as a new version.
            {row.rollback_to === undefined ? (
              <span className="mt-1.5 block">
                v{row.bundle_version} is the first bundle published for this
                scope, so there is no earlier version to roll back to. Halt it,
                or disable the policy and publish.
              </span>
            ) : null}
          </>
        ) : (
          "Promoting, pausing, halting or rolling back a rollout requires an admin role."
        )}
      </div>
    </section>
  );
}

/** What devices on this bundle do, against the same ring on the versions
 *  before it: the policy-impact gate's reading. */
function ImpactCard({
  row,
  impact,
}: {
  row: RolloutRow;
  impact: RolloutImpact;
}) {
  return (
    <section className={cn(CARD, "overflow-hidden")}>
      <header className="border-b border-border px-5 py-4">
        <h3 className="m-0 text-[15px] font-semibold">
          Policy impact in the {row.ring_name} ring
        </h3>
        <p className="m-0 mt-0.5 text-[12.5px] text-foreground-secondary">
          Bundle v{row.bundle_version}, against the same ring on earlier
          versions
        </p>
      </header>
      <ImpactTable impact={impact} />
    </section>
  );
}

function ImpactTable({ impact }: { impact: RolloutImpact }) {
  if (!impact.checked)
    return (
      <p className="m-0 px-5 py-4 text-[13px] text-foreground-secondary">
        Policy impact not checked: {impact.skipped}.
      </p>
    );
  const th =
    "h-[42px] px-3 py-0 align-middle font-sans text-xs font-medium text-muted-foreground";
  return (
    <>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-sm">
          <thead>
            <tr className="bg-head">
              <th scope="col" className={cn(th, "text-left")}>
                Measure
              </th>
              <th scope="col" className={cn(th, "text-right")}>
                Count
              </th>
              <th scope="col" className={cn(th, "text-right")}>
                Per device / day
              </th>
              <th scope="col" className={cn(th, "text-right")}>
                Before
              </th>
            </tr>
          </thead>
          <tbody>
            {(impact.metrics ?? []).map((m) => (
              <tr
                key={m.name}
                data-tripped={m.tripped || undefined}
                className="h-[54px] border-b border-border/60 last:border-0"
              >
                <td className="px-4 py-2 align-middle">
                  <div>{METRIC_LABEL[m.name] ?? m.name}</div>
                  {m.tripped ? (
                    <StatusChip tone="warning" variant="tint" className="mt-1">
                      {impactComparison(m)}
                    </StatusChip>
                  ) : (
                    <span className="text-[12.5px] text-muted-foreground">
                      {impactComparison(m)}
                    </span>
                  )}
                </td>
                <td className="px-4 text-right align-middle tabular-nums">
                  {m.count.toLocaleString()}
                </td>
                <td className="px-4 text-right align-middle tabular-nums">
                  {perDeviceDay(m.rate)}
                </td>
                <td className="px-4 text-right align-middle tabular-nums text-foreground-secondary">
                  {perDeviceDay(m.baseline_rate)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="m-0 border-t border-border px-5 py-3 text-[12.5px] text-foreground-secondary">
        "Before" is the same ring on earlier versions over the 7 days before
        this rollout started. A measure more than three times that rate, and
        above a small floor, holds the rollout for review instead of widening
        it.
      </p>
    </>
  );
}

/* --- History -------------------------------------------------------------- */

/** The history's tooltip for a rollout a newer publish stopped. */
const STOPPED_HINT =
  "A newer bundle was published before this one finished, so it stopped widening; the rings it reached keep it until a newer bundle reaches them.";

function statusWords(row: RolloutRow): string {
  return row.status === "superseded"
    ? "superseded by a newer bundle"
    : row.status === "stopped"
      ? "stopped widening"
      : row.status === "rolled_back"
        ? "rolled back"
        : row.status;
}

function statusTone(row: RolloutRow): StatusTone {
  return row.status === "complete"
    ? "success"
    : row.status === "paused"
      ? "warning"
      : row.status === "rolling" ||
          row.status === "superseded" ||
          row.status === "stopped"
        ? "neutral"
        : "danger";
}

function RolloutHistory({ data }: { data: RolloutStatus }) {
  const rows = data.recent ?? [];
  const th =
    "h-[42px] px-3 py-0 text-left align-middle font-sans text-xs font-medium text-muted-foreground";

  return (
    <div className="flex flex-col gap-2.5">
      <SectionHead
        title="Rollout history"
        meta="Recent rollouts, one row each, with how far each one got."
      />
      <div className={cn(CARD, "overflow-hidden")}>
        {rows.length === 0 ? (
          <EmptyState title="No bundle has been published yet, so nothing is rolling out." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-sm">
              <thead>
                <tr className="bg-head">
                  <th scope="col" className={th}>
                    Started
                  </th>
                  <th scope="col" className={th}>
                    Bundle
                  </th>
                  <th scope="col" className={th}>
                    Reached
                  </th>
                  <th scope="col" className={th}>
                    Status
                  </th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr
                    key={row.id}
                    className="h-[54px] border-b border-border last:border-0 hover:bg-muted"
                  >
                    <td
                      className="px-3 py-0 align-middle whitespace-nowrap text-foreground-secondary tabular-nums"
                      title={absoluteTime(row.started_at)}
                    >
                      {relativeTime(row.started_at)}
                    </td>
                    <td className="px-3 py-1.5 align-middle">
                      <div className="font-medium tabular-nums">
                        v{row.bundle_version}
                      </div>
                      <div className="text-[12.5px] text-muted-foreground [overflow-wrap:anywhere]">
                        {row.halt_reason ?? "—"}
                      </div>
                    </td>
                    <td className="px-3 py-0 align-middle">
                      <StatusChip tone="info" variant="tint">
                        {row.status === "complete"
                          ? "every ring"
                          : row.ring_name}
                      </StatusChip>
                    </td>
                    <td className="px-3 py-0 align-middle">
                      <StatusChip
                        tone={statusTone(row)}
                        title={
                          row.status === "superseded"
                            ? "A newer bundle reached the rings this one had; the newer one carries every rule this one did."
                            : row.status === "stopped"
                              ? STOPPED_HINT
                              : undefined
                        }
                      >
                        {statusWords(row)}
                      </StatusChip>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

/* --- What changed ---------------------------------------------------------- */

/** The bundle this one replaced in the same scope: the newest earlier
 *  version published to the same device group (or to every device). */
export function previousInScope(
  bundles: readonly BundleSummary[],
  version: number,
  groupId?: string,
): number | undefined {
  let best: number | undefined;
  for (const b of bundles) {
    if ((b.device_group_id ?? "") !== (groupId ?? "")) continue;
    if (b.version >= version) continue;
    if (best === undefined || b.version > best) best = b.version;
  }
  return best;
}

const CHANGE_WORDS: Record<string, string> = {
  added: "added",
  enabled: "turned on",
  changed: "changed",
  disabled: "turned off",
  deleted: "deleted",
  removed: "removed",
};

/**
 * What the rolling bundle changes (the mockup's "What changed"): the
 * bundle compare between it and the one it replaced in its scope, with
 * the counts in the header and a link to the full compare on Policies.
 */
function WhatChanged({
  row,
  onUnauthenticated,
}: {
  row: RollingRollout;
  onUnauthenticated: () => void;
}) {
  const bundles = useAsync(() => api.bundles(), [], { onUnauthenticated });
  const from = bundles.data
    ? previousInScope(bundles.data, row.bundle_version, row.device_group_id)
    : undefined;
  const to = row.bundle_version;
  const diff = useAsync(
    () =>
      from !== undefined
        ? api.compareBundles(from, to)
        : Promise.resolve(undefined),
    [from, to],
    { onUnauthenticated },
  );
  const changes = diff.data?.changes ?? [];
  const counts = Object.entries(
    changes.reduce<Record<string, number>>((acc, c) => {
      acc[c.change] = (acc[c.change] ?? 0) + 1;
      return acc;
    }, {}),
  )
    .map(([k, n]) => `${n} ${CHANGE_WORDS[k] ?? k}`)
    .join(" · ");

  return (
    <div className="flex flex-col gap-2.5">
      <SectionHead
        title="What changed"
        meta={
          from !== undefined
            ? `What v${to} changes from v${from}.`
            : `What v${to} carries.`
        }
      />
      <section
        aria-label={`What changed in v${to}`}
        className={cn(CARD, "overflow-hidden")}
      >
        <div className="flex flex-wrap items-center gap-2.5 border-b border-border px-4 py-3.5">
          {from !== undefined ? (
            <>
              <span className="rounded-md border border-border bg-card px-1.5 font-mono text-xs">
                v{from}
              </span>
              <ArrowRight
                size={14}
                aria-hidden="true"
                className="text-muted-foreground"
              />
            </>
          ) : null}
          <span className="rounded-md border border-border bg-card px-1.5 font-mono text-xs">
            v{to}
          </span>
          {counts ? (
            <span className="ml-auto text-xs text-muted-foreground">
              {counts}
            </span>
          ) : null}
        </div>
        <div className="p-3">
          {bundles.loading && !bundles.data ? (
            <Loading />
          ) : bundles.error ? (
            <Notice>{bundles.error}</Notice>
          ) : from === undefined ? (
            <p className="m-0 text-[13px] text-foreground-secondary">
              v{to} is the first bundle in its scope, so there is nothing
              earlier to compare it with.
            </p>
          ) : diff.error ? (
            <Notice>{diff.error}</Notice>
          ) : !diff.data ? (
            <Loading />
          ) : !diff.data.contents_recorded ? (
            <p className="m-0 text-[13px] text-foreground-secondary">
              The contents of one of these versions were not recorded, so they
              cannot be compared.
            </p>
          ) : (
            <ChangeList
              changes={changes}
              empty={`v${from} and v${to} carry the same policies and classifiers.`}
            />
          )}
        </div>
        <div className="flex items-center justify-end border-t border-border px-4 py-2.5 text-[13px]">
          <Link to="/policies#versions" className="text-link hover:underline">
            Full compare on Policies →
          </Link>
        </div>
      </section>
    </div>
  );
}
