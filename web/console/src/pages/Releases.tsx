import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Square } from "lucide-react";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { api } from "../lib/api";
import {
  EmergencyStopNotices,
  ENGAGE_HINT,
  useEmergencyStop,
} from "../components/EmergencyStop";
import { Hint } from "../components/ui/hint";
import { AgentVersionCard } from "../components/AgentVersionCard";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  ACTION_LABEL,
  fleetReleases,
  releaseAction,
  type ReleaseAction,
  needsAttention,
  releaseHref,
  releaseKey,
  STATUS_LABEL,
  TYPE_LABEL,
  type FleetRelease,
  type ReleaseStatus,
  type ReleaseType,
} from "../lib/fleetReleases";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { Button } from "@/components/ui/button";
import { ConfirmReason, Segmented } from "../components/ui";
import { cn } from "../lib/utils";

/** The Health column: a moving release nothing has held is healthy; the
 *  rest read as their status. */
const HEALTH: Record<ReleaseStatus, { label: string; tone: string }> = {
  rolling: { label: "Healthy", tone: "good" },
  held: { label: STATUS_LABEL.held, tone: "warning" },
  paused: { label: STATUS_LABEL.paused, tone: "warning" },
  complete: { label: STATUS_LABEL.complete, tone: "good" },
  stopped: { label: STATUS_LABEL.stopped, tone: "neutral" },
};

const TYPES: ReleaseType[] = ["policy", "patch", "agent"];
const TYPE_TONE: Record<ReleaseType, string> = {
  policy: "bg-tone-info-bg text-tone-info-fg",
  agent: "bg-tone-neutral-bg text-tone-neutral-fg",
  patch: "bg-[color-mix(in_srgb,#8b5cf6_16%,transparent)] text-[#a78bfa]",
};
const TYPE_PILL: Record<ReleaseType, string> = {
  policy: "Policy",
  agent: "Agent",
  patch: "Patch",
};

type Show = "all" | "needs" | "moving" | "done";
const SHOW: Record<Show, (r: FleetRelease) => boolean> = {
  all: () => true,
  needs: (r) => r.status === "held" || r.status === "paused",
  moving: (r) => r.status === "rolling",
  done: (r) => r.status === "complete" || r.status === "stopped",
};

const TYPE_KEY = "releases.type";
/** The type a person starts on: their last choice, else by role (an analyst
 *  works on policy changes; everyone else sees every type). */
function initialType(role?: string): ReleaseType | "all" {
  try {
    const saved = localStorage.getItem(TYPE_KEY);
    if (saved === "all" || TYPES.includes(saved as ReleaseType))
      return saved as ReleaseType | "all";
  } catch {
    /* storage unavailable */
  }
  return role === "analyst" ? "policy" : "all";
}

/** One segment per ring: done (green), where it is now (blue while moving,
 *  orange when held or paused), still to come (dim). */
function RingBar({ r, rings }: { r: FleetRelease; rings: string[] }) {
  return (
    <div
      className="grid min-w-[240px] gap-1"
      style={{
        gridTemplateColumns: `repeat(${Math.max(rings.length, 1)}, minmax(0, 1fr))`,
      }}
      role="img"
      aria-label={
        r.status === "complete"
          ? "Through every ring"
          : `${r.ring_name}: ring ${r.ring + 1} of ${rings.length}`
      }
    >
      {rings.map((name, i) => {
        const done = r.status === "complete" || i < r.ring;
        const here = !done && i === r.ring && r.status !== "stopped";
        return (
          <div
            key={name}
            data-ring={name}
            data-state={done ? "done" : here ? "here" : "todo"}
            className="min-w-0"
          >
            <div
              className={cn(
                "mb-1 truncate text-[11px]",
                here ? "font-medium text-foreground" : "text-muted-foreground",
              )}
            >
              {name}
            </div>
            <div
              style={{ "--i": i } as React.CSSProperties}
              className={cn(
                "anim-fill h-1.5 rounded-full",
                here && r.status === "rolling" && "anim-here",
                done
                  ? "bg-success"
                  : here
                    ? r.status === "rolling"
                      ? "bg-tone-info-dot"
                      : "bg-warning"
                    : "bg-muted",
              )}
            />
          </div>
        );
      })}
    </div>
  );
}

/** One clear next step per row (Resume when paused, else Promote); the
 *  rest sit in a More menu. */
const NEXT_STEP: ReleaseAction[] = ["resume", "promote", "pause", "rollback"];
function RowActions({
  release,
  onAct,
}: {
  release: FleetRelease;
  onAct: (a: ReleaseAction) => void;
}) {
  const all = release.actions ?? [];
  const first = NEXT_STEP.find((a) => all.includes(a)) ?? all[0]!;
  const rest = all.filter((a) => a !== first);
  return (
    <span className="mt-1.5 inline-flex flex-wrap items-center gap-1">
      <Button
        type="button"
        size="sm"
        variant={
          first === "resume" || first === "promote" ? "default" : "outline"
        }
        onClick={() => onAct(first)}
      >
        {ACTION_LABEL[first]}
      </Button>
      {rest.length > 0 ? (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button type="button" size="sm" variant="outline">
              More
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            {rest.map((a) => (
              <DropdownMenuItem key={a} onSelect={() => onAct(a)}>
                {ACTION_LABEL[a]}
              </DropdownMenuItem>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
      ) : null}
    </span>
  );
}

function nextText(r: FleetRelease): string {
  switch (r.status) {
    case "held":
    case "paused":
      return "Needs you";
    case "complete":
      return `Done ${relativeTime(r.finished_at ?? r.ring_since)}`;
    case "stopped":
      return "Stopped";
    default:
      return `In ${r.ring_name} since ${relativeTime(r.ring_since)}`;
  }
}

/**
 * v2 plan item 12: every change travelling to the fleet, whichever engine
 * moves it, in one table (the mockup's Releases screen): what it is and
 * where it applies, its preset, a bar across the rings, its health, and what
 * comes next with the actions a person may take now.
 */
export function Releases({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const [pickedType, setType] = useState<ReleaseType | "all" | undefined>();
  const [show, setShow] = useState<Show>("all");
  const [pending, setPending] = useState<
    { release: FleetRelease; action: ReleaseAction } | undefined
  >();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const data = useAsync(() => fleetReleases({ limit: 100 }), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });

  const session = useAsync(() => api.session(), [], { onUnauthenticated });
  const type = pickedType ?? initialType(session.data?.role);
  const all = useMemo(() => data.data?.releases ?? [], [data.data]);
  const shown = useMemo(
    () =>
      all.filter((r) => (type === "all" || r.type === type) && SHOW[show](r)),
    [all, type, show],
  );
  const attention = needsAttention(all);

  const act = async (reason: string) => {
    if (!pending) return;
    setBusy(true);
    setError(undefined);
    try {
      await releaseAction(pending.release, pending.action, reason);
      setPending(undefined);
      data.reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not do that");
    } finally {
      setBusy(false);
    }
  };

  const win = useAsync(() => api.rolloutWindow(), [], { onUnauthenticated });
  const stop = useEmergencyStop({ onUnauthenticated });
  const [releasingStop, setReleasingStop] = useState(false);
  const isAdmin =
    session.data?.role === "owner" || session.data?.role === "admin";
  const [agentOpen, setAgentOpen] = useState(false);
  const w = win.data;
  const frozen = !!w?.freeze_until && new Date(w.freeze_until) > new Date();
  const windowLabel = !w
    ? "Promotion window"
    : frozen
      ? "Frozen"
      : w.enabled && !w.open_now
        ? "Window closed"
        : w.enabled
          ? "Window open · no freeze"
          : "No window · no freeze";

  const header = (
    <PageHeader
      title="Releases"
      description="Every policy, patch and agent version moving through the rings, with the same checks and controls. This page replaces Publish & rollout."
      actions={
        <>
          <Button
            variant="ghost"
            size="sm"
            asChild
            title="Promotion window and freezes: change them in Settings › Rollout"
          >
            <Link to="/settings/rollout#promotion-window">{windowLabel}</Link>
          </Button>
          {isAdmin ? (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button type="button" variant="outline" size="sm">
                  New release
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuItem asChild>
                  <Link to="/policies">Policy change</Link>
                </DropdownMenuItem>
                <DropdownMenuItem asChild>
                  <Link to="/patches/deployments">Patch</Link>
                </DropdownMenuItem>
                <DropdownMenuItem onSelect={() => setAgentOpen(true)}>
                  Agent update
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          ) : null}
          {isAdmin && stop.data && !stop.data.disabled ? (
            <Hint text={ENGAGE_HINT}>
              <Button type="button" intent="danger" onClick={stop.startEngage}>
                <Square size={15} aria-hidden="true" />
                Emergency stop
              </Button>
            </Hint>
          ) : null}
        </>
      }
    />
  );
  const agentDialog = (
    <Dialog
      open={agentOpen}
      onOpenChange={(o) => {
        setAgentOpen(o);
        if (!o) data.reload();
      }}
    >
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>New agent update</DialogTitle>
          <DialogDescription>
            Pick a version and it rolls through the same rings and pause rules
            as policies and patches, starting at the pilot ring.
          </DialogDescription>
        </DialogHeader>
        <AgentVersionCard
          isAdmin={isAdmin}
          onUnauthenticated={onUnauthenticated}
        />
      </DialogContent>
    </Dialog>
  );

  if (data.loading && !data.data)
    return (
      <>
        {header}
        <BlockSkeleton />
      </>
    );
  if (data.error && !data.data)
    return (
      <>
        {header}
        <ErrorState what="releases" onRetry={data.reload} />
      </>
    );

  const rings = data.data?.rings ?? [];
  return (
    <>
      {header}
      {agentDialog}
      <EmergencyStopNotices isAdmin={isAdmin} control={stop} />
      {stop.data?.disabled && isAdmin ? (
        <div className="mb-3">
          {releasingStop ? (
            <ConfirmReason
              title="Release the emergency stop?"
              body="Agents apply verdicts again from their next heartbeat. Say why; it goes in the audit log."
              confirmLabel="Release the stop"
              busy={stop.busy}
              onConfirm={(reason) => {
                void stop
                  .set(false, reason)
                  .then(() => setReleasingStop(false));
              }}
              onCancel={() => setReleasingStop(false)}
            />
          ) : (
            <Button size="sm" onClick={() => setReleasingStop(true)}>
              Release the emergency stop
            </Button>
          )}
        </div>
      ) : null}
      {attention > 0 ? (
        <p
          role="status"
          className="mb-3 rounded-md border border-warning/40 bg-tone-warning-bg/40 px-3 py-2 text-[13px]"
        >
          {attention} {attention === 1 ? "release needs" : "releases need"} a
          person: held by a check, or paused.
        </p>
      ) : null}

      {error ? (
        <p role="alert" className="mb-3 text-[13px] text-destructive">
          {error}
        </p>
      ) : null}
      {pending ? (
        <div className="mb-3">
          <ConfirmReason
            title={`${ACTION_LABEL[pending.action]} ${pending.release.title}?`}
            body={confirmBody(pending.action, pending.release, rings)}
            confirmLabel={ACTION_LABEL[pending.action]}
            busy={busy}
            onConfirm={(reason) => void act(reason)}
            onCancel={() => setPending(undefined)}
          />
        </div>
      ) : null}

      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <Segmented<Show>
          kind="tabs"
          label="Which releases"
          value={show}
          onChange={setShow}
          options={[
            { value: "all", label: "All", count: all.length },
            {
              value: "needs",
              label: "Needs you",
              count: all.filter(SHOW.needs).length,
            },
            { value: "moving", label: "Moving" },
            { value: "done", label: "Done" },
          ]}
        />
        <Segmented<ReleaseType | "all">
          kind="tabs"
          label="Type"
          value={type}
          onChange={(v) => {
            setType(v);
            try {
              localStorage.setItem(TYPE_KEY, v);
            } catch {
              /* storage unavailable */
            }
          }}
          options={[
            { value: "all", label: "All" },
            ...TYPES.map((t) => ({ value: t, label: TYPE_PILL[t] })),
          ]}
        />
      </div>

      {shown.length === 0 ? (
        <EmptyState
          title="No releases"
          hint="Publish a policy, start an agent update or deploy a patch and it appears here."
        />
      ) : (
        <div className="overflow-x-auto rounded-lg border border-border bg-card">
          <table className="w-full border-collapse text-[13px]">
            <thead>
              <tr className="text-left text-muted-foreground">
                <th className="px-4 py-2.5 font-medium">Release</th>
                <th className="px-3 py-2.5 font-medium">Preset</th>
                <th className="px-3 py-2.5 font-medium">
                  Rings
                  {rings.length > 1
                    ? ` · ${rings[0]} → ${rings[rings.length - 1]}`
                    : ""}
                </th>
                <th className="px-3 py-2.5 font-medium">Health</th>
                <th className="px-4 py-2.5 font-medium">Next</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((r, i) => (
                <tr
                  key={releaseKey(r)}
                  style={{ "--i": i } as React.CSSProperties}
                  className="anim-rise border-t border-border align-top transition-colors hover:bg-muted/40"
                >
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={cn(
                          "rounded px-1.5 py-0.5 text-[10.5px] font-semibold uppercase tracking-wide",
                          TYPE_TONE[r.type],
                        )}
                        title={TYPE_LABEL[r.type]}
                      >
                        {TYPE_PILL[r.type]}
                      </span>
                      <Link
                        to={releaseHref(r)}
                        className="font-semibold hover:underline"
                      >
                        {r.title}
                      </Link>
                    </div>
                    {r.reason ? (
                      <div className="mt-0.5 text-[12px] text-muted-foreground">
                        {r.reason}
                      </div>
                    ) : null}
                    <span className="mt-1.5 inline-block rounded border border-border px-1.5 py-0.5 text-[11.5px] text-muted-foreground">
                      {r.scope}
                    </span>
                  </td>
                  <td className="px-3 py-3 capitalize">{r.preset}</td>
                  <td className="px-3 py-3">
                    <RingBar r={r} rings={rings} />
                  </td>
                  <td className="px-3 py-3">
                    <StatusChip
                      variant="tint"
                      tone={statusToneOf(HEALTH[r.status].tone)}
                    >
                      {HEALTH[r.status].label}
                    </StatusChip>
                  </td>
                  <td className="px-4 py-3">
                    <div
                      className={cn(
                        SHOW.needs(r) && "font-semibold text-warning",
                      )}
                      title={absoluteTime(r.finished_at ?? r.ring_since)}
                    >
                      {nextText(r)}
                    </div>
                    {(r.actions ?? []).length > 0 ? (
                      <RowActions
                        release={r}
                        onAct={(action) => setPending({ release: r, action })}
                      />
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

/** What the confirm says before an action runs: for Promote, the ring it
 *  moves to and, when the release carries its ring counts (the list does
 *  not; the detail does), how many devices that reaches. */
function confirmBody(
  action: string,
  rel: FleetRelease,
  ringNames: string[],
): string {
  const base =
    "Say why. It is recorded on the release's own audit trail, and its own checks and approvals still apply.";
  if (action !== "promote") return base;
  const next = rel.chart_data?.find((c) => c.ring === rel.ring + 1);
  const to = next?.ring_name ?? ringNames[rel.ring + 1];
  if (!to) return base;
  const reach =
    next !== undefined
      ? `, offering it to ${next.devices} ${next.devices === 1 ? "device" : "devices"} there`
      : "";
  const back = rel.actions?.includes("rollback")
    ? " It can be rolled back."
    : "";
  return `Moves it from ${rel.ring_name} to ${to}${reach}.${back} ${base}`;
}
