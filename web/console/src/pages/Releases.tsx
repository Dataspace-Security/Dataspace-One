import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  ACTION_LABEL,
  fleetReleases,
  releaseAction,
  type ReleaseAction,
  lanes,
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
import { ConfirmReason } from "../components/ui";
import { cn } from "../lib/utils";

const STATUS_TONE: Record<ReleaseStatus, string> = {
  rolling: "info",
  held: "warning",
  paused: "warning",
  complete: "good",
  stopped: "neutral",
};

const TYPES: ReleaseType[] = ["policy", "agent", "patch"];
const STATUSES: ReleaseStatus[] = [
  "rolling",
  "held",
  "paused",
  "complete",
  "stopped",
];

function Toggle({
  on,
  onClick,
  children,
}: {
  on: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <Button
      type="button"
      size="sm"
      variant={on ? "default" : "outline"}
      aria-pressed={on}
      onClick={onClick}
    >
      {children}
    </Button>
  );
}

function toggled<T>(list: T[], v: T): T[] {
  return list.includes(v) ? list.filter((x) => x !== v) : [...list, v];
}

/**
 * v2 plan item 12: every change travelling to the fleet, whichever engine
 * moves it. Ring lanes for what is moving now, type and status filters, and
 * the full history below. Acting on a release (promote, pause, roll back)
 * stays on each type's own page until the shared actions land.
 */
export function Releases({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const [types, setTypes] = useState<ReleaseType[]>([]);
  const [statuses, setStatuses] = useState<ReleaseStatus[]>([]);
  const [pending, setPending] = useState<
    { release: FleetRelease; action: ReleaseAction } | undefined
  >();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const data = useAsync(() => fleetReleases({ limit: 100 }), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });

  const all = useMemo(() => data.data?.releases ?? [], [data.data]);
  const shown = useMemo(
    () =>
      all.filter(
        (r) =>
          (types.length === 0 || types.includes(r.type)) &&
          (statuses.length === 0 || statuses.includes(r.status)),
      ),
    [all, types, statuses],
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

  const header = (
    <PageHeader
      title="Releases"
      description="Policy bundles, agent updates and patches, moving through the same five rings."
    />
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
      {attention > 0 ? (
        <p
          role="status"
          className="mb-3 rounded-md border border-border bg-card px-3 py-2 text-[13px]"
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
            body="Say why. It is recorded on the release's own audit trail, and its own checks and approvals still apply."
            confirmLabel={ACTION_LABEL[pending.action]}
            busy={busy}
            onConfirm={(reason) => void act(reason)}
            onCancel={() => setPending(undefined)}
          />
        </div>
      ) : null}

      <section aria-label="Moving now" className="mb-5">
        <h2 className="mb-2 text-[13px] font-semibold">Moving now</h2>
        <div
          className="grid gap-2"
          style={{
            gridTemplateColumns: `repeat(${Math.max(rings.length, 1)}, minmax(0, 1fr))`,
          }}
        >
          {lanes(shown, rings).map((lane) => (
            <div
              key={lane.ring}
              data-lane={lane.name}
              className="min-h-[72px] rounded-md border border-border bg-card p-2"
            >
              <div className="mb-1 text-[12px] font-medium text-muted-foreground">
                {lane.name}
              </div>
              {lane.releases.map((r) => (
                <div
                  key={releaseKey(r)}
                  className={cn(
                    "mb-1 truncate rounded bg-muted px-2 py-1 text-[12.5px]",
                    r.status !== "rolling" && "ring-1 ring-warning",
                  )}
                  title={`${r.title} · ${STATUS_LABEL[r.status]}`}
                >
                  {r.title}
                </div>
              ))}
            </div>
          ))}
        </div>
      </section>

      <div
        className="mb-3 flex flex-wrap items-center gap-2"
        role="group"
        aria-label="Filters"
      >
        {TYPES.map((t) => (
          <Toggle
            key={t}
            on={types.includes(t)}
            onClick={() => setTypes(toggled(types, t))}
          >
            {TYPE_LABEL[t]}
          </Toggle>
        ))}
        <span aria-hidden="true" className="mx-1 h-5 w-px bg-border" />
        {STATUSES.map((s) => (
          <Toggle
            key={s}
            on={statuses.includes(s)}
            onClick={() => setStatuses(toggled(statuses, s))}
          >
            {STATUS_LABEL[s]}
          </Toggle>
        ))}
      </div>

      {shown.length === 0 ? (
        <EmptyState
          title="No releases"
          hint="Publish a policy, start an agent update or deploy a patch and it appears here."
        />
      ) : (
        <table className="w-full border-collapse text-[13px]">
          <thead>
            <tr className="text-left text-muted-foreground">
              <th className="py-2 pr-3 font-medium">Release</th>
              <th className="py-2 pr-3 font-medium">Type</th>
              <th className="py-2 pr-3 font-medium">Scope</th>
              <th className="py-2 pr-3 font-medium">Ring</th>
              <th className="py-2 pr-3 font-medium">Status</th>
              <th className="py-2 pr-3 font-medium">Speed</th>
              <th className="py-2 pr-3 font-medium">Started</th>
              <th className="py-2 font-medium" />
            </tr>
          </thead>
          <tbody>
            {shown.map((r: FleetRelease) => (
              <tr key={releaseKey(r)} className="border-t border-border">
                <td className="py-2 pr-3">
                  <Link to={releaseHref(r)} className="font-medium">
                    {r.title}
                  </Link>
                  {r.reason ? (
                    <div className="text-[12px] text-muted-foreground">
                      {r.reason}
                    </div>
                  ) : null}
                </td>
                <td className="py-2 pr-3">{TYPE_LABEL[r.type]}</td>
                <td className="py-2 pr-3">{r.scope}</td>
                <td className="py-2 pr-3">{r.ring_name}</td>
                <td className="py-2 pr-3">
                  <StatusChip
                    variant="tint"
                    tone={statusToneOf(STATUS_TONE[r.status])}
                  >
                    {STATUS_LABEL[r.status]}
                  </StatusChip>
                </td>
                <td className="py-2 pr-3 capitalize">{r.preset}</td>
                <td className="py-2 pr-3" title={absoluteTime(r.started_at)}>
                  {relativeTime(r.started_at)}
                </td>
                <td className="py-2 text-right">
                  <span className="inline-flex gap-1">
                    {(r.actions ?? []).map((a) => (
                      <Button
                        key={a}
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => setPending({ release: r, action: a })}
                      >
                        {ACTION_LABEL[a]}
                      </Button>
                    ))}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
