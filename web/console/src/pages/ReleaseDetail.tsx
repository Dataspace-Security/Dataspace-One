import { useState } from "react";
import { useParams, Link } from "react-router-dom";
import { api, type RollingRollout } from "../lib/api";
import {
  ACTION_LABEL,
  fleetRelease,
  releaseAction,
  releaseHistory,
  STATUS_LABEL,
  TYPE_LABEL,
  type FleetRelease,
  type ReleaseAction,
  type ReleaseStatus,
} from "../lib/fleetReleases";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { ErrorState } from "../components/ErrorState";
import { PublishedVersions } from "./PolicyPublish";
import { RingDevices } from "./rolloutGaps";
import { rolloutDevices } from "../lib/api-p5";
import { needsForceOf, ROLLOUT_RINGS } from "./Rollout";
import { canWalkRings } from "../components/PromoteThroughRings";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { Button } from "@/components/ui/button";
import { ConfirmReason } from "../components/ui";
import { cn } from "../lib/utils";

const ENGINE_PAGE = {
  policy: "/settings/rollout",
  agent: "/settings/rollout",
  patch: "/patches",
};

/** The words on a release's action buttons here: the mockup's detail panel
 *  asks for a reason before resuming, so its button says so. */
const DETAIL_ACTION_LABEL: Record<ReleaseAction, string> = {
  ...ACTION_LABEL,
  resume: "Resume with a reason",
};

const HEALTH_TONE: Record<ReleaseStatus, string> = {
  rolling: "good",
  held: "warning",
  paused: "warning",
  complete: "good",
  stopped: "neutral",
};

/** Where ring i stands for this release: through it, the one it is in, or
 *  still to come. */
function ringState(r: FleetRelease, i: number) {
  if (r.status === "complete" || i < r.ring) return "passed" as const;
  if (i === r.ring) {
    if (r.status === "paused") return "paused" as const;
    if (r.status === "held") return "held" as const;
    if (r.status === "stopped") return "stopped" as const;
    return "here" as const;
  }
  return "waiting" as const;
}

const RING_STATE_TEXT = {
  passed: "Passed",
  paused: "Paused here",
  held: "Held here",
  stopped: "Stopped here",
  here: "In progress",
  waiting: "Waiting",
};

/** One card per ring: how many of its devices are on this release, a bar,
 *  and where the release stands there (the mockup's detail panel). */
/** A policy release's health at the ring it is in: what the ring's devices
 *  report, the soak, and the policy-impact measures the gate compares with
 *  earlier versions (the old Publish & rollout checklist). */
function HealthChecks({ row }: { row: RollingRollout }) {
  const a = row.assessment!;
  const h = a.health;
  const checks: { label: string; value: string; ok: boolean }[] = [
    {
      label: "Devices reporting on this version",
      value: `${h.reporting_on_version ?? h.reporting} of ${h.devices}`,
      ok: !a.awaiting_devices,
    },
    {
      label: "Crashes",
      value: `${h.total_crashes} on ${h.crashed_devices} ${h.crashed_devices === 1 ? "device" : "devices"}`,
      ok: h.crashed_devices === 0,
    },
    {
      label: "Soak time",
      value: a.soaked
        ? "Done"
        : a.soak_remaining_seconds !== undefined
          ? `${Math.max(1, Math.ceil(a.soak_remaining_seconds / 60))} min left`
          : "Still soaking",
      ok: a.soaked,
    },
    {
      label: "Promotion window",
      value: a.frozen ? "Frozen" : a.outside_window ? "Closed" : "Open",
      ok: !a.frozen && !a.outside_window,
    },
  ];
  const metrics = a.impact?.metrics ?? [];
  return (
    <section aria-label="Health checks" className="mb-6">
      <h2 className="mb-2 text-[14px] font-semibold">
        Health checks at {row.ring_name}
      </h2>
      <p className="mb-2 text-[13px] text-muted-foreground">{a.reason}</p>
      <ul className="m-0 mb-3 flex list-none flex-wrap gap-x-6 gap-y-1 p-0 text-[13px]">
        {checks.map((c) => (
          <li key={c.label}>
            <span className={c.ok ? "text-success" : "text-warning"}>
              {c.ok ? "Passed" : "Waiting"}
            </span>{" "}
            · {c.label}: <b>{c.value}</b>
          </li>
        ))}
      </ul>
      {metrics.length > 0 ? (
        <table className="w-full max-w-xl border-collapse text-[13px]">
          <caption className="mb-1 text-left text-[12px] font-semibold uppercase tracking-wide text-muted-foreground">
            Impact against earlier versions
          </caption>
          <tbody>
            {metrics.map((m) => (
              <tr key={m.name} className="border-t border-border">
                <td className="py-1">{m.name}</td>
                <td className="py-1 tabular-nums">
                  {m.count} now · {m.baseline_count} before
                </td>
                <td
                  className={cn(
                    "py-1 text-right",
                    m.tripped ? "text-warning" : "text-success",
                  )}
                >
                  {m.tripped ? "Held" : "Passed"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
    </section>
  );
}

/** Agent and patch releases: the same three numbers for the ring they are
 *  in, from the data their engines already keep, so all three release types
 *  read alike. */
function InstalledChecks({ r }: { r: FleetRelease }) {
  const d = r.chart_data?.find((x) => x.ring === r.ring);
  if (!d || r.type === "policy" || d.devices === 0) return null;
  const rows = [
    {
      label: r.type === "patch" ? "Installed" : "Back on the new version",
      value: `${d.devices_on_version} of ${d.devices}`,
      ok: d.devices_on_version === d.devices,
    },
    { label: "Failed", value: String(d.failed ?? 0), ok: !d.failed },
    {
      label: r.type === "patch" ? "Not installed yet" : "Not back",
      value: String(d.not_back ?? 0),
      ok: !d.not_back,
    },
  ];
  return (
    <section aria-label="Health checks" className="mb-6">
      <h2 className="mb-2 text-[14px] font-semibold">
        Health checks at {r.ring_name}
      </h2>
      <ul className="m-0 flex list-none flex-wrap gap-x-6 gap-y-1 p-0 text-[13px]">
        {rows.map((c) => (
          <li key={c.label}>
            <span className={c.ok ? "text-success" : "text-warning"}>
              {c.ok ? "Passed" : "Waiting"}
            </span>{" "}
            · {c.label}: <b>{c.value}</b>
          </li>
        ))}
      </ul>
    </section>
  );
}

function RingCards({
  r,
  data,
  selected,
  onSelect,
}: {
  r: FleetRelease;
  data: NonNullable<FleetRelease["chart_data"]>;
  /** Policy releases: the ring whose devices are listed, and how to pick. */
  selected?: number;
  onSelect?: (ring: number | undefined) => void;
}) {
  return (
    <ol
      aria-label="Rings"
      className="mb-4 grid list-none gap-2.5 p-0"
      style={{
        gridTemplateColumns: `repeat(${Math.max(data.length, 1)}, minmax(0, 1fr))`,
      }}
    >
      {data.map((d, i) => {
        const st = ringState(r, i);
        const pct =
          d.devices > 0
            ? Math.round((d.devices_on_version / d.devices) * 100)
            : 0;
        return (
          <li
            key={d.ring}
            data-state={st}
            style={{ "--i": i } as React.CSSProperties}
            className={cn(
              "anim-rise rounded-lg border bg-card p-3",
              (st === "here" || st === "paused") && "anim-here",
              onSelect && "cursor-pointer",
              selected === d.ring && "ring-2 ring-primary",
              st === "paused" || st === "held"
                ? "border-warning"
                : st === "passed"
                  ? "border-success/50"
                  : "border-border",
            )}
          >
            {onSelect ? (
              <button
                type="button"
                aria-pressed={selected === d.ring}
                onClick={() =>
                  onSelect(selected === d.ring ? undefined : d.ring)
                }
                className="m-0 border-0 bg-transparent p-0 text-left text-[13px] font-semibold text-foreground hover:underline"
                title={`Show the devices in ${d.ring_name} that are not on this release yet`}
              >
                {d.ring_name}
              </button>
            ) : (
              <div className="text-[13px] font-semibold">{d.ring_name}</div>
            )}
            <div className="mt-1 text-[20px] font-semibold leading-none">
              {d.devices_on_version}
              <span className="ml-1 text-[12px] font-normal text-muted-foreground">
                / {d.devices}
              </span>
            </div>
            {r.type === "policy" ? (
              <div className="mt-1 text-[11.5px] text-muted-foreground">
                {d.false_positives ?? 0} false{" "}
                {d.false_positives === 1 ? "positive" : "positives"}
              </div>
            ) : null}
            <div
              className="mt-2 h-1.5 overflow-hidden rounded-full bg-muted"
              role="img"
              aria-label={`${d.ring_name}: ${pct}% of devices on this release`}
            >
              <div
                className={cn(
                  "anim-grow h-full rounded-full",
                  st === "paused" || st === "held"
                    ? "bg-warning"
                    : "bg-success",
                )}
                style={{ width: `${pct}%` }}
              />
            </div>
            <div
              className={cn(
                "mt-2 text-[12px]",
                st === "paused" || st === "held"
                  ? "text-warning"
                  : "text-muted-foreground",
              )}
            >
              {st === "passed" && d.devices === 0
                ? "Skipped · no devices"
                : RING_STATE_TEXT[st]}
            </div>
          </li>
        );
      })}
    </ol>
  );
}

/** One release: where it is, the checks it is held to, and what was done to
 *  it. The history is the audit trail of the release's own object. */
export function ReleaseDetail({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const { id = "" } = useParams();
  const [pendingAction, setPendingAction] = useState<
    ReleaseAction | undefined
  >();
  const [busy, setBusy] = useState(false);
  const [pickedRing, setPickedRing] = useState<number | undefined>();
  const [extra, setExtra] = useState<"force" | "all" | "halt" | undefined>();
  const [actionError, setActionError] = useState<string | undefined>();
  const rel = useAsync<FleetRelease>(() => fleetRelease(id), [id], {
    onUnauthenticated,
  });
  const hist = useAsync(() => releaseHistory(id), [id], { onUnauthenticated });
  const isPolicy = rel.data?.type === "policy";
  const bundles = useAsync(
    () => (isPolicy ? api.bundles() : Promise.resolve([])),
    [isPolicy],
    { onUnauthenticated },
  );
  const groups = useAsync(
    () => (isPolicy ? api.deviceGroups() : Promise.resolve([])),
    [isPolicy],
    { onUnauthenticated },
  );
  const pending = useAsync(
    () => (isPolicy ? api.bundlePending() : Promise.resolve(undefined)),
    [isPolicy],
    { onUnauthenticated },
  );
  const session = useAsync(
    () => (isPolicy ? api.session() : Promise.resolve(undefined)),
    [isPolicy],
    { onUnauthenticated },
  );

  const status = useAsync(
    () => (isPolicy ? api.rolloutStatus() : Promise.resolve(undefined)),
    [isPolicy],
    { onUnauthenticated },
  );
  const row = status.data?.rolling?.find((x) => x.id === rel.data?.id);
  const win = useAsync(() => api.rolloutWindow(), [], { onUnauthenticated });
  // What changed: the policy bundle against the one before it (same scope).
  const thisBundle = isPolicy
    ? (bundles.data ?? []).find((b) => String(b.version) === rel.data?.version)
    : undefined;
  const prevBundle = thisBundle
    ? (bundles.data ?? [])
        .filter(
          (b) =>
            b.version < thisBundle.version &&
            (b.device_group_id ?? "") === (thisBundle.device_group_id ?? ""),
        )
        .sort((a, b) => b.version - a.version)[0]
    : undefined;
  const changes = useAsync(
    () =>
      thisBundle && prevBundle
        ? api.compareBundles(prevBundle.version, thisBundle.version)
        : Promise.resolve(undefined),
    [thisBundle?.version, prevBundle?.version],
    { onUnauthenticated },
  );

  const ringDevices = useAsync(
    () =>
      isPolicy && row ? rolloutDevices(row.id) : Promise.resolve(undefined),
    [isPolicy, row?.id],
    { onUnauthenticated },
  );
  if (rel.loading) return <BlockSkeleton />;
  if (rel.error || !rel.data)
    return <ErrorState what="this release" onRetry={rel.reload} />;
  const r = rel.data;
  const act = async (reason: string) => {
    if (!pendingAction) return;
    setBusy(true);
    setActionError(undefined);
    try {
      await releaseAction(r, pendingAction, reason);
      setPendingAction(undefined);
      rel.reload();
      hist.reload();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "Could not do that");
    } finally {
      setBusy(false);
    }
  };
  const actExtra = async (reason: string) => {
    if (!extra || (!row && r.type !== "agent")) return;
    setBusy(true);
    setActionError(undefined);
    try {
      if (r.type === "agent")
        await releaseAction(
          r,
          extra === "all" ? "promote-all" : "halt",
          reason,
        );
      else if (!row) return;
      else if (extra === "force")
        await api.promoteRollout(row.id, true, reason);
      else if (extra === "all")
        await api.promoteRolloutThroughRings(row.id, reason);
      else await api.haltRollout(row.id, reason);
      setExtra(undefined);
      rel.reload();
      hist.reload();
      status.reload();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "Could not do that");
    } finally {
      setBusy(false);
    }
  };
  // Policy releases only: the rest of what the old rollout page could do.
  const canManage = status.data?.can_promote ?? false;
  const live = r.status === "rolling" || r.status === "held";
  const haltBody =
    "A one-way stop for this release only: it spreads no further, rings that have it keep it, and it cannot be resumed. To stop it for a while, use Pause. Emergency stop still stops the whole fleet.";
  const extras: {
    id: "force" | "all" | "halt";
    label: string;
    body: string;
  }[] =
    r.type === "agent"
      ? live && r.actions?.includes("promote")
        ? [
            ...(r.ring < ROLLOUT_RINGS - 1
              ? [
                  {
                    id: "all" as const,
                    label: "Promote to all rings",
                    body: "Walks the update through every remaining ring, stopping early if a check fails. Recorded in the audit log.",
                  },
                ]
              : []),
            { id: "halt" as const, label: "Stop this release", body: haltBody },
          ]
        : []
      : row && canManage && live
        ? [
            ...(needsForceOf(row)
              ? [
                  {
                    id: "force" as const,
                    label: "Promote anyway",
                    body: "A check is holding this release. If you are sure, promote it anyway; it is recorded as an override in the audit log.",
                  },
                ]
              : []),
            ...(canWalkRings(row.ring, ROLLOUT_RINGS)
              ? [
                  {
                    id: "all" as const,
                    label: "Promote to all rings",
                    body: "Walks the release through every remaining ring, stopping early if a check fails. Recorded in the audit log.",
                  },
                ]
              : []),
            {
              id: "halt" as const,
              label: "Stop this release",
              body: haltBody,
            },
          ]
        : [];
  const exportAudit = () => {
    const blob = new Blob(
      [
        JSON.stringify(
          { release: r, history: hist.data ?? [], changes: changes.data },
          null,
          2,
        ),
      ],
      { type: "application/json" },
    );
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `release-${r.type}-${r.id}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  };
  const windowText = !win.data
    ? undefined
    : win.data.freeze_until
      ? `Frozen until ${absoluteTime(win.data.freeze_until)}${win.data.freeze_reason ? `: ${win.data.freeze_reason}` : ""}`
      : win.data.enabled === false || win.data.open_now
        ? "Open · no freeze"
        : `Closed${win.data.opens_at ? `, opens ${absoluteTime(win.data.opens_at)}` : ""}`;
  const role = session.data?.role;
  const canRestore = role === "owner" || role === "admin";
  return (
    <>
      <PageHeader
        title={r.title}
        description={`${TYPE_LABEL[r.type]} · ${STATUS_LABEL[r.status]} · ${r.ring_name} ring · ${r.scope}`}
      />
      <p className="mb-4 text-[13px]">
        <Link to="/releases">All releases</Link> ·{" "}
        <Link to={ENGINE_PAGE[r.type]}>
          Open in {TYPE_LABEL[r.type].toLowerCase()} settings
        </Link>
      </p>
      <section
        aria-label="Release"
        className="anim-rise mb-6 rounded-xl border border-border bg-card p-4"
      >
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded bg-tone-info-bg px-1.5 py-0.5 text-[10.5px] font-semibold uppercase tracking-wide text-tone-info-fg">
              {r.type === "agent" ? "Agent" : TYPE_LABEL[r.type]}
            </span>
            <span className="rounded border border-border px-1.5 py-0.5 text-[11.5px] text-muted-foreground">
              {r.scope}
            </span>
            <StatusChip
              variant="tint"
              tone={statusToneOf(HEALTH_TONE[r.status])}
            >
              {STATUS_LABEL[r.status]}
            </StatusChip>
          </div>
          {(r.actions ?? []).length > 0 ? (
            <span className="inline-flex flex-wrap gap-1.5">
              {(r.actions ?? []).map((a) => (
                <Button
                  key={a}
                  type="button"
                  size="sm"
                  variant={
                    a === "resume" || a === "promote" ? "default" : "outline"
                  }
                  onClick={() => setPendingAction(a)}
                >
                  {DETAIL_ACTION_LABEL[a]}
                </Button>
              ))}
            </span>
          ) : null}
        </div>
        {extras.length > 0 ? (
          <p className="mb-3 flex flex-wrap gap-1.5">
            {extras.map((x) => (
              <Button
                key={x.id}
                type="button"
                size="sm"
                variant={x.id === "halt" ? "destructive" : "outline"}
                onClick={() => setExtra(x.id)}
              >
                {x.label}
              </Button>
            ))}
          </p>
        ) : null}
        {extra ? (
          <div className="mb-3">
            <ConfirmReason
              title={`${extras.find((x) => x.id === extra)?.label ?? ""}?`}
              body={extras.find((x) => x.id === extra)?.body ?? ""}
              confirmLabel={
                extras.find((x) => x.id === extra)?.label ?? "Confirm"
              }
              busy={busy}
              onConfirm={(reason) => void actExtra(reason)}
              onCancel={() => setExtra(undefined)}
            />
          </div>
        ) : null}
        {actionError ? (
          <p role="alert" className="mb-3 text-[13px] text-destructive">
            {actionError}
          </p>
        ) : null}
        {pendingAction ? (
          <div className="mb-3">
            <ConfirmReason
              title={`${ACTION_LABEL[pendingAction]} ${r.title}?`}
              body="Say why. It is recorded on the release's own audit trail, and its own checks and approvals still apply."
              confirmLabel={ACTION_LABEL[pendingAction]}
              busy={busy}
              onConfirm={(reason) => void act(reason)}
              onCancel={() => setPendingAction(undefined)}
            />
          </div>
        ) : null}
        {r.reason ? (
          <p
            role="status"
            className={cn(
              "mb-3 rounded-md border px-3 py-2 text-[13px]",
              r.status === "paused" || r.status === "held"
                ? "border-warning/40 bg-tone-warning-bg/40"
                : "border-border bg-muted/40",
            )}
          >
            {r.reason}
          </p>
        ) : null}
        {r.chart_data?.length ? (
          <RingCards
            r={r}
            data={r.chart_data}
            selected={pickedRing}
            onSelect={ringDevices.data ? setPickedRing : undefined}
          />
        ) : null}
        {pickedRing !== undefined && ringDevices.data ? (
          <div className="mb-4" aria-label="Devices not on this release">
            <h3 className="mb-1 text-[12px] font-semibold uppercase tracking-wide text-muted-foreground">
              Not on this release yet ·{" "}
              {r.chart_data?.find((x) => x.ring === pickedRing)?.ring_name}
            </h3>
            {(() => {
              const left = ringDevices.data.devices.filter(
                (d) => d.ring === pickedRing && !d.on_version,
              );
              return left.length ? (
                <RingDevices
                  devices={left}
                  version={ringDevices.data.bundle_version}
                  max={10}
                />
              ) : (
                <p className="m-0 text-[13px] text-muted-foreground">
                  Every device in this ring is on this release.
                </p>
              );
            })()}
          </div>
        ) : null}
        {r.type === "policy" &&
        r.chart_data?.some((d) => (d.false_positives ?? 0) > 0) ? (
          <div className="mb-3" aria-label="False positives by ring">
            <h3 className="mb-1 text-[12px] font-semibold uppercase tracking-wide text-muted-foreground">
              False positives by ring
            </h3>
            {(() => {
              const max = Math.max(
                ...r.chart_data.map((d) => d.false_positives ?? 0),
              );
              return (
                <ul className="m-0 flex list-none flex-col gap-1 p-0 text-[13px]">
                  {r.chart_data.map((d) => (
                    <li
                      key={d.ring}
                      className="grid grid-cols-[6rem_1fr_2.5rem] items-center gap-2"
                    >
                      <span>{d.ring_name}</span>
                      <span className="h-2 overflow-hidden rounded-full bg-muted">
                        <span
                          className="block h-full rounded-full bg-warning"
                          style={{
                            width: `${max ? ((d.false_positives ?? 0) / max) * 100 : 0}%`,
                          }}
                        />
                      </span>
                      <span className="text-right tabular-nums">
                        {d.false_positives ?? 0}
                      </span>
                    </li>
                  ))}
                </ul>
              );
            })()}
          </div>
        ) : null}
        <dl className="grid grid-cols-[88px_1fr] gap-x-3 gap-y-1 text-[13px]">
          <dt className="text-muted-foreground">Preset</dt>
          <dd className="m-0 capitalize">{r.preset}</dd>
          {windowText ? (
            <>
              <dt className="text-muted-foreground">Window</dt>
              <dd className="m-0">{windowText}</dd>
            </>
          ) : null}
          <dt className="text-muted-foreground">Who</dt>
          <dd className="m-0">
            {r.approvals?.length
              ? `Approved by ${r.approvals.map((a) => a.by).join(", ")} · `
              : ""}
            {r.started_by ? `released by ${r.started_by} · ` : ""}
            <span title={absoluteTime(r.started_at)}>
              {relativeTime(r.started_at)}
            </span>
          </dd>
        </dl>
      </section>
      {row?.assessment ? <HealthChecks row={row} /> : null}
      <InstalledChecks r={r} />
      <h2 className="mb-2 text-[14px] font-semibold">Check results</h2>
      {r.checks?.length ? (
        <ul className="mb-6 text-[13px]" aria-label="Checks">
          {r.checks.map((c) => (
            <li key={c.name}>
              {c.passed ? "Passed" : "Failed"} · {c.name}
              {c.detail ? ` — ${c.detail}` : ""}
            </li>
          ))}
        </ul>
      ) : (
        <p className="mb-6 text-[13px] text-muted-foreground">
          No checks recorded yet.
        </p>
      )}
      {changes.data?.contents_recorded && changes.data.changes.length ? (
        <div className="mb-6" aria-label="What changed">
          <h3 className="mb-1 text-[12px] font-semibold uppercase tracking-wide text-muted-foreground">
            What changed
          </h3>
          <ul className="m-0 list-none p-0 text-[13px]">
            {changes.data.changes.map((c) => (
              <li key={`${c.kind}:${c.id}`} className="py-0.5">
                <span className="capitalize">{c.change}</span> · {c.name}
                {c.summary ? ` — ${c.summary}` : ""}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      <div className="mb-2 flex items-center justify-between">
        <h2 className="m-0 text-[14px] font-semibold">History</h2>
        <Button type="button" size="sm" variant="outline" onClick={exportAudit}>
          Export for audit
        </Button>
      </div>
      {hist.loading ? (
        <BlockSkeleton />
      ) : hist.data?.length ? (
        <ol className="text-[13px]" aria-label="History">
          {hist.data.map((h, i) => (
            <li key={i} className="py-1">
              <span title={absoluteTime(h.at)}>{relativeTime(h.at)}</span> ·{" "}
              {h.label}
              {h.by ? ` by ${h.by}` : ""}
              {h.reason ? ` — ${h.reason}` : ""}
            </li>
          ))}
        </ol>
      ) : (
        <p className="text-[13px] text-muted-foreground">
          Nothing has been done to this release yet.
        </p>
      )}
      {isPolicy ? (
        <div className="mt-8">
          <PublishedVersions
            bundles={bundles}
            groups={groups.data ?? []}
            pending={pending.data}
            canRestore={canRestore}
            onRestored={() => {
              rel.reload();
              hist.reload();
              bundles.reload();
              pending.reload();
            }}
            onUnauthenticated={onUnauthenticated}
          />
        </div>
      ) : null}
    </>
  );
}
