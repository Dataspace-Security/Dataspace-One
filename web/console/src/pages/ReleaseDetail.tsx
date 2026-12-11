import { useParams, Link } from "react-router-dom";
import { api } from "../lib/api";
import {
  fleetRelease,
  releaseHistory,
  STATUS_LABEL,
  TYPE_LABEL,
  type FleetRelease,
} from "../lib/fleetReleases";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { ErrorState } from "../components/ErrorState";
import { PublishedVersions } from "./PolicyPublish";

const ENGINE_PAGE = {
  policy: "/rollout",
  agent: "/rollout",
  patch: "/patches",
};

type ChartPoint = NonNullable<FleetRelease["chart_data"]>[number];

function RingProgressChart({ data }: { data: ChartPoint[] }) {
  const max = Math.max(1, ...data.map((d) => d.devices));
  const w = 520;
  const h = 136;
  const plotBottom = 108;
  const plotHeight = 84;
  const step = w / Math.max(1, data.length);
  const barW = Math.min(36, step * 0.45);

  return (
    <div className="mb-6 rounded-xl border border-border bg-card p-4">
      <div className="mb-2 flex items-baseline justify-between gap-2">
        <h2 className="m-0 text-[14px] font-semibold">Ring progress</h2>
        <span className="text-xs text-muted-foreground">
          Devices on this release / enrolled in ring
        </span>
      </div>
      <svg
        viewBox={`0 0 ${w} ${h}`}
        className="h-[150px] w-full"
        role="img"
        aria-label="Ring progress chart"
      >
        <line
          x1="12"
          x2={w - 12}
          y1={plotBottom}
          y2={plotBottom}
          stroke="currentColor"
          strokeOpacity="0.18"
        />
        {data.map((d, i) => {
          const cx = step * i + step / 2;
          const x = cx - barW / 2;
          const totalH = d.devices > 0 ? (d.devices / max) * plotHeight : 0;
          const onH =
            d.devices > 0 ? (d.devices_on_version / max) * plotHeight : 0;
          return (
            <g key={d.ring}>
              {totalH > 0 ? (
                <rect
                  x={x}
                  y={plotBottom - totalH}
                  width={barW}
                  height={totalH}
                  rx="4"
                  fill="currentColor"
                  fillOpacity="0.1"
                />
              ) : null}
              {onH > 0 ? (
                <rect
                  x={x}
                  y={plotBottom - onH}
                  width={barW}
                  height={onH}
                  rx="4"
                  fill="var(--primary)"
                />
              ) : null}
              <text
                x={cx}
                y={
                  d.devices > 0
                    ? Math.max(14, plotBottom - totalH - 6)
                    : plotBottom - 8
                }
                fontSize="11"
                textAnchor="middle"
                fill="currentColor"
                fillOpacity="0.7"
              >
                {d.devices > 0 ? `${d.devices_on_version}/${d.devices}` : "—"}
              </text>
              <text
                x={cx}
                y={plotBottom + 18}
                fontSize="11"
                textAnchor="middle"
                fill="currentColor"
                fillOpacity="0.7"
              >
                {d.ring_name}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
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

  if (rel.loading) return <BlockSkeleton />;
  if (rel.error || !rel.data)
    return <ErrorState what="this release" onRetry={rel.reload} />;
  const r = rel.data;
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
      {r.reason ? <p className="mb-4 text-[13px]">{r.reason}</p> : null}
      {r.chart_data?.length ? <RingProgressChart data={r.chart_data} /> : null}
      <h2 className="mb-2 text-[14px] font-semibold">Checks</h2>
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
      <h2 className="mb-2 text-[14px] font-semibold">History</h2>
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
