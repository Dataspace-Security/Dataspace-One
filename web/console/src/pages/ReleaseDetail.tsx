import { useParams, Link } from "react-router-dom";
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

const ENGINE_PAGE = { policy: "/rollout", agent: "/rollout", patch: "/patches" };

/** One release: where it is, the checks it is held to, and what was done to
 *  it. The history is the audit trail of the release's own object. */
export function ReleaseDetail({ onUnauthenticated }: { onUnauthenticated: () => void }) {
  const { id = "" } = useParams();
  const rel = useAsync<FleetRelease>(() => fleetRelease(id), [id], { onUnauthenticated });
  const hist = useAsync(() => releaseHistory(id), [id], { onUnauthenticated });

  if (rel.loading) return <BlockSkeleton />;
  if (rel.error || !rel.data)
    return <ErrorState what="this release" onRetry={rel.reload} />;
  const r = rel.data;
  return (
    <>
      <PageHeader
        title={r.title}
        description={`${TYPE_LABEL[r.type]} · ${STATUS_LABEL[r.status]} · ${r.ring_name} ring · ${r.scope}`}
      />
      <p className="mb-4 text-[13px]">
        <Link to="/releases">All releases</Link> ·{" "}
        <Link to={ENGINE_PAGE[r.type]}>Open in {TYPE_LABEL[r.type].toLowerCase()} settings</Link>
      </p>
      {r.reason ? <p className="mb-4 text-[13px]">{r.reason}</p> : null}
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
        <p className="mb-6 text-[13px] text-muted-foreground">No checks recorded yet.</p>
      )}
      <h2 className="mb-2 text-[14px] font-semibold">History</h2>
      {hist.loading ? (
        <BlockSkeleton />
      ) : hist.data?.length ? (
        <ol className="text-[13px]" aria-label="History">
          {hist.data.map((h, i) => (
            <li key={i} className="py-1">
              <span title={absoluteTime(h.at)}>{relativeTime(h.at)}</span> · {h.label}
              {h.by ? ` by ${h.by}` : ""}
              {h.reason ? ` — ${h.reason}` : ""}
            </li>
          ))}
        </ol>
      ) : (
        <p className="text-[13px] text-muted-foreground">Nothing has been done to this release yet.</p>
      )}
    </>
  );
}
