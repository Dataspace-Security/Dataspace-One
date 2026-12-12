import { Link } from "react-router-dom";
import { api } from "../lib/api";
import { ringGates } from "../lib/api-p5";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { ReleaseChannelCard } from "../components/ReleaseChannelCard";
import { RingGatesCard, ringDeviceMap } from "./rolloutGaps";
import { WindowForm } from "./Rollout";
import { windowSummary } from "../lib/stages";
import { BlockSkeleton } from "../components/BlockSkeleton";

/**
 * Settings › Rollout (v2 plan item 28): the rollout settings that lived on
 * Publish & rollout -- the gate after each ring, the promotion window and
 * freezes, and the release channel. Releases is where releases are watched
 * and moved; this is where the rules they follow are set.
 */
export function RolloutSettings({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const gates = useAsync(() => ringGates(), [], { onUnauthenticated });
  const status = useAsync(() => api.rolloutStatus(), [], {
    onUnauthenticated,
  });
  const win = useAsync(() => api.rolloutWindow(), [], { onUnauthenticated });
  const w = win.data;
  return (
    <>
      <PageHeader
        title="Rollout"
        description={
          <>
            The rules every release follows on its way through the rings. Watch
            and move releases on <Link to="/releases">Releases</Link>; ring
            sizes are under <Link to="/settings/ring-sizes">Ring sizes</Link>.
          </>
        }
      />
      <div className="grid max-w-3xl gap-4">
        {gates.loading && !gates.data ? <BlockSkeleton /> : null}
        <RingGatesCard
          gates={gates.data}
          onChanged={gates.reload}
          ringDevices={ringDeviceMap(status.data?.rings ?? [])}
        />
        {w ? (
          <section
            id="promotion-window"
            aria-label="Promotion window and freezes"
            className="rounded-lg border border-border bg-card p-5 shadow-sm"
          >
            <h3 className="m-0 mb-2 text-[15px] font-semibold">
              Promotion window and freezes
            </h3>
            <p className="m-0 mb-3 text-[13px] text-foreground-secondary">
              {windowSummary(w)} A freeze stops every release type from
              widening; emergency releases ignore the window.
            </p>
            {canEdit ? (
              <WindowForm
                initial={w}
                onCancel={win.reload}
                onSaved={win.reload}
              />
            ) : null}
          </section>
        ) : null}
        <ReleaseChannelCard canEdit={canEdit} />
      </div>
    </>
  );
}
