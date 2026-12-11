import { useContext, useState } from "react";
import { Link } from "react-router-dom";
import { X } from "lucide-react";
import { AgentUpdateDialog } from "./AgentUpdateDialog";
import {
  agentUpdateApi,
  agentUpdateAvailable,
  agentUpdateDismissKey,
  type AgentUpdateAvailable,
} from "../lib/agentUpdate";
import { patchLiveApi, patchUpdatesWaiting } from "../lib/patchLive";
import { useAsync } from "../lib/useAsync";
import { PlanContext } from "./PlanNotice";

/**
 * The update banner: on every page, a strip that says what update is
 * available and the one action that starts it.
 *
 * Two halves, each silent when there is nothing to say. The agent half is
 * decided by lib/agentUpdate's agentUpdateAvailable, the same fact the
 * dashboard's attention row uses, so the two never disagree; the patch half
 * reads the Patches page's own compliance figure (lib/patchLive's
 * patchUpdatesWaiting). A banner that only says "everything is current"
 * trains the person to stop reading it, so a strip with nothing new
 * renders nothing at all.
 *
 * The patch half is asked of a Patcher tenant only, the same gate the
 * dashboard's patch posture uses. Dismissal is per day, like the account
 * banner's: the key is today plus the strip's own facts, so it comes back
 * the next day, and at once when a newer release or a worse patch position
 * lands. A start on one half (the agent rollout begins, a deploy clears the
 * patch position) changes the facts and the strip comes back with what is
 * still true.
 */
export function AgentUpdateBanner({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  // The Patcher gate, the same one the dashboard's patch posture uses.
  const holdsPatcher = !!useContext(PlanContext).account?.products?.patcher;

  // Read the update status a few times an hour; a failure leaves the banner
  // silent: a strip that cannot read its data says nothing, and an expired
  // session goes to sign-in, like every other page.
  const status = useAsync(() => agentUpdateApi.status(), [], {
    refreshMs: 5 * 60_000,
    onUnauthenticated,
  });
  const agentLine = agentLineOf(status.data);
  // The update pop-up, opened from the strip's "Update the agents".
  const [updating, setUpdating] = useState(false);

  // The Patches page's own compliance figure, so the banner and the page
  // say the same thing; a non-Patcher tenant has no patch half to ask.
  const patch = useAsync(
    () =>
      holdsPatcher ? patchLiveApi.compliance() : Promise.resolve(undefined),
    [holdsPatcher],
    { refreshMs: 5 * 60_000, onUnauthenticated },
  );
  const patchLine = patchUpdatesWaiting(patch.data);

  const [dismissed, setDismissed] = useState<string | undefined>(() => {
    try {
      return (
        localStorage.getItem("dlp.agent-update-banner.dismissed") ?? undefined
      );
    } catch {
      return undefined;
    }
  });
  // The dismissal's key is today plus what the strip is asking for (the
  // agent version and the patch position): a newer release or a worse patch
  // position changes it and the strip comes back without waiting for
  // tomorrow.
  const key =
    agentLine || patchLine !== undefined
      ? agentUpdateDismissKey(
          new Date().toISOString().slice(0, 10),
          agentLine?.version,
          patchLine,
        )
      : undefined;
  const show = key !== undefined && dismissed !== key;
  if (!show) return null;

  const doDismiss = () => {
    if (!key) return;
    setDismissed(key);
    try {
      localStorage.setItem("dlp.agent-update-banner.dismissed", key);
    } catch {
      // Per-viewer convenience only; a browser that refuses storage shows
      // the strip again on the next load, which is the safe side.
    }
  };

  return (
    <div className="notice notice-warning account-banner" role="status">
      <span>
        {agentLine !== undefined ? (
          <>
            <strong>
              A new version of the DSS ONE agent is available (
              {agentLine.version}).
            </strong>{" "}
            <button
              type="button"
              className="account-banner-link"
              onClick={() => setUpdating(true)}
            >
              Update the agents
            </button>{" "}
            <AgentUpdateDialog
              open={updating}
              onOpenChange={setUpdating}
              version={agentLine.version}
              current={agentLine.current}
              status={status.data}
              onStarted={status.reload}
            />
          </>
        ) : null}
        {patchLine !== undefined ? (
          <>
            <strong>{patchLine}.</strong>{" "}
            <Link to="/patches/needed">Deploy the patches</Link>
          </>
        ) : null}
      </span>
      <button
        type="button"
        className="account-banner-dismiss"
        aria-label="Dismiss for today"
        title="Dismiss for today"
        onClick={doDismiss}
      >
        <X size={14} strokeWidth={2} />
      </button>
    </div>
  );
}

/**
 * The agent half: lib/agentUpdate's shared decision. undefined when there
 * is nothing to offer, or when a rollout of the newest release is already
 * moving: then the fleet is being asked right now and Rollout already
 * shows it, so the strip would only repeat it.
 */
function agentLineOf(
  s: Parameters<typeof agentUpdateAvailable>[0] | undefined,
): AgentUpdateAvailable | undefined {
  return s ? agentUpdateAvailable(s) : undefined;
}
