import { Button } from "@/components/ui/button";
import { Hint } from "@/components/ui/hint";
import type { RingWalk } from "../lib/api";

/** The one-sentence tooltips (the console tooltip rule), one per system:
 *  each names exactly what stops that system's walk. */
export const PROMOTE_BUNDLE_THROUGH_RINGS_HINT =
  "Moves this bundle ring by ring into the general ring now, without waiting out soaks or reporting devices, and stops at the first ring that a freeze, a closed promotion window, or a failed health or impact check holds; it is recorded in the audit log.";
export const PROMOTE_AGENT_THROUGH_RINGS_HINT =
  "Offers this version ring by ring up to the general ring now, without waiting out soaks or reporting devices, and stops at the first ring that a freeze, a closed promotion window or a failed health check holds; it is recorded in the audit log.";
export const ADVANCE_PATCH_THROUGH_RINGS_HINT =
  "Advances this deployment ring by ring into its last ring now, without waiting out soaks or reports, and stops at the first ring that a freeze, a closed promotion window, its failure threshold or a machine still installing holds; each ring is recorded in the audit log.";

/**
 * "Promote through all remaining rings": one person's action, offered once
 * the first (pilot) ring has passed and while a later ring is left. The
 * server walks the rings and says where it stopped; this only asks.
 */
export function PromoteThroughRingsButton({
  label = "Promote through all remaining rings",
  hint,
  busy,
  disabled,
  size,
  onClick,
}: {
  label?: string;
  hint: string;
  busy: boolean;
  disabled: boolean;
  size?: "default" | "sm";
  onClick: () => void;
}) {
  const button = (
    <Button
      type="button"
      variant="outline"
      size={size}
      onClick={onClick}
      disabled={disabled}
    >
      {busy ? "Promoting…" : label}
    </Button>
  );
  // A disabled button takes no pointer events or focus, so the hint goes
  // on a focusable wrapper then.
  return (
    <Hint text={hint}>
      {disabled ? (
        <span tabIndex={0} className="inline-flex">
          {button}
        </span>
      ) : (
        button
      )}
    </Hint>
  );
}

/** Whether a rollout at ring `ring` of `rings` rings may be walked: the
 *  first ring has passed and a later ring is left. */
export function canWalkRings(ring: number, rings: number): boolean {
  return ring >= 1 && ring < rings - 1;
}

/** The operator's notice for a walk: where it now stands, and why it
 *  stopped there if it stopped before the last ring. */
export function walkNotice(what: string, walk: RingWalk): string {
  const at = `${what} is now at the ${walk.ring_name} ring`;
  return walk.stopped && walk.stop_reason
    ? `${at}; it ${walk.stop_reason}.`
    : `${at}.`;
}
