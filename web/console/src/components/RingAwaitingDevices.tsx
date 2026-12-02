import { buttonVariants } from "@/components/ui/button";
import { Hint } from "@/components/ui/hint";
import { awaitingDevicesText } from "../lib/stages";
import { Notice } from "./ui";

/** The one-sentence tooltip on "Promote now" (the console tooltip rule). */
export const PROMOTE_NOW_HINT =
  "Moves this rollout to the next ring now instead of waiting for its devices to report, and the promote is recorded in the audit log.";

/**
 * A soaked ring short of its reporting floor on the bundle: the server will
 * not widen it on its own, so the way on is a person. The floor: the pilot
 * ring needs 2 reporting devices; a later ring with 0 devices is skipped; any
 * other later ring needs min(2, devices) reporting. The button is shown only to a caller holding rollout.manage, the
 * permission the promote endpoint checks; anyone else reads the state alone.
 */
export function RingAwaitingDevices({
  ringName,
  reportingNeeded,
  canPromote,
  busy,
  onPromote,
  text,
}: {
  ringName: string;
  reportingNeeded?: number;
  canPromote: boolean;
  busy: boolean;
  onPromote: () => void;
  /** The sentence, when the ring can never report enough (FL-6). */
  text?: string;
}) {
  return (
    <div>
      <Notice tone="warning">
        {text ?? awaitingDevicesText(ringName, reportingNeeded)}
      </Notice>
      {canPromote ? (
        <div className="rollout-actions" style={{ marginBottom: 12 }}>
          <Hint text={PROMOTE_NOW_HINT}>
            <button
              type="button"
              className={buttonVariants({ variant: "default" })}
              onClick={onPromote}
              disabled={busy}
            >
              {busy ? "Promoting…" : "Promote now"}
            </button>
          </Hint>
        </div>
      ) : null}
    </div>
  );
}
