import { useState } from "react";
import { Button } from "@/components/ui/button";
import { api, type PolicyStage } from "../lib/api";
import { nextStage } from "../lib/stages";
import { STATE_INFO, stateOf } from "../lib/policyState";

/**
 * v2 plan item 20: on an incident, the policy's State on that device and the
 * next step toward Enforcing. One step at a time through the existing stage
 * API; it reaches devices with the next publish, as every stage change does.
 */
export function PolicyStateStep({
  policyId,
  stage,
  onDone,
  onError,
}: {
  policyId: string;
  stage: PolicyStage;
  onDone: (next: PolicyStage) => void;
  onError: (message: string | undefined) => void;
}) {
  const [busy, setBusy] = useState(false);
  const state = stateOf(stage);
  const next = nextStage(stage);
  return (
    <div
      data-slot="policy-state-step"
      className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border px-3 py-2 text-[13px]"
    >
      <span title={STATE_INFO[state].short}>
        Policy State: <b>{STATE_INFO[state].label}</b>
      </span>
      {next ? (
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={busy}
          title="Moves the policy one step; it reaches devices with the next publish."
          onClick={async () => {
            setBusy(true);
            onError(undefined);
            try {
              await api.setPolicyStage(policyId, next, "incident page");
              onDone(next);
            } catch (e) {
              onError(
                e instanceof Error ? e.message : "Could not change the policy",
              );
            } finally {
              setBusy(false);
            }
          }}
        >
          Move policy toward Enforcing
        </Button>
      ) : null}
    </div>
  );
}
