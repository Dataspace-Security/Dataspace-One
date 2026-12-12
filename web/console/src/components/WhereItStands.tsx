import { useState } from "react";
import { Button } from "@/components/ui/button";
import {
  api,
  policyApi,
  type PolicyDocument,
  type SimulationResult,
} from "../lib/api";
import {
  GOAL_INFO,
  STATE_INFO,
  goalOf,
  nextState,
  stageOfState,
  stateOf,
  type PolicyGoal,
} from "../lib/policyState";
import type { PolicyStage } from "../lib/api";
import { StateTrack } from "./StateTrack";

/** One sentence on what the last week would have looked like at the next
 *  State, from a replay of stored events (internal/server/simulate). */
export function previewLine(
  r: SimulationResult,
  goal: PolicyGoal,
  windowDays: number,
): string {
  const days = `the last ${windowDays} days`;
  if (r.evaluated === 0) return `No stored activity in ${days} to replay.`;
  const n = (v: number, one: string, many: string) =>
    `${v.toLocaleString()} ${v === 1 ? one : many}`;
  const matched = n(r.matched, "match", "matches");
  const who = `${n(r.affected_users, "person", "people")} on ${n(r.affected_devices, "device", "devices")}`;
  if (r.matched === 0) return `In ${days} it would have matched nothing.`;
  const act =
    goal === "block"
      ? `would have stopped ${r.would_stop ?? r.newly_blocked}`
      : `would have acted on ${r.matched}`;
  return `In ${days} it ${act} of ${matched}, reaching ${who}.`;
}

/**
 * v2 plan item 4: the policy page's "Where it stands" card. The State track,
 * the Goal, and "Move to X" for the next step, with a preview of last week
 * before anyone moves it. Moving goes through the existing stage API and, as
 * today, reaches devices with the next publish.
 */
export function WhereItStands({
  policyId,
  name,
  severity,
  document,
  stage,
  enabled,
  canChange,
  onMoved,
  windowDays = 7,
  compact = false,
}: {
  policyId: string;
  name: string;
  severity: string;
  document: PolicyDocument;
  stage: PolicyStage;
  enabled: boolean;
  canChange: boolean;
  onMoved?: (stage: PolicyStage) => void;
  windowDays?: number;
  /** One slim row, for the editor, where the form is the point. */
  compact?: boolean;
}) {
  const goal = goalOf(document.action?.verdict);
  const state = stateOf(stage, enabled);
  // Off moves to Monitoring first (the policy is turned on in simulate).
  const next = nextState(state, goal);
  const [preview, setPreview] = useState<string | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState<"preview" | "move" | undefined>();

  const target: PolicyStage | undefined = next ? stageOfState(next) : undefined;

  const showPreview = async () => {
    setBusy("preview");
    setError(undefined);
    try {
      const r = await policyApi.simulate({
        name,
        severity,
        document,
        window_days: windowDays,
        policy_id: policyId,
      });
      setPreview(previewLine(r, goal, windowDays));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not preview");
    } finally {
      setBusy(undefined);
    }
  };

  const move = async () => {
    if (!target) return;
    setBusy("move");
    setError(undefined);
    try {
      await api.setPolicyStage(policyId, target, "policy page");
      if (!enabled) await policyApi.setEnabled(policyId, true);
      onMoved?.(target);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not move the policy");
    } finally {
      setBusy(undefined);
    }
  };

  return (
    <section
      aria-label="Where it stands"
      data-slot="where-it-stands"
      className={`flex min-w-0 flex-col gap-2 rounded-lg border border-border bg-card shadow-sm ${compact ? "p-2.5" : "p-4"}`}
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h2 className={compact ? "sr-only" : "m-0 text-[13px] font-semibold"}>
            Where it stands
          </h2>
          <StateTrack state={state} goal={goal} labelled />
          {compact ? (
            <p className="m-0 text-[12px] text-muted-foreground">
              Goal: {GOAL_INFO[goal].label}
            </p>
          ) : (
            <p className="m-0 text-[12px] text-muted-foreground">
              Goal: {GOAL_INFO[goal].label}. {GOAL_INFO[goal].short}
            </p>
          )}
        </div>
        {canChange && next && target ? (
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => void showPreview()}
              disabled={busy !== undefined}
            >
              {busy === "preview" ? "Replaying…" : "Preview last week"}
            </Button>
            <Button
              size="sm"
              onClick={() => void move()}
              disabled={busy !== undefined}
              title="Takes effect when you publish."
            >
              Move to {STATE_INFO[next].label}
            </Button>
          </div>
        ) : null}
      </div>
      {preview ? (
        <p className="m-0 text-[13px]" data-slot="preview">
          {preview}
        </p>
      ) : null}
      {error ? (
        <p role="alert" className="m-0 text-[13px] text-destructive">
          {error}
        </p>
      ) : null}
    </section>
  );
}
