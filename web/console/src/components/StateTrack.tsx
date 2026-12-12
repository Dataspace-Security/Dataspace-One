import { cn } from "../lib/utils";
import {
  GOAL_INFO,
  STATES,
  STATE_INFO,
  nextState,
  statesFor,
  type PolicyGoal,
  type PolicyState,
} from "../lib/policyState";

/**
 * The "where it stands" track: one dot per State the Goal needs, filled up
 * to the current one (v2 plan item 3/4). Off is the empty track. The current
 * step is named beside it, and the whole thing reads as one sentence to a
 * screen reader.
 */
export function StateTrack({
  state,
  goal,
  showLabel = true,
  labelled = false,
  className,
}: {
  state: PolicyState;
  goal: PolicyGoal;
  showLabel?: boolean;
  /** Name every step under its bar (the policy page's stepper). */
  labelled?: boolean;
  className?: string;
}) {
  // Off is the track's starting point, not a step on it.
  // A State the Goal's track does not name (an older policy left at a stage
  // its Goal skips) falls back to the full track, so the track never reads
  // as empty next to a reached State.
  const goalSteps = statesFor(goal);
  const steps: PolicyState[] = (
    state === "off" || goalSteps.includes(state) ? goalSteps : [...STATES]
  ).filter((s) => s !== "off");
  const at = steps.indexOf(state);
  const next = nextState(state, goal);
  const summary = `${STATE_INFO[state].label}. Goal: ${GOAL_INFO[goal].label}.${
    next ? ` Next: ${STATE_INFO[next].label}.` : ""
  }`;
  if (labelled)
    return (
      <span
        className={cn("inline-flex items-start gap-3", className)}
        role="img"
        aria-label={summary}
        title={STATE_INFO[state].short}
        data-slot="state-track"
        data-state={state}
      >
        {steps.map((s, i) => (
          <span
            key={s}
            data-step={s}
            data-reached={i <= at ? "true" : "false"}
            aria-hidden="true"
            className="flex w-20 flex-col gap-1"
          >
            <span
              style={{ "--i": i } as React.CSSProperties}
              className={cn(
                "anim-fill h-1.5 rounded-full",
                i === at
                  ? "bg-primary anim-here"
                  : i < at
                    ? "bg-primary/45"
                    : "bg-muted",
              )}
            />
            <span
              className={cn(
                "text-[12px]",
                i === at
                  ? "font-medium text-foreground"
                  : "text-muted-foreground",
              )}
            >
              {STATE_INFO[s].label}
            </span>
          </span>
        ))}
      </span>
    );
  return (
    <span
      className={cn("inline-flex items-center gap-2", className)}
      role="img"
      aria-label={summary}
      title={`${STATE_INFO[state].short}`}
      data-slot="state-track"
      data-state={state}
    >
      <span className="inline-flex items-center gap-1" aria-hidden="true">
        {steps.map((s, i) => (
          <span
            key={s}
            data-step={s}
            data-reached={i <= at ? "true" : "false"}
            className={cn(
              "h-1.5 w-5 rounded-full",
              i <= at ? "bg-primary" : "bg-muted",
            )}
          />
        ))}
      </span>
      {showLabel ? (
        <span className="text-[13px] text-foreground">
          {STATE_INFO[state].label}
        </span>
      ) : null}
    </span>
  );
}
