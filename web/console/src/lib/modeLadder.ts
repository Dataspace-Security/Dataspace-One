import type { PolicyStage } from "./api";

/**
 * The mode ladder: one control for what a policy does to the person at the
 * keyboard, Log → Simulate → Warn → Justify → Block.
 *
 * The server keeps two facts, a verdict on the policy's action and a stage
 * on the policy (lib/stages.ts). The ladder is a reading of the pair, and
 * every rung is a pair the server already understands, so moving a rung is
 * an ordinary save and an ordinary stage move -- nothing new on the wire:
 *
 * | Rung     | Verdict                         | Stage    |
 * | -------- | ------------------------------- | -------- |
 * | Log      | log (allow kept if it was allow)| enforce  |
 * | Simulate | the intended verdict, kept      | simulate |
 * | Warn     | warn                            | enforce  |
 * | Justify  | justify (approve kept)          | enforce  |
 * | Block    | block (quarantine kept)         | enforce  |
 *
 * Simulate is the trial rung: the rule carries the verdict it is meant to
 * have and the stage compiles it down to a recording one on every device
 * (policy.ApplyStage), which is what "would have blocked N" is a dry run of.
 * A policy in the Notify stage reads as Warn, because Notify compiles every
 * stronger verdict to a warn; the editor says so beside the ladder.
 */

export const LADDER = ["log", "simulate", "warn", "justify", "block"] as const;

export type Rung = (typeof LADDER)[number];

export interface Mode {
  verdict: string;
  stage: PolicyStage;
}

export const RUNG_INFO: Record<
  Rung,
  { label: string; employee: string; admin: string }
> = {
  log: {
    label: "Log",
    employee: "Nothing changes for the employee. The event is recorded.",
    admin: "Records every match. Nothing is shown and nothing is stopped.",
  },
  simulate: {
    label: "Simulate",
    employee:
      "Nothing changes for the employee. DSS ONE records what the rule would have done.",
    admin:
      "A trial of the rule's own verdict: recorded as “would have”, on every device, until you move it on.",
  },
  warn: {
    label: "Warn",
    employee: "The employee sees your message and can carry on.",
    admin: "Enforcing: a warning where the endpoint can show one.",
  },
  justify: {
    label: "Justify",
    employee:
      "The employee must pick or write a business reason to carry on; the reason is recorded.",
    admin:
      "Enforcing: the operation waits for a reason where the endpoint can ask.",
  },
  block: {
    label: "Block",
    employee: "The employee is stopped and sees your message.",
    admin:
      "Enforcing: the operation is stopped where the endpoint can stop it; the notes below say where.",
  },
};

/** The verdicts a trial can be a trial of, in ladder order. */
export const TRIAL_VERDICTS = ["warn", "justify", "block"] as const;

/** Whether a verdict ever shows, holds or stops anything. */
export function acts(verdict: string): boolean {
  return (
    verdict === "warn" ||
    verdict === "justify" ||
    verdict === "approve" ||
    verdict === "block" ||
    verdict === "quarantine"
  );
}

/** The rung a stored verdict and stage sit on. */
export function rungOf(verdict: string, stage: PolicyStage): Rung {
  if (stage === "simulate") return acts(verdict) ? "simulate" : "log";
  if (stage === "notify") return acts(verdict) ? "warn" : "log";
  switch (verdict) {
    case "warn":
      return "warn";
    case "justify":
    case "approve":
      return "justify";
    case "block":
    case "quarantine":
      return "block";
    default:
      return "log";
  }
}

export function rungIndex(rung: Rung): number {
  return LADDER.indexOf(rung);
}

/**
 * The verdict and stage that put a policy on `rung`, starting from where it
 * is. Keeps what the rung leaves open: the intended verdict on Simulate (a
 * rule that never acted is tried as a Block), approve on Justify, quarantine
 * on Block, allow on Log.
 */
export function modeFor(rung: Rung, current: Mode): Mode {
  switch (rung) {
    case "log":
      return {
        verdict: current.verdict === "allow" ? "allow" : "log",
        stage: "enforce",
      };
    case "simulate":
      return {
        verdict: acts(current.verdict) ? current.verdict : "block",
        stage: "simulate",
      };
    case "warn":
      return { verdict: "warn", stage: "enforce" };
    case "justify":
      return {
        verdict: current.verdict === "approve" ? "approve" : "justify",
        stage: "enforce",
      };
    case "block":
      return {
        verdict: current.verdict === "quarantine" ? "quarantine" : "block",
        stage: "enforce",
      };
  }
}

/** Whether a stage stops or shows anything at all. */
function enforcing(stage: PolicyStage): boolean {
  return stage !== "simulate";
}

/**
 * What a change of mode takes, for an existing policy:
 *
 * - `stageOnly`: the verdict is unchanged, so the stage API alone moves it
 *   and no new version of the rule is written -- Simulate (block) → Block
 *   is a stage move, not an edit.
 * - `verdictChanged` / `stageChanged`: which of the two calls a save makes.
 * - `turnsOn` / `turnsOff`: the change crosses the trial line, which the
 *   editor says in words rather than leave to a click.
 */
export function modeChange(
  from: Mode,
  to: Mode,
): {
  verdictChanged: boolean;
  stageChanged: boolean;
  stageOnly: boolean;
  turnsOn: boolean;
  turnsOff: boolean;
} {
  const verdictChanged = from.verdict !== to.verdict;
  const stageChanged = from.stage !== to.stage;
  const wasActing = enforcing(from.stage) && acts(from.verdict);
  const willAct = enforcing(to.stage) && acts(to.verdict);
  return {
    verdictChanged,
    stageChanged,
    stageOnly: stageChanged && !verdictChanged,
    turnsOn: !wasActing && willAct,
    turnsOff: wasActing && !willAct,
  };
}

/** One sentence for the change the ladder is about to make, or undefined. */
export function modeChangeSentence(
  from: Mode,
  to: Mode,
  existing: boolean,
): string | undefined {
  const c = modeChange(from, to);
  if (!c.verdictChanged && !c.stageChanged) return undefined;
  const a = RUNG_INFO[rungOf(from.verdict, from.stage)].label;
  const b = RUNG_INFO[rungOf(to.verdict, to.stage)].label;
  const parts = [a === b ? `${b}.` : `${a} → ${b}.`];
  if (c.turnsOn)
    parts.push(
      "Enforcement turns on with the next publish: from then the rule does what it says.",
    );
  if (c.turnsOff)
    parts.push(
      "The rule stops acting with the next publish: it records, it stops and shows nothing.",
    );
  if (existing) {
    parts.push(
      c.stageOnly
        ? "Saved as a stage change; the rule itself is not rewritten."
        : c.stageChanged
          ? "Saved as a new version and a stage change."
          : "Saved as a new version of the rule.",
    );
  }
  return parts.join(" ");
}

/**
 * The ladder line for a policy in the Notify stage, which the ladder reads
 * as Warn while its own verdict is something stronger.
 */
export function notifyNote(mode: Mode): string | undefined {
  if (mode.stage !== "notify" || !acts(mode.verdict) || mode.verdict === "warn")
    return undefined;
  return `This policy is in the Notify stage: it warns while its own verdict (${mode.verdict}) waits. Choosing a rung moves it off Notify.`;
}
