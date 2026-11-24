import { addRequestHook, ApiError } from "./api";

/**
 * Step-up: a high-risk request (emergency stop, tamper protection off,
 * rotating secrets, removing a factor...) is refused with step_up_required
 * until this session has passed a second factor in the last five minutes
 * and the request carries a typed reason.
 *
 * Rather than every call site learning that, request() hands the refusal to
 * the one handler registered here (components/StepUpPrompt.tsx), which asks
 * for the reason and, if needed, the factor; the request is then sent again
 * once with the reason in X-Step-Up-Reason. Cancelling throws the original
 * refusal, so each call site's own error handling still applies.
 */

export interface StepUpChallenge {
  error: string;
  code: "step_up_required";
  /** A second factor was verified on this session in the last 5 minutes. */
  factor_fresh: boolean;
  /** The person has a factor to verify with at all. */
  enrolled: boolean;
  /** What is being attempted, e.g. "enforcement.kill_switch". */
  action: string;
}

export const REASON_MIN = 10;
export const REASON_MAX = 500;
export const REASON_HEADER = "X-Step-Up-Reason";

/** The challenge in a step_up_required refusal, or undefined for anything else. */
export function stepUpChallenge(err: unknown): StepUpChallenge | undefined {
  if (!(err instanceof ApiError) || err.status !== 403) return undefined;
  if (err.code !== "step_up_required") return undefined;
  const body = (err.body ?? {}) as Partial<StepUpChallenge>;
  return {
    error: body.error ?? err.message,
    code: "step_up_required",
    factor_fresh: body.factor_fresh === true,
    // Absent is read as enrolled: asking for a factor that turns out not to
    // exist fails visibly, while the opposite would hide the factor fields.
    enrolled: body.enrolled !== false,
    action: typeof body.action === "string" ? body.action : "",
  };
}

/** Why a reason is not yet acceptable, or undefined when it is. */
export function reasonProblem(reason: string): string | undefined {
  const n = reason.trim().length;
  if (n < REASON_MIN)
    return `Write at least ${REASON_MIN} characters (${n} so far).`;
  if (n > REASON_MAX) return `Keep it under ${REASON_MAX} characters.`;
  return undefined;
}

/** The header the retried request carries. */
export function reasonHeaders(reason: string): Record<string, string> {
  return { [REASON_HEADER]: encodeURIComponent(reason.trim()) };
}

/** "enforcement.kill_switch" → "Enforcement kill switch", for the prompt. */
export function actionLabel(action: string): string {
  const words = action.replace(/[._-]+/g, " ").trim();
  return words ? words[0]!.toUpperCase() + words.slice(1) : "";
}

/*
 * A factor verified in a prompt counts for the next prompt too: two
 * high-risk actions a minute apart should ask for the code once. The server
 * is the judge either way -- a stale guess here only means the retried
 * request is refused again and its caller shows the refusal.
 */
let freshUntil = 0;

export function noteFactorVerified(stepUpUntil: string | undefined): void {
  const t = stepUpUntil ? Date.parse(stepUpUntil) : NaN;
  if (!Number.isNaN(t)) freshUntil = t;
}

export function factorFresh(
  challenge: StepUpChallenge,
  now = Date.now(),
): boolean {
  return challenge.factor_fresh || now < freshUntil;
}

/** Resolves with the reason, or null when the person cancelled. */
export type StepUpHandler = (
  challenge: StepUpChallenge,
) => Promise<string | null>;

let handler: StepUpHandler | undefined;
// One prompt at a time: a second refusal waits for the first to be answered.
let queue: Promise<unknown> = Promise.resolve();

export function setStepUpHandler(fn: StepUpHandler | undefined): void {
  handler = fn;
}

/** The request hook; exported for the tests. */
export function recoverStepUp(
  err: ApiError,
  retry: (headers: Record<string, string>) => Promise<unknown>,
): Promise<unknown> | undefined {
  const challenge = stepUpChallenge(err);
  const ask = handler;
  if (!challenge || !ask) return undefined;
  const answer = queue.then(() => ask(challenge));
  queue = answer.catch(() => undefined);
  return answer.then((reason) => {
    if (reason === null) throw err;
    return retry(reasonHeaders(reason));
  });
}

addRequestHook({ recover: recoverStepUp });
