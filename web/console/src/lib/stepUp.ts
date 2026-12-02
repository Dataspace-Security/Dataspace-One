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

/** What each high-risk action the server asks a second factor for is, in
 *  the prompt's title ("High-risk action · Allow Sign in with Google"). The
 *  keys are the `action` of a step_up_required refusal (internal/server/api,
 *  requireStepUp and its callers). */
const ACTION_LABELS: Record<string, string> = {
  "signin.google_allowed": "Change Sign in with Google",
  "signin.recovery_code_mint": "Create a recovery code",
  "domain.netbios": "Map a Windows sign-in domain",
  "mfa.remove": "Remove a second factor",
  "mfa.reset": "Reset someone's second factor",
  "oidc.configure": "Change single sign-on (OIDC)",
  "oidc.remove": "Remove single sign-on (OIDC)",
  "saml.configure": "Change single sign-on (SAML)",
  "saml.remove": "Remove single sign-on (SAML)",
  "identity.settings_weaken": "Loosen sign-in settings",
  "support_access.grant": "Give support access",
  "support_access.revoke": "End support access",
  "agent.secrets.rotate": "Rotate agent secrets",
  "agent.tamper_protection_off": "Turn off tamper protection",
  "device.uninstall_code_reveal": "Reveal an uninstall code",
  "device.isolate": "Isolate a device",
  "device.change_group": "Move a device to another group",
  "enforcement.disable": "Stop enforcement",
  "breakglass.activate": "Break-glass elevation",
  "webhook.rotate_secret": "Rotate a webhook secret",
  "service_account.token.protection_scope":
    "Mint a token that can switch protection off",
  "script.allow_user_installs": "Let people install scripts",
  "script.run.high": "Run a high-tier script",
  "remote.settings": "Change remote access settings",
  "remote.control": "Start a remote control session",
  "remote.shell": "Start a remote shell",
  "retention.legal_hold": "Place a legal hold",
  "retention.legal_hold_release": "Release a legal hold",
  "policy.delete": "Delete a policy",
  "policy.update_weaken": "Weaken a policy",
  "policy.import_weaken": "Import policies that weaken protection",
  "policy.stage_lower": "Move a policy to a weaker stage",
  "detector.disable": "Turn off a data type",
  "exception.approve_long": "Approve a long exception",
  "exception.code_long": "Issue a long offline exception code",
  "capability.enable": "Turn on a security control",
  "capability.disable": "Turn off a security control",
  "capability.options": "Change a security control",
};

/** The prompt's name for an action: its own label, else the key in words
 *  ("enforcement.kill_switch" → "Enforcement kill switch"), so an action
 *  this console does not know yet still reads as words. */
export function actionLabel(action: string): string {
  const known = ACTION_LABELS[action];
  if (known) return known;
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
