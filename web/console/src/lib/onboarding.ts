import type { OnboardingState, OnboardingStep, SessionInfo } from "./api";

/**
 * The first-run checklist's rules, as plain functions.
 *
 * The server derives whether each step is done; this module decides what the
 * welcome page does with that: which step to open, which steps a person may
 * jump to, and whether to send them to the page at all. What the protect
 * step switches on is lib/home.ts's PROTECT_PACKS. Nothing here renders, so the tests call it directly.
 */

/** The four steps the page walks, in order. The server reports two more
 *  (enforcement_mode, siem_or_ticketing) that are optional and shown as
 *  facts rather than steps. */
export type StepID =
  "install_agent" | "publish_bundle" | "first_event" | "invite_team";

export interface StepCopy {
  id: StepID;
  n: number;
  title: string;
  sub: string;
}

export const STEPS: readonly StepCopy[] = [
  {
    id: "install_agent",
    n: 1,
    title: "Add devices",
    sub: "Run the installer on your own laptop and see it check in.",
  },
  {
    id: "publish_bundle",
    n: 2,
    title: "Choose what to protect",
    sub: "Switch on a protection pack in Simulate. Nothing is blocked.",
  },
  {
    id: "first_event",
    n: 3,
    title: "Send a test event",
    sub: "Save a file of made-up data on that laptop and see it arrive.",
  },
  {
    id: "invite_team",
    n: 4,
    title: "Invite a colleague",
    sub: "Analysts work incidents, auditors read reports.",
  },
];

/** Where the people and their roles are listed (Settings › Members). */
export const TEAM_PATH = "/members";

/** Where accounts are provisioned: the identity provider, allowed domains
 *  and the default role (Settings › Sign-in & SSO). */
export const SIGN_IN_PATH = "/settings/sign-in";

/** sessionStorage key: the welcome page was offered once this session. */
export const WELCOME_OFFERED_KEY = "dlp.welcome.offered";

/** The marker for one person in one workspace. A tab that signs up a second
 *  workspace, or switches to one, still gets that workspace's checklist. */
export function welcomeOfferedKey(s: {
  tenant_id: string;
  user_id: string;
}): string {
  return `${WELCOME_OFFERED_KEY}:${s.tenant_id}:${s.user_id}`;
}

export function stepOf(
  state: OnboardingState | undefined,
  id: OnboardingStep["id"],
): OnboardingStep | undefined {
  return state?.steps.find((s) => s.id === id);
}

export function stepDone(
  state: OnboardingState | undefined,
  id: OnboardingStep["id"],
): boolean {
  return stepOf(state, id)?.done ?? false;
}

export function stepDetail(
  state: OnboardingState | undefined,
  id: OnboardingStep["id"],
): string {
  return stepOf(state, id)?.detail ?? "";
}

export function doneCount(state: OnboardingState | undefined): number {
  return STEPS.filter((s) => stepDone(state, s.id)).length;
}

export function progressPercent(state: OnboardingState | undefined): number {
  return Math.round((doneCount(state) / STEPS.length) * 100);
}

/** The step to open when the person has not picked one: the first that is
 *  not done, or the last when everything is. */
export function nextStep(state: OnboardingState | undefined): StepID {
  const first = STEPS.find((s) => !stepDone(state, s.id));
  return first ? first.id : STEPS[STEPS.length - 1]!.id;
}

/**
 * Whether a step may be opened from the stepper.
 *
 * A step is reachable when it is done, when the step before it is done, or
 * when it is first. Later steps stay dimmed until the earlier ones have
 * happened, as on the design board -- but the sidebar is never taken away,
 * so Events and Settings are always a click away regardless.
 */
export function isLocked(
  state: OnboardingState | undefined,
  id: StepID,
): boolean {
  const index = STEPS.findIndex((s) => s.id === id);
  if (index <= 0) return false;
  if (stepDone(state, id)) return false;
  return !stepDone(state, STEPS[index - 1]!.id);
}

export const POLL_FAST_MS = 5_000;
export const POLL_SLOW_MS = 30_000;

/**
 * How often the welcome page re-asks the server. Fast only while the step
 * in view is waiting on something outside the console -- the first
 * heartbeat after a token was minted here, the first event once the bundle
 * is out -- and slow otherwise: a finished checklist, a done step, or a
 * step whose next move is the person's own click has nothing to notice
 * every five seconds.
 */
export function pollIntervalMs(
  state: OnboardingState | undefined,
  current: StepID,
  tokenMinted: boolean,
): number {
  if (!state || state.complete) return POLL_SLOW_MS;
  if (stepDone(state, current)) return POLL_SLOW_MS;
  if (current === "install_agent") {
    return tokenMinted ? POLL_FAST_MS : POLL_SLOW_MS;
  }
  if (current === "first_event") return POLL_FAST_MS;
  return POLL_SLOW_MS;
}

/**
 * The redirect rule: after sign-in, "/" goes to "/welcome" for an owner or
 * admin whose tenant has not finished the checklist and who has not
 * dismissed it -- once per browser session. Never for analysts or auditors,
 * who cannot do most of the steps, and never when the server has not
 * answered yet.
 */
export function shouldOfferWelcome(
  session: Pick<SessionInfo, "role">,
  state: OnboardingState | undefined,
  alreadyOffered: boolean,
): boolean {
  if (alreadyOffered) return false;
  if (session.role !== "owner" && session.role !== "admin") return false;
  if (!state) return false;
  return !state.complete && !state.dismissed;
}

/** The sentence under the steps. Monitor mode is the default and the page
 *  says so; a tenant already enforcing is told that instead. */
export function modeNote(state: OnboardingState | undefined): string {
  if (state?.mode === "enforce") {
    return "Some devices are in enforce mode, so verdicts on them are applied, not only recorded. The rest of the fleet runs in monitor mode.";
  }
  return "Everything runs in monitor mode. Nothing is blocked until you turn enforcement on, and every verdict is recorded so you can see what a policy would have stopped.";
}
