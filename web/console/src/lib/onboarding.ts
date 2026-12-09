import type { OnboardingState, OnboardingStep, SessionInfo } from "./api";

/**
 * The first-run checklist's rules, as plain functions.
 *
 * The server derives whether each step is done; this module decides what the
 * welcome page does with that: which step to open, which steps a person may
 * jump to, and whether to send them to the page at all. What the protect
 * step switches on is lib/home.ts's PROTECT_PACKS. Nothing here renders, so the tests call it directly.
 */

/** The welcome page's six rows (welcome.md §4.2), in the server's order
 *  (gaps-p3, GA2). The server also reports first_event, shown under "Add
 *  your first device", and enforcement_mode, which the "When you're ready"
 *  timeline covers; neither is a row. */
export type StepID =
  | "verify_domain"
  | "invite_team"
  | "install_agent"
  | "publish_bundle"
  | "siem_or_ticketing"
  | "alerts_routed";

export interface StepCopy {
  id: StepID;
  n: number;
  title: string;
  sub: string;
  /** Shown with an "Optional" chip; never holds "complete" back. */
  optional?: boolean;
  /** Rough minutes left for an undone row, for "About N minutes left". */
  minutes: number;
}

export const STEPS: readonly StepCopy[] = [
  {
    id: "verify_domain",
    n: 1,
    title: "Verify your email domain",
    sub: "Publish one DNS TXT record to prove your company owns its email domain. People with addresses there then count as corporate, and the sign-in page knows where they sign in.",
    minutes: 3,
  },
  {
    id: "invite_team",
    n: 2,
    title: "Invite your team",
    sub: "Add the people who work incidents and policies. Analysts triage, auditors read, admins change policy.",
    minutes: 2,
  },
  {
    id: "install_agent",
    n: 3,
    title: "Add your first device",
    sub: "Install the agent on one computer. It starts in Monitor mode: it reports what it finds and blocks nothing. First events usually arrive within a few minutes.",
    minutes: 5,
  },
  {
    id: "publish_bundle",
    n: 4,
    title: "Turn on a starter policy",
    sub: "Pick what matters most to you. Starter policies only log matches; you can change them to Warn or Block later in Policies.",
    minutes: 2,
  },
  {
    id: "siem_or_ticketing",
    n: 5,
    title: "Connect your SIEM",
    sub: "Send events and incidents to Splunk, Microsoft Sentinel or syslog, and let it send back status, alerts, response actions and indicators. Skip this if you don't use one.",
    optional: true,
    minutes: 2,
  },
  {
    id: "alerts_routed",
    n: 6,
    title: "Choose who gets alerts",
    sub: "Decide who hears about high-risk incidents, by email, Slack or Teams. Until you do, alerts reach each member only by their own email and this console.",
    minutes: 1,
  },
];

/** About how many minutes the undone rows take, from the fixed estimates. */
export function minutesLeft(state: OnboardingState | undefined): number {
  return STEPS.filter((s) => !stepDone(state, s.id)).reduce(
    (n, s) => n + s.minutes,
    0,
  );
}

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
 * Whether a step may be opened from the checklist. Never: the six rows are
 * independent (a domain can be verified before or after a device is added),
 * and the welcome page draws no locked state.
 */
export function isLocked(
  _state: OnboardingState | undefined,
  _id: StepID,
): boolean {
  return false;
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
  if (
    current === "install_agent" &&
    stepDone(state, current) &&
    !stepDone(state, "first_event")
  )
    return POLL_FAST_MS;
  if (stepDone(state, current)) return POLL_SLOW_MS;
  if (current === "install_agent") {
    // Waiting on the first heartbeat after a token, then on the first event.
    return tokenMinted || stepDone(state, "install_agent")
      ? POLL_FAST_MS
      : POLL_SLOW_MS;
  }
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
