import type {
  OnboardingState,
  OnboardingStep,
  PlanFeature,
  PolicyInput,
  SessionInfo,
} from "./api";

/**
 * The first-run checklist's rules, as plain functions.
 *
 * The server derives whether each step is done; this module decides what the
 * welcome page does with that: which step to open, which steps a person may
 * jump to, whether to send them to the page at all, and which starter
 * policies to create. Nothing here renders, so the tests call it directly.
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
    title: "Install the agent",
    sub: "Mint a token, run the installer on your own laptop, see the first heartbeat.",
  },
  {
    id: "publish_bundle",
    n: 2,
    title: "Publish a starter bundle",
    sub: "Three starters, all monitor-only. Signed, then long-polled by every agent.",
  },
  {
    id: "first_event",
    n: 3,
    title: "Watch the first signals",
    sub: "Where events and incidents arrive, and what to do next.",
  },
  {
    id: "invite_team",
    n: 4,
    title: "Invite your team",
    sub: "Analysts triage, auditors sign off, nobody shares a login.",
  },
];

/** Where "invite your team" goes. There is no members page in this console
 *  yet; sign-in settings is where accounts are provisioned (OIDC) and the
 *  user list lives. Change to "/members" when that route exists. */
export const TEAM_PATH = "/members";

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

/* --- Starter policies ------------------------------------------------- */

export interface StarterPolicy {
  id: string;
  name: string;
  desc: string;
  severityLabel: string;
  verdictLabel: string;
  input: PolicyInput;
  /** The plan feature the rule needs; the server refuses it without. */
  feature?: PlanFeature;
}

/**
 * Three sensible starts for an Indian deployment. All warn or log; nothing
 * blocks until the person says so. These are created through the ordinary
 * policies API as enabled rules, so they appear on the Policies page and can
 * be edited like any other.
 */
export const STARTER_POLICIES: readonly StarterPolicy[] = [
  {
    id: "pii-web",
    name: "Aadhaar or PAN uploaded to the web",
    desc: "Browser uploads carrying verified Indian identifiers to any site. Warns the person; nothing is stopped.",
    severityLabel: "High",
    verdictLabel: "Warn",
    input: {
      name: "Aadhaar or PAN uploaded to the web",
      severity: "high",
      eval_order: 100,
      enabled: true,
      document: {
        match: {
          all: [
            { channel: ["browser_upload"] },
            {
              any: [
                { data: { detector: "aadhaar", min_count: 1 } },
                { data: { detector: "pan", min_count: 1 } },
              ],
            },
          ],
        },
        action: {
          verdict: "warn",
          notify_user: true,
          message:
            "This upload contains Aadhaar or PAN numbers. Check it is going somewhere approved.",
          create_incident: true,
          capture_evidence: "redacted",
        },
      },
    },
  },
  {
    id: "usb",
    name: "Labelled files to removable media",
    desc: "RESTRICTED or CONFIDENTIAL files copied to USB storage. Logs who, what and which stick.",
    severityLabel: "Medium",
    verdictLabel: "Warn",
    input: {
      name: "Labelled files to removable media",
      severity: "medium",
      eval_order: 110,
      enabled: true,
      document: {
        match: {
          all: [
            { channel: ["usb"] },
            {
              any: [
                { data: { label: "RESTRICTED" } },
                { data: { label: "CONFIDENTIAL" } },
              ],
            },
          ],
        },
        action: {
          verdict: "warn",
          notify_user: true,
          message:
            "This file is labelled RESTRICTED or CONFIDENTIAL. Copying it to removable media is recorded.",
          create_incident: true,
          capture_evidence: "redacted",
        },
      },
    },
  },
  {
    id: "ai",
    feature: "ai_prompt",
    name: "Indian identifiers in AI prompts",
    desc: "Aadhaar, PAN or payment-card numbers typed into an AI assistant. Logged only, so you can see how much is already happening.",
    severityLabel: "High",
    verdictLabel: "Log",
    input: {
      name: "Indian identifiers in AI prompts",
      severity: "high",
      eval_order: 120,
      enabled: true,
      document: {
        match: {
          all: [
            { channel: ["ai_prompt"] },
            {
              any: [
                { data: { detector: "aadhaar", min_count: 1 } },
                { data: { detector: "pan", min_count: 1 } },
                { data: { detector: "payment_card", min_count: 1 } },
              ],
            },
          ],
        },
        action: {
          verdict: "log",
          notify_user: false,
          message: "",
          create_incident: true,
          capture_evidence: "redacted",
        },
      },
    },
  },
];

/** The starters chosen by id that the tenant does not already have, by
 *  name. Creating a second "Aadhaar or PAN uploaded to the web" would be
 *  refused by the unique name anyway; skipping it keeps the button honest
 *  about what it will do. */
export function startersToCreate(
  chosen: readonly string[],
  existing: readonly { Name: string }[],
  includes: (feature: PlanFeature) => boolean = () => true,
): StarterPolicy[] {
  const names = new Set(existing.map((p) => p.Name));
  return STARTER_POLICIES.filter(
    (s) =>
      chosen.includes(s.id) &&
      !names.has(s.name) &&
      (!s.feature || includes(s.feature)),
  );
}
