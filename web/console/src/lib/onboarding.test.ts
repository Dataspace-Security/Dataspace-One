import { describe, expect, it } from "vitest";
import type { OnboardingState, OnboardingStep } from "./api";
import {
  POLL_FAST_MS,
  POLL_SLOW_MS,
  STEPS,
  doneCount,
  isLocked,
  minutesLeft,
  modeNote,
  nextStep,
  pollIntervalMs,
  progressPercent,
  shouldOfferWelcome,
  stepDetail,
  welcomeOfferedKey,
} from "./onboarding";

function state(
  done: Partial<Record<OnboardingStep["id"], boolean>>,
  over: Partial<OnboardingState> = {},
): OnboardingState {
  const ids: OnboardingStep["id"][] = [
    "verify_domain",
    "invite_team",
    "install_agent",
    "publish_bundle",
    "siem_or_ticketing",
    "alerts_routed",
    "first_event",
    "enforcement_mode",
  ];
  const steps = ids.map((id) => ({
    id,
    done: done[id] ?? false,
    detail: `${id} detail`,
    optional:
      id === "enforcement_mode" ||
      id === "siem_or_ticketing" ||
      id === "first_event",
  }));
  const required = steps.filter((s) => !s.optional);
  return {
    complete: required.every((s) => s.done),
    dismissed: false,
    mode: "monitor",
    steps,
    ...over,
  };
}

const ALL_ROWS = {
  verify_domain: true,
  invite_team: true,
  install_agent: true,
  publish_bundle: true,
  siem_or_ticketing: true,
  alerts_routed: true,
};

describe("step order and selection", () => {
  it("walks the welcome page's six rows in the server's order", () => {
    expect(STEPS.map((s) => s.id)).toEqual([
      "verify_domain",
      "invite_team",
      "install_agent",
      "publish_bundle",
      "siem_or_ticketing",
      "alerts_routed",
    ]);
    expect(STEPS.map((s) => s.n)).toEqual([1, 2, 3, 4, 5, 6]);
    expect(STEPS.filter((s) => s.optional).map((s) => s.id)).toEqual([
      "siem_or_ticketing",
    ]);
  });

  it("opens the first row that is not done", () => {
    expect(nextStep(undefined)).toBe("verify_domain");
    expect(nextStep(state({ verify_domain: true, invite_team: true }))).toBe(
      "install_agent",
    );
    expect(
      nextStep(
        state({ verify_domain: true, invite_team: true, install_agent: true }),
      ),
    ).toBe("publish_bundle");
  });

  it("opens the last row once everything is done", () => {
    const all = state(ALL_ROWS);
    expect(nextStep(all)).toBe("alerts_routed");
    expect(doneCount(all)).toBe(6);
    expect(progressPercent(all)).toBe(100);
    expect(minutesLeft(all)).toBe(0);
  });

  it("counts a row done out of order, and estimates the rest", () => {
    const s = state({ invite_team: true });
    expect(nextStep(s)).toBe("verify_domain");
    expect(doneCount(s)).toBe(1);
    expect(progressPercent(s)).toBe(17);
    expect(minutesLeft(s)).toBe(13);
  });

  it("does not count the facts shown inside rows as rows", () => {
    const s = state({ enforcement_mode: true, first_event: true });
    expect(doneCount(s)).toBe(0);
  });
});

describe("isLocked", () => {
  it("never locks a row: they are independent", () => {
    expect(isLocked(undefined, "alerts_routed")).toBe(false);
    expect(isLocked(state({}), "publish_bundle")).toBe(false);
  });
});

describe("pollIntervalMs", () => {
  it("waits fast for the first heartbeat only once a token was minted", () => {
    expect(pollIntervalMs(state({}), "install_agent", false)).toBe(
      POLL_SLOW_MS,
    );
    expect(pollIntervalMs(state({}), "install_agent", true)).toBe(POLL_FAST_MS);
  });

  it("waits fast for the first event once a device checked in", () => {
    const s = state({ install_agent: true });
    expect(pollIntervalMs(s, "install_agent", false)).toBe(POLL_FAST_MS);
    expect(
      pollIntervalMs(
        state({ install_agent: true, first_event: true }),
        "install_agent",
        true,
      ),
    ).toBe(POLL_SLOW_MS);
  });

  it("slows down on a click-driven row and when complete", () => {
    const s = state({ install_agent: true });
    expect(pollIntervalMs(s, "publish_bundle", true)).toBe(POLL_SLOW_MS);
    expect(pollIntervalMs(s, "verify_domain", true)).toBe(POLL_SLOW_MS);
    const all = state({ ...ALL_ROWS, first_event: true });
    expect(all.complete).toBe(true);
    expect(pollIntervalMs(all, "install_agent", true)).toBe(POLL_SLOW_MS);
    expect(pollIntervalMs(undefined, "install_agent", true)).toBe(POLL_SLOW_MS);
  });
});

describe("shouldOfferWelcome", () => {
  const owner = { role: "owner" };
  const fresh = state({});

  it("sends an owner or admin with nothing done to the welcome page", () => {
    expect(shouldOfferWelcome(owner, fresh, false)).toBe(true);
    expect(shouldOfferWelcome({ role: "admin" }, fresh, false)).toBe(true);
  });

  it("never sends an analyst or auditor", () => {
    expect(shouldOfferWelcome({ role: "analyst" }, fresh, false)).toBe(false);
    expect(shouldOfferWelcome({ role: "auditor" }, fresh, false)).toBe(false);
  });

  it("offers it once per session only", () => {
    expect(shouldOfferWelcome(owner, fresh, true)).toBe(false);
  });

  it("stops once the checklist is complete or dismissed", () => {
    expect(shouldOfferWelcome(owner, state(ALL_ROWS), false)).toBe(false);
    expect(
      shouldOfferWelcome(owner, { ...fresh, dismissed: true }, false),
    ).toBe(false);
  });

  it("does nothing until the server has answered", () => {
    expect(shouldOfferWelcome(owner, undefined, false)).toBe(false);
  });
});

describe("copy", () => {
  it("reads the server's detail as-is", () => {
    expect(stepDetail(state({}), "install_agent")).toBe("install_agent detail");
    expect(stepDetail(undefined, "install_agent")).toBe("");
  });

  it("names monitor mode by default and enforce when devices enforce", () => {
    expect(modeNote(undefined)).toMatch(/monitor mode/);
    expect(modeNote(state({}, { mode: "enforce" }))).toMatch(/enforce mode/);
  });
});

// The "offered once per browser session" marker used to be one key for the
// whole tab. An owner who signed up a second workspace, or switched to one
// from the workspace switcher, never got that workspace's checklist because a
// different workspace had already used the marker. It is per workspace and
// per person.
describe("welcomeOfferedKey", () => {
  const a = { tenant_id: "t-1", user_id: "u-1" };
  it("differs between workspaces for the same person", () => {
    expect(welcomeOfferedKey(a)).not.toBe(
      welcomeOfferedKey({ ...a, tenant_id: "t-2" }),
    );
  });
  it("differs between people in the same workspace", () => {
    expect(welcomeOfferedKey(a)).not.toBe(
      welcomeOfferedKey({ ...a, user_id: "u-2" }),
    );
  });
  it("is stable for the same person and workspace", () => {
    expect(welcomeOfferedKey(a)).toBe(welcomeOfferedKey({ ...a }));
  });
});
