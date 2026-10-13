import { describe, expect, it } from "vitest";
import type { OnboardingState, OnboardingStep } from "./api";
import {
  POLL_FAST_MS,
  POLL_SLOW_MS,
  STARTER_POLICIES,
  STEPS,
  doneCount,
  isLocked,
  modeNote,
  nextStep,
  pollIntervalMs,
  progressPercent,
  shouldOfferWelcome,
  startersToCreate,
  stepDetail,
  welcomeOfferedKey,
} from "./onboarding";

function state(
  done: Partial<Record<OnboardingStep["id"], boolean>>,
  over: Partial<OnboardingState> = {},
): OnboardingState {
  const ids: OnboardingStep["id"][] = [
    "install_agent",
    "publish_bundle",
    "first_event",
    "enforcement_mode",
    "invite_team",
    "siem_or_ticketing",
  ];
  const steps = ids.map((id) => ({
    id,
    done: done[id] ?? false,
    detail: `${id} detail`,
    optional: id === "enforcement_mode" || id === "siem_or_ticketing",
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

describe("step order and selection", () => {
  it("walks the four steps in the order the server reports them", () => {
    expect(STEPS.map((s) => s.id)).toEqual([
      "install_agent",
      "publish_bundle",
      "first_event",
      "invite_team",
    ]);
    expect(STEPS.map((s) => s.n)).toEqual([1, 2, 3, 4]);
  });

  it("opens the first step that is not done", () => {
    expect(nextStep(undefined)).toBe("install_agent");
    expect(nextStep(state({}))).toBe("install_agent");
    expect(nextStep(state({ install_agent: true }))).toBe("publish_bundle");
    expect(nextStep(state({ install_agent: true, publish_bundle: true }))).toBe(
      "first_event",
    );
    expect(
      nextStep(
        state({ install_agent: true, publish_bundle: true, first_event: true }),
      ),
    ).toBe("invite_team");
  });

  it("opens the last step once everything is done", () => {
    const all = state({
      install_agent: true,
      publish_bundle: true,
      first_event: true,
      invite_team: true,
    });
    expect(nextStep(all)).toBe("invite_team");
    expect(doneCount(all)).toBe(4);
    expect(progressPercent(all)).toBe(100);
  });

  it("skips a done step even when an earlier one is not", () => {
    // A tenant with four users but no device: invite_team is already done,
    // so the next thing to do is still install the agent, and progress
    // counts the step that happened out of order.
    const s = state({ invite_team: true });
    expect(nextStep(s)).toBe("install_agent");
    expect(doneCount(s)).toBe(1);
    expect(progressPercent(s)).toBe(25);
  });

  it("counts optional steps as neither progress nor blockers", () => {
    const s = state({ enforcement_mode: true, siem_or_ticketing: true });
    expect(doneCount(s)).toBe(0);
    expect(nextStep(s)).toBe("install_agent");
  });
});

describe("isLocked", () => {
  it("never locks the first step", () => {
    expect(isLocked(undefined, "install_agent")).toBe(false);
    expect(isLocked(state({}), "install_agent")).toBe(false);
  });

  it("locks a step until the one before it is done", () => {
    expect(isLocked(state({}), "publish_bundle")).toBe(true);
    expect(isLocked(state({ install_agent: true }), "publish_bundle")).toBe(
      false,
    );
    expect(isLocked(state({ install_agent: true }), "first_event")).toBe(true);
  });

  it("never locks a step that is already done", () => {
    expect(isLocked(state({ invite_team: true }), "invite_team")).toBe(false);
  });
});

describe("pollIntervalMs", () => {
  it("waits fast for the first heartbeat only once a token was minted", () => {
    expect(pollIntervalMs(state({}), "install_agent", false)).toBe(
      POLL_SLOW_MS,
    );
    expect(pollIntervalMs(state({}), "install_agent", true)).toBe(POLL_FAST_MS);
  });

  it("waits fast for the first event once the bundle is out", () => {
    const s = state({ install_agent: true, publish_bundle: true });
    expect(pollIntervalMs(s, "first_event", false)).toBe(POLL_FAST_MS);
  });

  it("slows down on a done step, on a click-driven step, and when complete", () => {
    const s = state({ install_agent: true });
    expect(pollIntervalMs(s, "install_agent", true)).toBe(POLL_SLOW_MS);
    expect(pollIntervalMs(s, "publish_bundle", true)).toBe(POLL_SLOW_MS);
    expect(pollIntervalMs(s, "invite_team", true)).toBe(POLL_SLOW_MS);
    const all = state({
      install_agent: true,
      publish_bundle: true,
      first_event: true,
      invite_team: true,
    });
    expect(all.complete).toBe(true);
    expect(pollIntervalMs(all, "first_event", true)).toBe(POLL_SLOW_MS);
    expect(pollIntervalMs(undefined, "first_event", true)).toBe(POLL_SLOW_MS);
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
    expect(
      shouldOfferWelcome(
        owner,
        state({
          install_agent: true,
          publish_bundle: true,
          first_event: true,
          invite_team: true,
        }),
        false,
      ),
    ).toBe(false);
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

describe("starter policies", () => {
  it("are all monitor-safe: warn or log, never block", () => {
    for (const s of STARTER_POLICIES) {
      expect(["warn", "log"]).toContain(s.input.document.action.verdict);
      expect(s.input.enabled).toBe(true);
      expect(s.input.name).toBe(s.name);
    }
  });

  it("creates only the chosen starters the tenant does not already have", () => {
    expect(startersToCreate([], []).map((s) => s.id)).toEqual([]);
    expect(startersToCreate(["pii-web", "usb"], []).map((s) => s.id)).toEqual([
      "pii-web",
      "usb",
    ]);
    expect(
      startersToCreate(
        ["pii-web", "usb"],
        [{ Name: "Aadhaar or PAN uploaded to the web" }],
      ).map((s) => s.id),
    ).toEqual(["usb"]);
    expect(startersToCreate(["nope"], []).map((s) => s.id)).toEqual([]);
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

describe("starters on a plan without AI-prompt monitoring", () => {
  it("are tagged with the feature they need", () => {
    const ai = STARTER_POLICIES.find((s) => s.id === "ai");
    expect(ai?.feature).toBe("ai_prompt");
    expect(STARTER_POLICIES.find((s) => s.id === "usb")?.feature).toBe(
      undefined,
    );
  });

  it("are not created when the plan does not include their feature", () => {
    const starterPlan = (f: string) => f !== "ai_prompt";
    expect(
      startersToCreate(["pii-web", "ai"], [], starterPlan).map((s) => s.id),
    ).toEqual(["pii-web"]);
    expect(startersToCreate(["ai"], []).map((s) => s.id)).toEqual(["ai"]);
  });
});
