// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      onboarding: vi.fn(),
      authMethods: vi.fn(),
      tenant: vi.fn(),
      notice: vi.fn(),
      dismissOnboarding: vi.fn(),
      policies: vi.fn(),
    },
  };
});

import { api, type OnboardingState, type SessionInfo } from "../lib/api";
import { Onboarding } from "./Onboarding";

const session = { user_id: "u", email: "a@b.c", role: "owner" } as SessionInfo;

function state(done: Partial<Record<string, boolean>>): OnboardingState {
  return {
    complete: false,
    dismissed: false,
    mode: "monitor",
    steps: (
      [
        "install_agent",
        "publish_bundle",
        "first_event",
        "enforcement_mode",
        "invite_team",
        "siem_or_ticketing",
      ] as const
    ).map((id) => ({ id, done: !!done[id], detail: `${id} detail` })),
  };
}

beforeEach(() => {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
  vi.mocked(api.authMethods).mockResolvedValue({} as never);
  vi.mocked(api.tenant).mockResolvedValue({ name: "Acme", slug: "acme" } as never);
  vi.mocked(api.notice).mockResolvedValue(undefined as never);
  vi.mocked(api.policies).mockResolvedValue([]);
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

function renderAt(step?: string) {
  return render(
    <MemoryRouter initialEntries={[step ? `/welcome?step=${step}` : "/welcome"]}>
      <Onboarding session={session} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );
}

describe("each step keeps its own heading and explanation", () => {
  it("install", async () => {
    vi.mocked(api.onboarding).mockResolvedValue(state({}));
    renderAt();
    expect(
      await screen.findByRole("heading", { name: "Enrol your first device" }),
    ).toBeTruthy();
    expect(screen.getByText(/A token is a bearer credential/)).toBeTruthy();
  });

  it("protect", async () => {
    vi.mocked(api.onboarding).mockResolvedValue(
      state({ install_agent: true }),
    );
    renderAt("protect");
    expect(
      await screen.findByRole("heading", {
        name: "What do you want to protect?",
      }),
    ).toBeTruthy();
    expect(
      screen.getByText(/Each choice switches on a policy in Simulate/),
    ).toBeTruthy();
  });

  it("test event, and its arrived wording", async () => {
    vi.mocked(api.onboarding).mockResolvedValue(
      state({ install_agent: true, publish_bundle: true, first_event: true }),
    );
    renderAt("test");
    expect(
      await screen.findByRole("heading", { name: "Your test event arrived." }),
    ).toBeTruthy();
    expect(screen.getByText(/Made-up data that looks real/)).toBeTruthy();
  });

  it("invite", async () => {
    vi.mocked(api.onboarding).mockResolvedValue(
      state({ install_agent: true, publish_bundle: true, first_event: true }),
    );
    renderAt("invite");
    expect(
      await screen.findByRole("heading", { name: "Invite your team" }),
    ).toBeTruthy();
    expect(screen.getByText(/Nobody needs to share a login/)).toBeTruthy();
  });
});

describe("truthful tooltips", () => {
  it("Skip does not promise a way back from the checklist it hides", async () => {
    vi.mocked(api.onboarding).mockResolvedValue(state({}));
    renderAt();
    const skip = await screen.findByRole("button", { name: "Skip for now" });
    await act(async () => {
      fireEvent.focus(skip);
    });
    const tip = (await screen.findAllByText(/Hides the Get started checklist/))[0]!;
    expect(tip.textContent).toContain("/welcome");
    expect(tip.textContent).not.toContain("reopen it from the checklist");
  });

  it("Switch on says Simulate, not Monitor", async () => {
    vi.mocked(api.onboarding).mockResolvedValue(
      state({ install_agent: true }),
    );
    renderAt("protect");
    const button = await screen.findByRole("button", {
      name: /Switch on \d in Simulate/,
    });
    await act(async () => {
      fireEvent.focus(button);
    });
    const tip = (await screen.findAllByText(/packs' policies in Simulate/))[0]!;
    expect(tip.textContent).not.toContain("Monitor");
  });
});

describe("the header and the device step say only what is true", () => {
  it("counts the steps the checklist really has", async () => {
    vi.mocked(api.onboarding).mockResolvedValue(state({}));
    renderAt();
    await screen.findByRole("heading", { name: "Enrol your first device" });
    expect(screen.getByText(/^Four steps to protect/)).toBeTruthy();
    expect(document.querySelector(".ck-progress-n")?.textContent).toMatch(/^0\s*of\s*4 done$/);
  });

  it("calls checked-in devices checked in, not reporting", async () => {
    vi.mocked(api.onboarding).mockResolvedValue(state({ install_agent: true }));
    renderAt("devices");
    await screen.findByText("install_agent detail");
    const body = document.body.textContent ?? "";
    expect(body).toMatch(/has ever checked in/);
    expect(body).not.toMatch(/running and reporting/);
  });
});
