// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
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
      restoreOnboarding: vi.fn(),
      policies: vi.fn(),
      createEnrollmentToken: vi.fn(),
    },
  };
});

const { domainsKnown } = vi.hoisted(() => ({
  domainsKnown: {
    list: vi.fn(async () => [] as unknown[]),
    add: vi.fn(),
    verify: vi.fn(),
    remove: vi.fn(async () => undefined),
  },
}));
vi.mock("../lib/api-p3", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p3")>("../lib/api-p3");
  return { ...actual, domainsApi: domainsKnown };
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
        "verify_domain",
        "invite_team",
        "install_agent",
        "publish_bundle",
        "siem_or_ticketing",
        "alerts_routed",
        "first_event",
        "enforcement_mode",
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
  vi.mocked(api.tenant).mockResolvedValue({
    name: "Acme",
    slug: "acme",
  } as never);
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
    <MemoryRouter
      initialEntries={[step ? `/welcome?step=${step}` : "/welcome"]}
    >
      <Onboarding session={session} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );
}

describe("each step keeps its own heading and explanation", () => {
  it("install", async () => {
    vi.mocked(api.onboarding).mockResolvedValue(state({}));
    renderAt("devices");
    expect(
      await screen.findByRole("heading", {
        name: "Create an enrollment token",
      }),
    ).toBeTruthy();
    expect(screen.getByText(/A token is a bearer credential/)).toBeTruthy();
  });

  it("protect", async () => {
    vi.mocked(api.onboarding).mockResolvedValue(state({ install_agent: true }));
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
      await screen.findByText(/Nobody needs to share a login/),
    ).toBeTruthy();
    // The row names the step; the open panel's heading is for screen
    // readers only, so the title is seen once.
    const visible = screen
      .getAllByText("Invite your team")
      .filter((el) => !el.className.includes("sr-only"));
    expect(visible).toHaveLength(1);
  });
});

describe("the invite step's links", () => {
  it("opens sign-in settings at /settings/sign-in and the people under Members", async () => {
    vi.mocked(api.onboarding).mockResolvedValue(
      state({ install_agent: true, publish_bundle: true, first_event: true }),
    );
    renderAt("invite");
    await screen.findByText(/Nobody needs to share a login/);
    expect(
      screen
        .getByRole("link", { name: "Open sign-in settings" })
        .getAttribute("href"),
    ).toBe("/settings/sign-in");
    expect(
      screen.getByRole("link", { name: "Members" }).getAttribute("href"),
    ).toBe("/members");
  });
});

describe("when the progress cannot be read", () => {
  it("says why and still shows the steps, so a token can be minted", async () => {
    vi.mocked(api.onboarding).mockRejectedValue(
      new Error("onboarding store unavailable"),
    );
    renderAt("devices");
    expect(
      await screen.findByText(/onboarding store unavailable/),
    ).toBeTruthy();
    expect(
      screen.getByRole("heading", { name: "Create an enrollment token" }),
    ).toBeTruthy();
    expect(screen.getByRole("button", { name: "Create token" })).toBeTruthy();
    expect(
      screen.getByRole("button", { name: /Try again|Retry/ }),
    ).toBeTruthy();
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
    const tip = (
      await screen.findAllByText(/Hides the Get started checklist/)
    )[0]!;
    expect(tip.textContent).toContain("/welcome");
    expect(tip.textContent).not.toContain("reopen it from the checklist");
  });

  it("Switch on says Simulate, not Monitor", async () => {
    vi.mocked(api.onboarding).mockResolvedValue(state({ install_agent: true }));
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
  it("counts the six rows the checklist really has, and opens the domain row first", async () => {
    vi.mocked(api.onboarding).mockResolvedValue(state({ invite_team: true }));
    renderAt();
    await screen.findByTestId("domain-step");
    // The open step's title is seen once: on its row; the panel's heading is
    // for screen readers only.
    expect(
      screen
        .getAllByText("Verify your email domain")
        .filter((el) => !el.className.includes("sr-only")),
    ).toHaveLength(1);
    expect(screen.getByText(/^Six steps to protect/)).toBeTruthy();
    expect(document.querySelector(".ck-progress-n")?.textContent).toMatch(
      /^1\s*of\s*6 done$/,
    );
    expect(
      document
        .querySelector('[aria-label="Setup progress"]')
        ?.getAttribute("aria-valuemax"),
    ).toBe("6");
    expect(screen.getByText(/About 13 minutes left/)).toBeTruthy();
    expect(screen.getByText("Optional")).toBeTruthy();
    expect(
      screen.getByRole("link", { name: "Connect" }).getAttribute("href"),
    ).toBe("/siem");
    expect(
      screen.getByRole("link", { name: "Choose" }).getAttribute("href"),
    ).toBe("/notifications/settings");
  });

  it("calls checked-in devices checked in, not reporting", async () => {
    vi.mocked(api.onboarding).mockResolvedValue(state({ install_agent: true }));
    renderAt("devices");
    await screen.findAllByText("install_agent detail");
    const body = document.body.textContent ?? "";
    expect(body).toMatch(/has ever checked in/);
    expect(body).not.toMatch(/running and reporting/);
  });
});

describe("the install step's fleet disclosure follows the MSI on this server", () => {
  const origin = "https://one.example.com";
  const code = "dsone1.aHR0cHM6Ly9kbHAuYmFuay5leGFtcGxlOjg0NDN8eA";
  const minted = {
    id: "t1",
    token: "dsdlp_ent_ABC123",
    label: "Pilot laptops",
    max_uses: 5,
    expires_at: "2026-12-01T00:00:00Z",
    enrolment_code: code,
    installer_url: origin,
  };

  async function mintWithSums(sums: string[]) {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      text: async () => sums.join("\n"),
    });
    vi.stubGlobal("fetch", fetchMock);
    vi.mocked(api.authMethods).mockResolvedValue({
      agent_distribution_enabled: true,
    } as never);
    vi.mocked(api.onboarding).mockResolvedValue(state({}));
    vi.mocked(api.createEnrollmentToken).mockResolvedValue(minted as never);
    const view = renderAt("devices");
    const create = await screen.findByRole("button", { name: "Create token" });
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith("/downloads/agent/SHA256SUMS", {
        credentials: "omit",
      }),
    );
    await act(async () => {
      fireEvent.click(create);
    });
    await screen.findByText(/Copy this now/);
    return view;
  }

  it("offers the MSI command when SHA256SUMS lists the MSI", async () => {
    const { container } = await mintWithSums([
      "aa  dssone-agent-windows-amd64.exe",
      "dd  DataspaceOneAgent-x64.msi",
    ]);
    await waitFor(() =>
      expect(
        container.querySelector("details.agent-install-fleet")?.textContent,
      ).toContain("msiexec /i"),
    );
  });

  it("gives the windows.ps1 one-liner and the note when the MSI is not hosted", async () => {
    const { container } = await mintWithSums([
      "aa  dssone-agent-windows-amd64.exe",
      "cc  dssone-agent-linux-amd64",
    ]);
    const fleet = container.querySelector("details.agent-install-fleet");
    expect(fleet).not.toBeNull();
    expect(container.textContent).not.toContain("msiexec");
    expect(fleet!.querySelector("[role=note]")?.textContent).toContain(
      "This server doesn't host the Windows MSI",
    );
    expect(fleet!.textContent).toContain("$env:DSSONE_REQUIRE_SYSTEM='1'");
    expect(fleet!.textContent).toContain(`${origin}/install/windows.ps1`);
  });
});

describe("the domain step (I-1)", () => {
  it("removes a domain only after a dialog that names the impact, with the reason", async () => {
    vi.mocked(api.onboarding).mockResolvedValue(state({ verify_domain: true }));
    domainsKnown.list.mockResolvedValue([
      {
        id: "d-1",
        domain: "acme.in",
        verified_at: "2026-11-20T10:00:00Z",
        record_name: "_dss.acme.in",
        record_value: "dss-verify=abc",
      },
    ]);
    renderAt("domain");
    fireEvent.click(
      await screen.findByRole("button", { name: "Remove acme.in" }),
    );
    const dialog = await screen.findByRole("dialog", {
      name: "Remove acme.in?",
    });
    expect(dialog.textContent).toMatch(/stop counting as corporate/);
    expect(domainsKnown.remove).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText(/Reason/), {
      target: { value: "Divested" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Remove domain" }));
    await waitFor(() =>
      expect(domainsKnown.remove).toHaveBeenCalledWith("d-1", "Divested"),
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });
});

describe("the open step does not repeat its row (W3)", () => {
  it("keeps the domain step's heading for screen readers only", async () => {
    vi.mocked(api.onboarding).mockResolvedValue(state({}));
    renderAt("domain");
    const h = await screen.findByRole("heading", {
      name: "Verify your email domain",
    });
    expect(h.className).toContain("sr-only");
    expect(
      screen.getByText(/publish the TXT record shown at your DNS provider/),
    ).toBeTruthy();
  });
});

describe("after a skip (W4)", () => {
  it("says the checklist is hidden and offers it back instead of Skip for now", async () => {
    vi.mocked(api.onboarding).mockResolvedValue({
      ...state({}),
      dismissed: true,
      dismissed_at: "2026-11-29T04:43:00Z",
    });
    vi.mocked(api.restoreOnboarding).mockResolvedValue({ dismissed: false });
    renderAt();
    expect(
      (await screen.findByTestId("onboarding-hidden")).textContent,
    ).toMatch(/^Hidden from Overview since /);
    expect(screen.queryByRole("button", { name: "Skip for now" })).toBeNull();
    expect(document.body.textContent).toMatch(/You skipped the checklist/);
    expect(document.body.textContent).not.toMatch(
      /brings you back here until you skip it/,
    );

    vi.mocked(api.onboarding).mockResolvedValue(state({}));
    fireEvent.click(
      screen.getByRole("button", { name: "Show on Overview again" }),
    );
    await waitFor(() => expect(api.restoreOnboarding).toHaveBeenCalledTimes(1));
    expect(
      await screen.findByRole("button", { name: "Skip for now" }),
    ).toBeTruthy();
  });
});
