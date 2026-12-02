// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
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
  return { ...actual, api: { authMethods: vi.fn(), requestOTP: vi.fn() } };
});
vi.mock("../lib/api-p3", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p3")>("../lib/api-p3");
  return { ...actual, discoverMethods: vi.fn() };
});
vi.mock("../lib/googleSignIn", async () => {
  const actual = await vi.importActual<typeof import("../lib/googleSignIn")>(
    "../lib/googleSignIn",
  );
  return {
    ...actual,
    googleSignInApi: {
      available: vi.fn(),
      choices: vi.fn(),
      choose: vi.fn(),
      setting: vi.fn(),
      putSetting: vi.fn(),
    },
  };
});

import { api } from "../lib/api";
import {
  GOOGLE_SWITCH_TOOLTIP,
  googleSettingNote,
  googleSignInApi,
  googleStartURL,
  type GoogleSignInSetting,
} from "../lib/googleSignIn";
import { Login } from "../pages/Login";
import { GoogleSignInCard } from "./GoogleSignInCard";
import { TooltipProvider } from "@/components/ui/tooltip";

const g = vi.mocked(googleSignInApi);
const methods = vi.mocked(api.authMethods);

const renderLogin = () =>
  render(
    <MemoryRouter>
      <Login onSignedIn={() => {}} />
    </MemoryRouter>,
  );

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  window.history.replaceState({}, "", "/");
});

describe("the shared Continue with Google button", () => {
  beforeEach(() => {
    methods.mockResolvedValue({
      oidc: false,
      email_otp: true,
      dev_token: false,
    });
  });

  it("is shown when the platform feature is configured", async () => {
    g.available.mockResolvedValue(true);
    renderLogin();
    const button = await screen.findByTestId("google-shared-button");
    expect(button.textContent).toBe("Continue with Google");
    // The mock's Google mark: four coloured paths.
    expect(button.querySelectorAll("svg path")).toHaveLength(4);
    expect(button.querySelector('path[fill="#FFC107"]')).toBeTruthy();
    // Beside the email-first flow, not instead of it.
    expect(screen.getByLabelText("Work email")).toBeTruthy();
  });

  it("is not shown when it is not configured", async () => {
    g.available.mockResolvedValue(false);
    renderLogin();
    await screen.findByLabelText("Work email");
    await waitFor(() => expect(g.available).toHaveBeenCalled());
    expect(screen.queryByTestId("google-shared-button")).toBeNull();
    expect(screen.queryByText(/Continue with Google/)).toBeNull();
  });

  it("gives way to the workspace's own Google button, so there is one", async () => {
    g.available.mockResolvedValue(true);
    methods.mockResolvedValue({
      oidc: true,
      oidc_provider: "google",
      email_otp: false,
      dev_token: false,
      tenant: "acme",
    });
    renderLogin();
    expect((await screen.findByTestId("idp-button")).textContent).toContain(
      "Continue with Google",
    );
    await waitFor(() => expect(g.available).toHaveBeenCalled());
    expect(screen.queryByTestId("google-shared-button")).toBeNull();
    expect(screen.getAllByText(/Continue with Google/)).toHaveLength(1);
  });

  it("sits beside a workspace's Microsoft button", async () => {
    g.available.mockResolvedValue(true);
    methods.mockResolvedValue({
      oidc: true,
      oidc_provider: "microsoft",
      email_otp: false,
      dev_token: false,
      tenant: "acme",
    });
    renderLogin();
    expect((await screen.findByTestId("idp-button")).textContent).toContain(
      "Continue with Microsoft",
    );
    expect(await screen.findByTestId("google-shared-button")).toBeTruthy();
  });

  it("leads with it on a deployment with no other sign-in method but the dev token", async () => {
    g.available.mockResolvedValue(true);
    methods.mockResolvedValue({
      oidc: false,
      email_otp: false,
      dev_token: true,
      tenant: "acme",
    });
    renderLogin();
    expect(await screen.findByTestId("google-shared-button")).toBeTruthy();
    expect(screen.queryByLabelText("Access token")).toBeNull();
  });

  it("starts the server's flow, coming back to the same page", () => {
    expect(googleStartURL("/incidents")).toBe(
      "/api/v1/auth/google/start?redirect_to=%2Fincidents",
    );
  });
});

describe("the workspace chooser", () => {
  it("lists only what the server offers and signs in to the pick", async () => {
    window.history.replaceState({}, "", "/?google_choose=1");
    methods.mockResolvedValue({
      oidc: false,
      email_otp: true,
      dev_token: false,
    });
    g.available.mockResolvedValue(true);
    g.choices.mockResolvedValue({
      email: "both@shared.example",
      workspaces: [
        { slug: "alpha-bank", name: "Alpha Bank" },
        { slug: "beta-nbfc", name: "Beta NBFC" },
      ],
    });
    g.choose.mockRejectedValue(
      new Error("Sign in with Google isn't available for this Google account."),
    );
    renderLogin();
    expect(
      await screen.findByText(
        /both@shared.example is a member of more than one workspace/,
      ),
    ).toBeTruthy();
    // The query is cleared so a reload is an ordinary sign-in page.
    expect(window.location.search).toBe("");
    fireEvent.click(screen.getByRole("button", { name: /Beta NBFC/ }));
    await waitFor(() => expect(g.choose).toHaveBeenCalledWith("beta-nbfc"));
    expect(
      await screen.findByText(/isn't available for this Google account/),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Back to sign-in" }));
    expect(await screen.findByLabelText("Work email")).toBeTruthy();
  });
});

const setting = (s: Partial<GoogleSignInSetting>): GoogleSignInSetting => ({
  allowed: false,
  configured: true,
  sso_required: false,
  effective: false,
  ...s,
});

describe("the Allow Sign in with Google switch", () => {
  const renderCard = () =>
    render(
      <TooltipProvider>
        <GoogleSignInCard onUnauthenticated={() => {}} />
      </TooltipProvider>,
    );

  it("saves the switch", async () => {
    g.setting.mockResolvedValue(setting({}));
    g.putSetting.mockResolvedValue(setting({ allowed: true, effective: true }));
    renderCard();
    const sw = await screen.findByRole("switch", {
      name: "Allow Sign in with Google",
    });
    expect((sw as HTMLInputElement).checked).toBe(false);
    expect((sw as HTMLInputElement).disabled).toBe(false);
    g.setting.mockResolvedValue(setting({ allowed: true, effective: true }));
    fireEvent.click(sw);
    await waitFor(() => expect(g.putSetting).toHaveBeenCalledWith(true));
    expect(await screen.findByTestId("google-effective")).toBeTruthy();
  });

  it("says when the platform feature is not configured, and cannot be turned on", async () => {
    g.setting.mockResolvedValue(setting({ configured: false }));
    renderCard();
    const sw = await screen.findByRole("switch", {
      name: "Allow Sign in with Google",
    });
    expect((sw as HTMLInputElement).disabled).toBe(true);
    expect(screen.getByText(/isn't set up on this deployment/)).toBeTruthy();
  });

  it("can still be turned off after the platform feature is removed", async () => {
    g.setting.mockResolvedValue(setting({ configured: false, allowed: true }));
    renderCard();
    const sw = await screen.findByRole("switch", {
      name: "Allow Sign in with Google",
    });
    expect((sw as HTMLInputElement).disabled).toBe(false);
    expect(
      screen.getByText(
        /has no effect until the platform operator configures it/,
      ),
    ).toBeTruthy();
  });
});

describe("the truthful notes", () => {
  it("names each reason the switch does or does not let anyone in", () => {
    expect(
      googleSettingNote(setting({ allowed: true, effective: true })),
    ).toBeUndefined();
    expect(googleSettingNote(setting({}))).toBeUndefined();
    expect(googleSettingNote(setting({ configured: false }))).toMatch(
      /can't be turned on/,
    );
    expect(
      googleSettingNote(
        setting({
          allowed: true,
          sso_required: true,
          own_provider: "microsoft",
        }),
      ),
    ).toMatch(
      /requires its own single sign-on, so the shared Google button is refused/,
    );
    expect(
      googleSettingNote(setting({ allowed: true, sso_required: true })),
    ).toMatch(/refused/);
    expect(
      googleSettingNote(
        setting({
          allowed: true,
          sso_required: true,
          own_provider: "google",
          effective: true,
        }),
      ),
    ).toMatch(/own OIDC provider is Google, so the shared button is allowed/);
  });

  it("has a one-sentence tooltip that promises nothing more", () => {
    expect(GOOGLE_SWITCH_TOOLTIP.split(". ")).toHaveLength(1);
    expect(GOOGLE_SWITCH_TOOLTIP).toMatch(
      /never creates accounts or changes roles/,
    );
  });
});
