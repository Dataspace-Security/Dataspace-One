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
  return {
    ...actual,
    api: {
      authMethods: vi.fn(),
      requestOTP: vi.fn(),
      verifyOTP: vi.fn(),
    },
  };
});

vi.mock("../lib/api-p3", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p3")>("../lib/api-p3");
  return { ...actual, discoverMethods: vi.fn() };
});

import { api } from "../lib/api";
import { discoverMethods } from "../lib/api-p3";
import { Login } from "./Login";

const mocked = api as unknown as {
  authMethods: ReturnType<typeof vi.fn>;
  requestOTP: ReturnType<typeof vi.fn>;
  verifyOTP: ReturnType<typeof vi.fn>;
};

describe("the email-code tab", () => {
  beforeEach(() => {
    mocked.authMethods.mockResolvedValue({
      oidc: false,
      email_otp: true,
      dev_token: false,
      signup: false,
    });
    mocked.requestOTP.mockResolvedValue({ sent: true });
    mocked.verifyOTP.mockResolvedValue({
      email: "aadesh@dataspacesecurity.com",
    });
    // No workspace verified the address's domain: the person's own account
    // decides, by email.
    vi.mocked(discoverMethods).mockImplementation(async (email: string) => ({
      oidc: false,
      email_otp: true,
      dev_token: false,
      domain: email.split("@")[1],
    }));
  });

  // An address whose domain no workspace owns: the page sends a code for the
  // person's own workspace without asking which it is.
  const emailFirst = async (email: string) => {
    fireEvent.change(await screen.findByLabelText("Work email"), {
      target: { value: email },
    });
    fireEvent.click(screen.getByRole("button", { name: /Continue/ }));
  };
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  // Regression: the code step and the address step were two <form>s in the
  // same place, so React reused the DOM. The "Use a different address"
  // button (type=button) became the "Email me a code" button (type=submit)
  // in the middle of its own click, the browser then submitted the form, and
  // a second code was mailed to the address the person was trying to leave --
  // on every click, with no way back to the address field.
  it("goes back to the address without mailing another code", async () => {
    render(
      <MemoryRouter>
        <Login onSignedIn={() => {}} />
      </MemoryRouter>,
    );

    await emailFirst("meera.admin@acme.in");
    const codeField = await screen.findByLabelText("6-digit code");
    const codeForm = codeField.closest("form");
    expect(mocked.requestOTP).toHaveBeenCalledTimes(1);

    fireEvent.click(
      screen.getByRole("button", { name: "Use a different email" }),
    );

    await waitFor(() =>
      expect(screen.getByLabelText("Work email")).toBeTruthy(),
    );
    expect(screen.queryByLabelText("6-digit code")).toBeNull();
    expect(mocked.requestOTP).toHaveBeenCalledTimes(1);
    // The test environment batches the re-render until after the click has
    // finished, so the resubmission itself cannot happen here. What made it
    // possible can be seen, though: the address form must be a new element,
    // not the code form with its buttons retyped under the pointer.
    expect(screen.getByLabelText("Work email").closest("form")).not.toBe(
      codeForm,
    );
    expect(codeForm?.isConnected).toBe(false);
  });
  // No workspace owns the domain: the page goes straight to the code, never
  // asks which workspace, and never claims a code was sent (the server
  // answers the same for every address). The code is checked without a
  // workspace name; the server finds it.
  it("sends a code for the person's own workspace without asking which", async () => {
    const onSignedIn = vi.fn();
    render(
      <MemoryRouter>
        <Login onSignedIn={onSignedIn} />
      </MemoryRouter>,
    );

    await emailFirst("aadesh@dataspacesecurity.com");
    const codeField = await screen.findByLabelText("6-digit code");

    expect(mocked.requestOTP).toHaveBeenCalledWith(
      "",
      "aadesh@dataspacesecurity.com",
    );
    expect(screen.queryByLabelText("Organisation")).toBeNull();
    const note = screen.getByText(/a sign-in code is on its way/);
    expect(note.textContent).toContain(
      "If aadesh@dataspacesecurity.com has a DSS ONE account",
    );
    expect(note.textContent).not.toMatch(/a sign-in code was sent/);

    fireEvent.change(codeField, { target: { value: "123456" } });
    fireEvent.submit(codeField.closest("form")!);
    await waitFor(() =>
      expect(mocked.verifyOTP).toHaveBeenCalledWith(
        "",
        "aadesh@dataspacesecurity.com",
        "123456",
      ),
    );
  });
});

describe("SAML and passkey sign-in", () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
    vi.unstubAllGlobals();
  });

  // A workspace on SAML alone still gets the single sign-on tab, with the
  // SAML button in place of the OIDC one rather than "not configured".
  it("offers SAML where OIDC is not configured", async () => {
    mocked.authMethods.mockResolvedValue({
      oidc: false,
      saml: true,
      email_otp: true,
      dev_token: false,
      tenant: "acme-india",
    });
    render(
      <MemoryRouter>
        <Login onSignedIn={() => {}} />
      </MemoryRouter>,
    );
    expect(
      await screen.findByRole("button", { name: /Continue with SAML SSO/ }),
    ).toBeTruthy();
    expect(screen.queryByText(/not configured/)).toBeNull();
    expect(
      screen.queryByRole("button", { name: /Continue with single sign-on/ }),
    ).toBeNull();
  });

  it("offers a passkey only when the server and the browser both can", async () => {
    mocked.authMethods.mockResolvedValue({
      oidc: true,
      email_otp: false,
      dev_token: false,
      passkey: true,
      tenant: "acme-india",
    });
    const { unmount } = render(
      <MemoryRouter>
        <Login onSignedIn={() => {}} />
      </MemoryRouter>,
    );
    await screen.findByRole("button", { name: /Continue with/ });
    fireEvent.click(screen.getByRole("button", { name: "More options" }));
    // jsdom has no WebAuthn.
    expect(screen.queryByRole("button", { name: /passkey/ })).toBeNull();
    unmount();

    vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
    Object.defineProperty(navigator, "credentials", {
      value: {},
      configurable: true,
    });
    render(
      <MemoryRouter>
        <Login onSignedIn={() => {}} />
      </MemoryRouter>,
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "More options" }),
    );
    expect(
      screen.getByRole("button", { name: /Sign in with a passkey/ }),
    ).toBeTruthy();
  });
});

describe("the sign-in page's brand panel and tabs", () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  // The revamp's marketing panel dropped the three facts the page always
  // led with; they are product facts (fail-open agent, EDM detectors) and
  // stay.
  it("opens Trouble signing in? with true tips, the recovery one only where SSO is offered", async () => {
    mocked.authMethods.mockResolvedValue({
      oidc: true,
      email_otp: true,
      dev_token: false,
    });
    render(
      <MemoryRouter>
        <Login onSignedIn={() => {}} />
      </MemoryRouter>,
    );
    const link = await screen.findByRole("button", { name: "More options" });
    expect(link.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(link);
    expect(link.getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByText(/Check the workspace name/)).toBeTruthy();
    expect(screen.getByText(/and the recovery code/)).toBeTruthy();
    expect(screen.getByText(/resend it\s+from Members/)).toBeTruthy();
  });

  it("opens Owner recovery from the trouble panel in token mode too", async () => {
    mocked.authMethods.mockResolvedValue({
      oidc: true,
      email_otp: true,
      dev_token: true,
    });
    render(
      <MemoryRouter>
        <Login onSignedIn={() => {}} />
      </MemoryRouter>,
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "More options" }),
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Use an access token" }),
    );
    const recovery = screen
      .getAllByRole("button", { name: "Owner recovery" })
      .find((b) => b.closest("#login-more"))!;
    fireEvent.click(recovery);
    expect(await screen.findByLabelText("Recovery code")).toBeTruthy();
  });

  it("keeps the channel, detector and fail-mode facts", async () => {
    mocked.authMethods.mockResolvedValue({
      oidc: true,
      email_otp: true,
      dev_token: false,
    });
    render(
      <MemoryRouter>
        <Login onSignedIn={() => {}} />
      </MemoryRouter>,
    );
    await screen.findByLabelText("Work email");
    for (const text of [
      "USB · Web · AI",
      "Aadhaar · PAN · EDM",
      "Indian identifier set + exact match",
      "Open by design",
      "the agent never strands a user",
    ]) {
      expect(screen.getByText(text)).toBeTruthy();
    }
  });

  it("leads with the work email, and offers the access token as a link in a dev build", async () => {
    mocked.authMethods.mockResolvedValue({
      oidc: true,
      email_otp: true,
      dev_token: true,
    });
    render(
      <MemoryRouter>
        <Login onSignedIn={() => {}} />
      </MemoryRouter>,
    );
    expect(await screen.findByLabelText("Work email")).toBeTruthy();
    // No workspace known yet, so no provider button. The token stays tucked away.
    expect(screen.queryByTestId("idp-button")).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Use an access token" }),
    ).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "More options" }));
    fireEvent.click(
      screen.getByRole("button", { name: "Use an access token" }),
    );
    expect(
      await screen.findByRole("button", {
        name: "Use your work email instead",
      }),
    ).toBeTruthy();
  });
});

describe("email-first discovery", () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it("shows the Microsoft button only once the domain is found to use Microsoft, and says so", async () => {
    mocked.authMethods.mockResolvedValue({
      oidc: false,
      email_otp: true,
      dev_token: false,
    });
    vi.mocked(discoverMethods).mockResolvedValue({
      oidc: true,
      oidc_provider: "microsoft",
      email_otp: true,
      dev_token: false,
      tenant: "acme-india",
      discovered: true,
      domain: "acme.in",
    });
    render(
      <MemoryRouter>
        <Login onSignedIn={() => {}} />
      </MemoryRouter>,
    );
    const email = await screen.findByLabelText("Work email");
    expect(screen.queryByTestId("idp-button")).toBeNull();
    fireEvent.change(email, { target: { value: "Samiran@ACME.in" } });
    fireEvent.blur(email);
    const hint = await screen.findByTestId("sso-hint");
    expect(hint.textContent).toBe(
      "acme.in uses Microsoft sign-in. Continue takes you there; email and a code also work while SSO isn't required.",
    );
    expect(vi.mocked(discoverMethods)).toHaveBeenCalledWith("samiran@acme.in");
    expect(screen.getByTestId("idp-button").textContent).toContain(
      "Continue with Microsoft",
    );
    expect(screen.queryByText(/Continue with Google/)).toBeNull();

    // A different address is asked about afresh: no workspace verified it.
    vi.mocked(discoverMethods).mockResolvedValue({
      oidc: false,
      email_otp: true,
      dev_token: false,
      domain: "other.example",
    });
    fireEvent.change(email, { target: { value: "a@other.example" } });
    fireEvent.blur(email);
    expect(await screen.findByLabelText("Organisation")).toBeTruthy();
    expect(screen.queryByTestId("idp-button")).toBeNull();
    expect(screen.queryByTestId("sso-hint")).toBeNull();
  });

  it("shows the Google button for a known workspace on Google, and no button for a generic one", async () => {
    mocked.authMethods.mockResolvedValue({
      oidc: true,
      oidc_provider: "google",
      email_otp: false,
      dev_token: false,
      tenant: "acme-india",
    });
    const { unmount } = render(
      <MemoryRouter>
        <Login onSignedIn={() => {}} />
      </MemoryRouter>,
    );
    expect((await screen.findByTestId("idp-button")).textContent).toContain(
      "Continue with Google",
    );
    unmount();
    mocked.authMethods.mockResolvedValue({
      oidc: true,
      oidc_provider: "generic",
      email_otp: false,
      dev_token: false,
      tenant: "acme-india",
    });
    render(
      <MemoryRouter>
        <Login onSignedIn={() => {}} />
      </MemoryRouter>,
    );
    expect((await screen.findByTestId("idp-button")).textContent).toContain(
      "Continue with single sign-on",
    );
    expect(screen.queryByText(/Continue with (Google|Microsoft)/)).toBeNull();
  });

  it("links Privacy and Terms to the public site and Status to its page", async () => {
    mocked.authMethods.mockResolvedValue({
      oidc: false,
      email_otp: true,
      dev_token: false,
    });
    render(
      <MemoryRouter>
        <Login onSignedIn={() => {}} />
      </MemoryRouter>,
    );
    await screen.findByLabelText("Work email");
    expect(
      screen.getByRole("link", { name: "Privacy" }).getAttribute("href"),
    ).toBe("https://dataspacesecurity.com/privacy");
    expect(
      screen.getByRole("link", { name: "Terms" }).getAttribute("href"),
    ).toBe("https://dataspacesecurity.com/terms");
    expect(
      screen.getByRole("link", { name: "Status" }).getAttribute("href"),
    ).toBe("/status");
  });
});
