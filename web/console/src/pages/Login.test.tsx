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
    },
  };
});

import { api } from "../lib/api";
import { Login } from "./Login";

const mocked = api as unknown as {
  authMethods: ReturnType<typeof vi.fn>;
  requestOTP: ReturnType<typeof vi.fn>;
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
  });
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

    fireEvent.change(await screen.findByLabelText("Organisation"), {
      target: { value: "acme-india" },
    });
    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: "meera.admin@acme.in" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Email me a code/ }));
    const codeField = await screen.findByLabelText("6-digit code");
    const codeForm = codeField.closest("form");
    expect(mocked.requestOTP).toHaveBeenCalledTimes(1);

    fireEvent.click(
      screen.getByRole("button", { name: "Use a different address" }),
    );

    await waitFor(() => expect(screen.getByLabelText("Email")).toBeTruthy());
    expect(screen.queryByLabelText("6-digit code")).toBeNull();
    expect(mocked.requestOTP).toHaveBeenCalledTimes(1);
    // The test environment batches the re-render until after the click has
    // finished, so the resubmission itself cannot happen here. What made it
    // possible can be seen, though: the address form must be a new element,
    // not the code form with its buttons retyped under the pointer.
    expect(screen.getByLabelText("Email").closest("form")).not.toBe(codeForm);
    expect(codeForm?.isConnected).toBe(false);
  });
  // The server answers the same whether or not a code went out, so the page
  // must not claim one was sent. It names the workspace the code was asked
  // for, and says to check it first: a code requested under a workspace the
  // address does not belong to never arrives, and the old message only
  // pointed at the spam folder.
  it("names the organisation and says to check it when no code arrives", async () => {
    render(
      <MemoryRouter>
        <Login onSignedIn={() => {}} />
      </MemoryRouter>,
    );

    fireEvent.change(await screen.findByLabelText("Organisation"), {
      target: { value: "  QA Operator Demo " },
    });
    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: "aadesh@dataspacesecurity.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Email me a code/ }));
    await screen.findByLabelText("6-digit code");

    expect(mocked.requestOTP).toHaveBeenCalledWith(
      "QA Operator Demo",
      "aadesh@dataspacesecurity.com",
    );
    const note = screen.getByText(/a sign-in code is on its way/);
    expect(note.textContent).toContain(
      "If aadesh@dataspacesecurity.com has an account in QA Operator Demo",
    );
    expect(note.textContent).toMatch(
      /Check that the organisation is your workspace/,
    );
    expect(note.textContent).not.toMatch(/a sign-in code was sent/);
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
    expect(
      await screen.findByRole("button", { name: /Sign in with a passkey/ }),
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
    mocked.authMethods.mockResolvedValue({ oidc: true, email_otp: true, dev_token: false });
    render(
      <MemoryRouter>
        <Login onSignedIn={() => {}} />
      </MemoryRouter>,
    );
    const link = await screen.findByRole("button", { name: "Trouble signing in?" });
    expect(link.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(link);
    expect(link.getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByText(/Check the workspace name/)).toBeTruthy();
    expect(screen.getByText(/Owner recovery and the recovery code/)).toBeTruthy();
    expect(screen.getByText(/resend it\s+from Members/)).toBeTruthy();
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
    await screen.findByRole("tablist", { name: "How to sign in" });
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

  it("marks the chosen method's tab selected and switches on click", async () => {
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
    const sso = await screen.findByRole("tab", { name: /Single sign-on/ });
    expect(sso.getAttribute("aria-selected")).toBe("true");
    fireEvent.click(screen.getByRole("tab", { name: /Email code/ }));
    expect(
      screen.getByRole("tab", { name: /Email code/ }).getAttribute("aria-selected"),
    ).toBe("true");
    expect(screen.getByLabelText("Email")).toBeTruthy();
    expect(screen.getByRole("tab", { name: /Access token/ })).toBeTruthy();
  });
});
