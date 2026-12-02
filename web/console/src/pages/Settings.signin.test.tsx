// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

// The sign-in forms are the owner's: the server refuses an admin's OIDC or
// SAML save or removal. These tests pin that the console agrees -- an admin
// sees what is configured and who can change it, and no form to fill in.

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      oidcConfig: vi.fn(async () => ({
        issuer: "https://login.example.com",
        client_id: "c",
        secret_set: true,
        allowed_domains: [],
        provision_users: false,
        default_role: "analyst",
        provider: "generic",
      })),
      tenant: vi.fn(async () => ({ id: "t-1", name: "Alpha", slug: "alpha" })),
      users: vi.fn(async () => []),
      sessions: vi.fn(async () => []),
      serviceAccounts: vi.fn(async () => []),
      deleteOIDCConfig: vi.fn(async () => ({ removed: true })),
      revokeOtherSessions: vi.fn(async () => ({
        revoked: true,
        sessions_ended: 2,
      })),
    },
  };
});
vi.mock("../lib/identity", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/identity")>("../lib/identity");
  return {
    ...actual,
    identityApi: { ...actual.identityApi, allSessions: vi.fn(async () => []) },
  };
});
// The neighbouring cards fetch their own data; they are not what is tested.
vi.mock("../components/SamlCard", () => ({
  SamlCard: () => <div>SAML card</div>,
}));
vi.mock("../components/TwoStep", () => ({ TwoStepCard: () => null }));
vi.mock("../components/SupportAccess", () => ({
  SupportAccessCard: () => null,
}));
vi.mock("../components/PlanNotice", () => ({ PlanNotice: () => null }));

import { TooltipProvider } from "@/components/ui/tooltip";
import { Settings } from "./Settings";
import { api } from "../lib/api";

function renderAs(role: string) {
  const session = {
    user_id: "u-1",
    tenant_id: "t-1",
    email: `${role}@alpha.example`,
    role,
    may_view_evidence: false,
  };
  return render(
    <MemoryRouter>
      <TooltipProvider>
        {/* eslint-disable-next-line @typescript-eslint/no-explicit-any */}
        <Settings session={session as any} onUnauthenticated={() => {}} />
      </TooltipProvider>
    </MemoryRouter>,
  );
}

afterEach(cleanup);

describe("sign-in settings are the owner's", () => {
  it("shows an admin what is configured, with no form and no Save", async () => {
    renderAs("admin");
    await waitFor(() =>
      expect(screen.getByText(/Single sign-on is configured/)).toBeTruthy(),
    );
    expect(
      screen.getByText("Only the workspace owner can change sign-in."),
    ).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    expect(screen.queryByLabelText("Issuer URL")).toBeNull();
    expect(screen.queryByText("SAML card")).toBeNull();
  });

  it("lets the owner remove single sign-on, after a confirm (Govern N2)", async () => {
    renderAs("owner");
    const remove = await screen.findByRole("button", {
      name: "Remove single sign-on",
    });
    fireEvent.click(remove);
    expect(vi.mocked(api.deleteOIDCConfig)).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Confirm remove" }));
    await waitFor(() =>
      expect(vi.mocked(api.deleteOIDCConfig)).toHaveBeenCalled(),
    );
    expect(await screen.findByText(/Single sign-on was removed/)).toBeTruthy();
  });

  it("gives the owner the forms and the Save button", async () => {
    renderAs("owner");
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Save" })).toBeTruthy(),
    );
    expect(screen.getByLabelText("Issuer URL")).toBeTruthy();
    expect(screen.getByText("SAML card")).toBeTruthy();
    expect(
      screen.queryByText("Only the workspace owner can change sign-in."),
    ).toBeNull();
  });
});

describe("the SSO provider presets", () => {
  const issuer = () => screen.getByLabelText("Issuer URL") as HTMLInputElement;

  it("generic OIDC clears the issuer the previous preset filled in", async () => {
    renderAs("owner");
    await waitFor(() =>
      expect(issuer().value).toBe("https://login.example.com"),
    );
    fireEvent.click(screen.getByRole("button", { name: /Google Workspace/ }));
    expect(issuer().value).toBe("https://accounts.google.com");
    fireEvent.click(
      screen.getByRole("button", { name: /Other \/ generic OIDC/ }),
    );
    expect(issuer().value).toBe("");
  });

  it("generic OIDC keeps an issuer the owner typed", async () => {
    renderAs("owner");
    await waitFor(() =>
      expect(issuer().value).toBe("https://login.example.com"),
    );
    fireEvent.click(screen.getByRole("button", { name: /Okta/ }));
    fireEvent.change(issuer(), { target: { value: "https://acme.okta.com" } });
    fireEvent.click(
      screen.getByRole("button", { name: /Other \/ generic OIDC/ }),
    );
    expect(issuer().value).toBe("https://acme.okta.com");
  });
});

describe("service accounts", () => {
  it("are pointed to on Developers, beside the API keys", async () => {
    renderAs("owner");
    const link = await screen.findByRole("link", {
      name: "Open service accounts →",
    });
    expect(link.getAttribute("href")).toBe("/developers#service-accounts");
    expect(screen.queryByLabelText("Identifier")).toBeNull();
  });
});

describe("your own sessions", () => {
  it("signs out all other sessions after a confirm and keeps this one", async () => {
    const mine = (id: string, current: boolean) => ({
      id,
      current,
      created_at: "2026-11-29T05:00:00Z",
      expires_at: "2026-11-30T05:00:00Z",
      last_seen_at: "2026-11-29T05:00:00Z",
      user_agent: "",
      ip: "",
    });
    vi.mocked(api.sessions).mockResolvedValueOnce([
      mine("s1", true),
      mine("s2", false),
      mine("s3", false),
    ] as never);
    renderAs("analyst");
    const btn = await screen.findByRole("button", {
      name: "Sign out all other sessions",
    });
    fireEvent.click(btn);
    expect(vi.mocked(api.revokeOtherSessions)).not.toHaveBeenCalled();
    fireEvent.click(
      screen.getByRole("button", { name: "Sign out 2 sessions" }),
    );
    await waitFor(() =>
      expect(vi.mocked(api.revokeOtherSessions)).toHaveBeenCalledTimes(1),
    );
    expect(
      await screen.findByText(
        /Signed out 2 other sessions\. This one stays signed in/,
      ),
    ).toBeTruthy();
  });
});
