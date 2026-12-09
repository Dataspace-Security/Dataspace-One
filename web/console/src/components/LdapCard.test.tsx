// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";

/*
 * Settings › Sign-in › Directory sign-in (PRD 16), and the sign-in page's
 * directory form: clear text is refused before it is sent, the group
 * mapping is written as "group = role" lines, the owner edits and an
 * administrator reads, and a sign-in posts the workspace, username and
 * password.
 */

vi.mock("../lib/platformGaps", async (importOriginal) => {
  const real = await importOriginal<typeof import("../lib/platformGaps")>();
  return {
    ...real,
    platformApi: {
      ldapConfig: vi.fn(),
      saveLdapConfig: vi.fn(),
      testLdap: vi.fn(),
      removeLdapConfig: vi.fn(),
      ldapLogin: vi.fn(),
    },
  };
});

import { platformApi, ldapTransportProblem } from "../lib/platformGaps";
import { LdapCard, parseGroupRoles } from "./LdapCard";
import { LdapSignIn } from "./LdapSignIn";

const m = vi.mocked(platformApi);

const saved = {
  configured: true,
  enabled: true,
  url: "ldaps://dc1.corp.example:636",
  start_tls: false,
  ca_pem: "",
  bind_dn: "CN=svc,DC=corp,DC=example",
  has_password: true,
  base_dn: "DC=corp,DC=example",
  login_attributes: ["upn", "sam"] as ("upn" | "sam" | "mail")[],
  group_roles: { "DLP Analysts": "analyst" as const },
  default_role: "auditor" as const,
  provision_users: false,
  department_attribute: "department",
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("parseGroupRoles", () => {
  it("reads group = role lines and refuses owner or junk", () => {
    expect(
      parseGroupRoles("DLP Analysts = analyst\n\nCN=Leads,DC=corp = Admin")
        .roles,
    ).toEqual({
      "DLP Analysts": "analyst",
      "CN=Leads,DC=corp": "admin",
    });
    expect(parseGroupRoles("Owners = owner").problem).toMatch(
      /admin, analyst or auditor/,
    );
    expect(parseGroupRoles("no equals sign").problem).toMatch(/group = role/);
  });

  it("knows the transport rule", () => {
    expect(ldapTransportProblem("ldap://dc:389", false)).toMatch(/StartTLS/);
    expect(ldapTransportProblem("ldap://dc:389", true)).toBe("");
    expect(ldapTransportProblem("ldaps://dc:636", false)).toBe("");
  });
});

describe("Directory sign-in card", () => {
  it("lets the owner save a mapping and never shows the stored password", async () => {
    m.ldapConfig.mockResolvedValue(saved);
    m.saveLdapConfig.mockResolvedValue({
      ...saved,
      group_roles: { "DLP Analysts": "analyst", Leads: "admin" },
    });
    render(<LdapCard canEdit />);

    const pw = (await screen.findByLabelText(
      "Service account password",
    )) as HTMLInputElement;
    expect(pw.value).toBe("");
    expect(pw.placeholder).toMatch(/Saved/);
    fireEvent.change(screen.getByLabelText("Group to role"), {
      target: { value: "DLP Analysts = analyst\nLeads = admin" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText("Saved.");
    expect(m.saveLdapConfig).toHaveBeenCalledWith(
      expect.objectContaining({
        url: "ldaps://dc1.corp.example:636",
        bind_password: "",
        group_roles: { "DLP Analysts": "analyst", Leads: "admin" },
      }),
    );
  });

  it("refuses ldap:// without StartTLS before anything is sent", async () => {
    m.ldapConfig.mockResolvedValue(saved);
    render(<LdapCard canEdit />);
    fireEvent.change(await screen.findByLabelText("Directory address"), {
      target: { value: "ldap://dc1.corp.example:389" },
    });
    expect(screen.getByRole("alert").textContent).toMatch(/StartTLS/);
    expect(
      (screen.getByRole("button", { name: "Save" }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
  });

  it("is read-only to an administrator", async () => {
    m.ldapConfig.mockResolvedValue(saved);
    render(<LdapCard canEdit={false} />);
    expect(
      ((await screen.findByLabelText("Directory address")) as HTMLInputElement)
        .disabled,
    ).toBe(true);
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    expect(screen.getByText(/Only the workspace owner/)).toBeTruthy();
  });
});

describe("Directory sign-in form", () => {
  it("posts the workspace, username and password and hands on the session", async () => {
    const session = {
      user_id: "u",
      tenant_id: "t",
      email: "a@corp.example",
      role: "analyst",
      may_view_evidence: false,
    };
    m.ldapLogin.mockResolvedValue(session);
    const signedIn = vi.fn();
    render(
      <LdapSignIn
        organisation="alpha"
        knownTenant
        setOrganisation={vi.fn()}
        onSignedIn={signedIn}
        setError={vi.fn()}
      />,
    );
    fireEvent.change(screen.getByLabelText("Directory username"), {
      target: { value: " CORP\\asha " },
    });
    fireEvent.change(screen.getByLabelText("Directory password"), {
      target: { value: "pw" },
    });
    fireEvent.click(
      screen.getByRole("button", {
        name: "Sign in with your directory account",
      }),
    );
    await vi.waitFor(() => expect(signedIn).toHaveBeenCalledWith(session));
    expect(m.ldapLogin).toHaveBeenCalledWith("alpha", "CORP\\asha", "pw");
  });

  it("says why it failed and clears the password", async () => {
    m.ldapLogin.mockRejectedValue(new Error("invalid username or password"));
    const setError = vi.fn();
    render(
      <LdapSignIn
        organisation="alpha"
        knownTenant
        setOrganisation={vi.fn()}
        onSignedIn={vi.fn()}
        setError={setError}
      />,
    );
    fireEvent.change(screen.getByLabelText("Directory username"), {
      target: { value: "asha" },
    });
    const pw = screen.getByLabelText("Directory password") as HTMLInputElement;
    fireEvent.change(pw, { target: { value: "wrong" } });
    fireEvent.click(
      screen.getByRole("button", {
        name: "Sign in with your directory account",
      }),
    );
    await vi.waitFor(() =>
      expect(setError).toHaveBeenCalledWith("invalid username or password"),
    );
    expect(pw.value).toBe("");
  });
});
