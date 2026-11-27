// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

/*
 * The Members page after the restyle: the same calls, gates, inline
 * confirmations and messages as before, and a summary band whose numbers
 * are the table's own tab counts.
 */

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      members: vi.fn(),
      invitations: vi.fn(),
      oidcConfig: vi.fn(),
      apiKeys: vi.fn(),
      createInvitations: vi.fn(),
      changeRole: vi.fn(),
      suspendUser: vi.fn(),
      revokeUserSessions: vi.fn(),
    },
  };
});

import { api } from "../lib/api";
import { Members } from "./Members";

type Mock = ReturnType<typeof vi.fn>;
const m = api as unknown as {
  members: Mock;
  invitations: Mock;
  oidcConfig: Mock;
  apiKeys: Mock;
  createInvitations: Mock;
  changeRole: Mock;
  suspendUser: Mock;
  revokeUserSessions: Mock;
};

// Radix measures an open tooltip; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const session = (role: string) => ({
  user_id: "u-owner",
  tenant_id: "t",
  email: "owner@acme.in",
  role,
  may_view_evidence: true,
});

const members = [
  {
    id: "u-owner",
    email: "owner@acme.in",
    display_name: "Owner One",
    role: "owner",
    may_view_evidence: true,
    disabled: false,
    auth: "sso",
    last_seen_at: new Date().toISOString(),
  },
  {
    id: "u-owner2",
    email: "second@acme.in",
    role: "owner",
    may_view_evidence: false,
    disabled: false,
    auth: "email_code",
  },
  {
    id: "u-ana",
    email: "ana@acme.in",
    role: "analyst",
    may_view_evidence: false,
    disabled: false,
    auth: "email_code",
  },
  {
    id: "u-sus",
    email: "gone@acme.in",
    role: "auditor",
    may_view_evidence: false,
    disabled: true,
    auth: "email_code",
  },
];

const invitations = [
  {
    id: "inv-1",
    email: "new@acme.in",
    role: "auditor",
    invited_by_email: "owner@acme.in",
    created_at: "2026-11-20T10:00:00Z",
    expires_at: "2026-11-27T10:00:00Z",
    expired: false,
  },
];

const view = (role = "owner") =>
  render(
    <MemoryRouter>
      <Members session={session(role)} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

beforeEach(() => {
  m.members.mockResolvedValue(members);
  m.invitations.mockResolvedValue(invitations);
  m.oidcConfig.mockResolvedValue({
    issuer: "",
    allowed_domains: [],
    provision_users: false,
    default_role: "analyst",
  });
  m.apiKeys.mockResolvedValue({ keys: [], scopes: [] });
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("the Members page", () => {
  it("lists members and invitations, more than one owner, and no passwords", async () => {
    view();
    expect(await screen.findByText("Owner One")).toBeTruthy();
    expect(screen.getByText("second@acme.in")).toBeTruthy();
    expect(screen.getByText("new@acme.in")).toBeTruthy();
    // Two owners: the server allows it and the page shows both.
    const selects = screen.getAllByLabelText("Role") as HTMLSelectElement[];
    expect(selects.filter((s) => s.value === "owner")).toHaveLength(2);
    expect(screen.getByText("SSO")).toBeTruthy();
    expect(screen.getAllByText("Email code").length).toBeGreaterThan(0);
    expect(screen.queryByText(/password/i)).toBeNull();
    // The built-in role names, as the console has always shown them.
    expect(within(selects[2]!).getByRole("option", { name: "Analyst" })).toBeTruthy();
    expect(within(selects[2]!).getByRole("option", { name: "Auditor" })).toBeTruthy();
    expect(within(selects[2]!).getByRole("option", { name: "Admin" })).toBeTruthy();
  });

  it("counts the band from the same rows as the tabs", async () => {
    view();
    await screen.findByText("Owner One");
    const band = screen.getByRole("group", { name: "Page summary" });
    // 3 active members (owner, second owner, analyst), 2 owners/admins,
    // 1 invitation, 1 suspended.
    await waitFor(() => {
      expect(within(band).getByLabelText("active members").textContent).toBe("3");
      expect(within(band).getByLabelText("owners and admins").textContent).toBe("2");
      expect(within(band).getByLabelText("invitations").textContent).toBe("1");
      expect(within(band).getByLabelText("suspended").textContent).toBe("1");
    });
  });

  it("gives an analyst the list without admin reads or controls", async () => {
    view("analyst");
    await screen.findByText("Owner One");
    expect(screen.getByText("Only an administrator can change this.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Invite people/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /Actions for/ })).toBeNull();
    expect(m.invitations).not.toHaveBeenCalled();
    expect(m.oidcConfig).not.toHaveBeenCalled();
    expect(m.apiKeys).not.toHaveBeenCalled();
    const band = screen.getByRole("group", { name: "Page summary" });
    expect(within(band).queryByLabelText("invitations")).toBeNull();
  });

  it("sends invitations from the invite form", async () => {
    m.createInvitations.mockResolvedValue({
      invitations: [{ id: "x" }, { id: "y" }],
      skipped: [],
      mail: "sent",
    });
    view();
    await screen.findByText("Owner One");
    fireEvent.click(screen.getByRole("button", { name: /Invite people/ }));
    const box = screen.getByPlaceholderText(/name@acme\.in/);
    fireEvent.change(box, { target: { value: "a@acme.in, b@acme.in" } });
    fireEvent.submit(box.closest("form")!);
    await waitFor(() =>
      expect(m.createInvitations).toHaveBeenCalledWith(
        ["a@acme.in", "b@acme.in"],
        "analyst",
      ),
    );
    expect(
      await screen.findByText(/Sent 2 invites as Analyst\. They expire in 7 days\./),
    ).toBeTruthy();
  });

  it("asks for a reason inline before suspending", async () => {
    m.suspendUser.mockResolvedValue({ sessions_ended: 2 });
    view();
    await screen.findByText("Owner One");
    fireEvent.click(screen.getByRole("button", { name: "Actions for ana@acme.in" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "Suspend…" }));
    expect(screen.getByText("Suspend ana@acme.in?")).toBeTruthy();
    const confirm = screen.getByRole("button", { name: "Suspend" });
    expect((confirm as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Reason"), {
      target: { value: "left the team" },
    });
    fireEvent.click(confirm);
    await waitFor(() =>
      expect(m.suspendUser).toHaveBeenCalledWith("u-ana", "left the team"),
    );
    expect(
      await screen.findByText(
        "Suspended ana@acme.in; 2 sessions ended. Written to the audit log.",
      ),
    ).toBeTruthy();
  });

  it("ends a member's sessions from the row menu", async () => {
    m.revokeUserSessions.mockResolvedValue({ sessions_ended: 1 });
    view();
    await screen.findByText("Owner One");
    fireEvent.click(screen.getByRole("button", { name: "Actions for ana@acme.in" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "End all sessions" }));
    expect(
      await screen.findByText(
        "Ended 1 session for ana@acme.in. Written to the audit log.",
      ),
    ).toBeTruthy();
  });

  it("shows the server's message when the list fails to load", async () => {
    m.members.mockRejectedValue(new Error("database is down"));
    view();
    expect(await screen.findByText("Couldn't load members")).toBeTruthy();
    expect(screen.getByText("database is down")).toBeTruthy();
  });
});
