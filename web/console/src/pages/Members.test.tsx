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
import { Link, MemoryRouter, useLocation } from "react-router-dom";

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
      invitationsAndPending: vi.fn(),
      oidcConfig: vi.fn(),
      apiKeys: vi.fn(),
      createInvitations: vi.fn(),
      changeRole: vi.fn(),
      changeSettings: vi.fn(async () => ({
        settings: { "role.grant_admin": "two_person" },
        warnings: {},
      })),
      suspendUser: vi.fn(),
      revokeUserSessions: vi.fn(),
      revokeInvitation: vi.fn(),
    },
  };
});

vi.mock("../lib/identity", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/identity")>("../lib/identity");
  return {
    ...actual,
    identityApi: {
      ...actual.identityApi,
      securityIdentity: vi.fn(async () => ({ sso_required: false })),
    },
  };
});

import { api } from "../lib/api";
import { identityApi } from "../lib/identity";
import { Members, membersCsv } from "./Members";

type Mock = ReturnType<typeof vi.fn>;
const m = api as unknown as {
  members: Mock;
  invitationsAndPending: Mock;
  oidcConfig: Mock;
  apiKeys: Mock;
  createInvitations: Mock;
  changeRole: Mock;
  suspendUser: Mock;
  revokeUserSessions: Mock;
  revokeInvitation: Mock;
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

/** Opens a row's ⋯ menu (Radix opens on pointer down). */
const openMenu = (email: string) =>
  fireEvent.pointerDown(
    screen.getByRole("button", { name: `Actions for ${email}` }),
    { button: 0, ctrlKey: false },
  );

beforeEach(() => {
  m.members.mockResolvedValue(members);
  m.invitationsAndPending.mockResolvedValue({ invitations, pending: [] });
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
    // Two owners: the server allows it and the page shows both. The
    // signed-in owner cannot change their own role, so theirs is a fixed
    // pill; the other owner's is a select another owner may change.
    expect(screen.getByLabelText("Role: Owner")).toBeTruthy();
    const selects = screen.getAllByLabelText("Role");
    expect(selects.filter((s) => s.textContent?.includes("Owner"))).toHaveLength(
      1,
    );
    expect(screen.getByText("SSO")).toBeTruthy();
    expect(screen.getAllByText("Email code").length).toBeGreaterThan(0);
    expect(screen.queryByText(/password/i)).toBeNull();
    // The built-in role names, as the console has always shown them.
    const analyst = selects.find((s) => s.textContent?.includes("Analyst"))!;
    fireEvent.keyDown(analyst, { key: "ArrowDown" });
    expect(screen.getByRole("option", { name: "Analyst" })).toBeTruthy();
    expect(screen.getByRole("option", { name: "Auditor" })).toBeTruthy();
    expect(screen.getByRole("option", { name: "Admin" })).toBeTruthy();
    expect(screen.getByRole("option", { name: "Owner" })).toBeTruthy();
  });

  it("says SSO isn't required yet in the invite sheet, and On when it is", async () => {
    view();
    fireEvent.click(
      await screen.findByRole("button", { name: /Invite people/ }),
    );
    expect(await screen.findByText("SSO isn't required yet.")).toBeTruthy();
    cleanup();
    vi.mocked(identityApi.securityIdentity).mockResolvedValueOnce({
      sso_required: true,
    } as never);
    view();
    await screen.findByText("Owner One");
    const band = screen.getByRole("group", { name: "Page summary" });
    await waitFor(() =>
      expect(within(band).getByLabelText("SSO required").textContent).toBe(
        "On",
      ),
    );
  });

  it("counts the band from the rows it loaded, and says SSO is off", async () => {
    view();
    await screen.findByText("Owner One");
    const band = screen.getByRole("group", { name: "Page summary" });
    // 4 accounts, 3 of them active; 2 owners/admins; 1 invitation; no IdP.
    await waitFor(() => {
      expect(
        within(band).getByLabelText("members · 3 active").textContent,
      ).toBe("4");
      expect(
        within(band).getByLabelText("admins incl. owners").textContent,
      ).toBe("2");
      expect(within(band).getByLabelText("pending invite").textContent).toBe(
        "1",
      );
      expect(within(band).getByLabelText("SSO required").textContent).toBe(
        "Off",
      );
    });
  });

  it("opens on everyone but the suspended, as the old All tab did", async () => {
    view();
    await screen.findByText("Owner One");
    expect(screen.queryByText("gone@acme.in")).toBeNull();
    // Clearing the Status filter brings the suspended back.
    fireEvent.click(
      screen.getByRole("button", { name: "Clear Status filter" }),
    );
    expect(await screen.findByText("gone@acme.in")).toBeTruthy();
  });

  it("opens on the open invitations from Settings' Invitations tab, and back on Members", async () => {
    render(
      <MemoryRouter initialEntries={["/members?tab=invited"]}>
        <Link to="/members">Members tab</Link>
        <Members session={session("owner")} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(await screen.findByText("new@acme.in")).toBeTruthy();
    // Only the invitation: no member rows.
    expect(screen.queryByText("Owner One")).toBeNull();
    expect(screen.queryByText("ana@acme.in")).toBeNull();
    // The Members tab (same page, no query) opens on the usual rows again.
    fireEvent.click(screen.getByRole("link", { name: "Members tab" }));
    expect(await screen.findByText("Owner One")).toBeTruthy();
    expect(screen.getByText("new@acme.in")).toBeTruthy();
    expect(screen.queryByText("gone@acme.in")).toBeNull();
  });

  it("gives an analyst the list without admin reads or controls", async () => {
    view("analyst");
    await screen.findByText("Owner One");
    expect(
      screen.getByText("Only an administrator can change this."),
    ).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Invite people/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /Actions for/ })).toBeNull();
    expect(m.invitationsAndPending).not.toHaveBeenCalled();
    expect(m.oidcConfig).not.toHaveBeenCalled();
    expect(m.apiKeys).not.toHaveBeenCalled();
    const band = screen.getByRole("group", { name: "Page summary" });
    // Invitations are an admin read: the cell says so rather than "0".
    expect(within(band).getByLabelText("pending invites").textContent).toBe(
      "—",
    );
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
    const box = await screen.findByLabelText(/Email addresses/);
    fireEvent.change(box, { target: { value: "a@acme.in, b@acme.in" } });
    expect(screen.getByText("2 addresses")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Send 2 invites" }));
    await waitFor(() =>
      expect(m.createInvitations).toHaveBeenCalledWith(
        ["a@acme.in", "b@acme.in"],
        "analyst",
      ),
    );
    expect(
      await screen.findByText(
        /Sent 2 invites as Analyst\. They expire in 7 days\./,
      ),
    ).toBeTruthy();
  });

  it("without a mail relay, says nobody was emailed and the invite can't be accepted yet", async () => {
    m.createInvitations.mockResolvedValue({
      invitations: [{ id: "x" }],
      skipped: [],
      mail: "not configured",
    });
    view();
    await screen.findByText("Owner One");
    fireEvent.click(screen.getByRole("button", { name: /Invite people/ }));
    const box = await screen.findByLabelText(/Email addresses/);
    fireEvent.change(box, { target: { value: "a@acme.in" } });
    fireEvent.click(screen.getByRole("button", { name: "Send 1 invite" }));
    const note = await screen.findByText(/Created 1 invite as Analyst/);
    expect(note.textContent).toMatch(/no invite was emailed/);
    expect(note.textContent).toMatch(/can't accept it yet/);
    expect(note.textContent).not.toMatch(
      /Sent 1 invite|sign in with the code it sends/,
    );
  });

  it("sends nothing when the role picked is the one they already have", async () => {
    m.changeRole.mockResolvedValue({});
    view();
    await screen.findByText("Owner One");
    const row = screen.getAllByText("ana@acme.in")[0]!.closest("tr")!;
    fireEvent.change(within(row).getByLabelText("Role"), {
      target: { value: "analyst" },
    });
    expect(screen.queryByRole("alertdialog")).toBeNull();
    await new Promise((r) => setTimeout(r, 20));
    expect(m.changeRole).not.toHaveBeenCalled();
  });

  it("asks before a demotion, says what it takes away, and reports the change", async () => {
    m.changeRole.mockResolvedValue({});
    view();
    await screen.findByText("Owner One");
    const row = screen.getAllByText("ana@acme.in")[0]!.closest("tr")!;
    fireEvent.keyDown(within(row).getByLabelText("Role"), { key: "ArrowDown" });
    fireEvent.click(screen.getByRole("option", { name: "Employee" }));
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog.textContent).toMatch(/Change ana@acme\.in to Employee\?/);
    expect(dialog.textContent).toMatch(/lose every console page/);
    expect(m.changeRole).not.toHaveBeenCalled();
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Keep Analyst" }),
    );
    expect(m.changeRole).not.toHaveBeenCalled();

    fireEvent.keyDown(within(row).getByLabelText("Role"), { key: "ArrowDown" });
    fireEvent.click(screen.getByRole("option", { name: "Employee" }));
    fireEvent.click(
      within(await screen.findByRole("alertdialog")).getByRole("button", {
        name: "Change to Employee",
      }),
    );
    await waitFor(() =>
      expect(m.changeRole).toHaveBeenCalledWith("u-ana", "employee"),
    );
    expect(
      (await screen.findAllByText(/ana@acme\.in is now Employee/)).length,
    ).toBeGreaterThan(0);
  });

  it("asks before making someone an Admin, says it waits for another member, and shows the held change in amber (M-4)", async () => {
    m.changeRole.mockResolvedValue({
      approval_id: "a-1",
      status: "pending",
      action: "role.grant_admin",
    });
    view();
    await screen.findByText("Owner One");
    const row = screen.getAllByText("ana@acme.in")[0]!.closest("tr")!;
    fireEvent.keyDown(within(row).getByLabelText("Role"), { key: "ArrowDown" });
    fireEvent.click(screen.getByRole("option", { name: "Admin" }));
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog.textContent).toMatch(/Admins can change policies, members/);
    await waitFor(() =>
      expect(screen.getByRole("alertdialog").textContent).toMatch(
        /waits for another member of this workspace/,
      ),
    );
    expect(m.changeRole).not.toHaveBeenCalled();
    fireEvent.click(
      within(screen.getByRole("alertdialog")).getByRole("button", {
        name: "Ask for approval",
      }),
    );
    await waitFor(() =>
      expect(m.changeRole).toHaveBeenCalledWith("u-ana", "admin"),
    );
    const notes = await screen.findAllByText(
      /waits for another member of this workspace to approve it/,
    );
    // Amber, not the green success check.
    expect(
      notes.some((n) =>
        n.closest("[data-tone='warning'], .notice-warning, [class*='warning']"),
      ),
    ).toBe(true);
    expect(screen.queryByText(/is now Admin/)).toBeNull();
  });

  it("says the grant applies at once when the workspace switched the gate off", async () => {
    (
      api as unknown as { changeSettings: Mock }
    ).changeSettings.mockResolvedValueOnce({
      settings: { "role.grant_admin": "direct" },
      warnings: {},
    });
    m.changeRole.mockResolvedValue({});
    view();
    await screen.findByText("Owner One");
    const row = screen.getAllByText("ana@acme.in")[0]!.closest("tr")!;
    fireEvent.keyDown(within(row).getByLabelText("Role"), { key: "ArrowDown" });
    fireEvent.click(screen.getByRole("option", { name: "Admin" }));
    await waitFor(() =>
      expect(screen.getByRole("alertdialog").textContent).toMatch(
        /takes effect at their next request/,
      ),
    );
    fireEvent.click(
      within(screen.getByRole("alertdialog")).getByRole("button", {
        name: "Change to Admin",
      }),
    );
    await waitFor(() =>
      expect(m.changeRole).toHaveBeenCalledWith("u-ana", "admin"),
    );
    expect(screen.getByText(/Five built-in roles/)).toBeTruthy();
    expect(screen.queryByText(/Four built-in roles/)).toBeNull();
  });

  it("names the entries that are not addresses instead of dropping them", async () => {
    view();
    await screen.findByText("Owner One");
    fireEvent.click(screen.getByRole("button", { name: /Invite people/ }));
    const box = await screen.findByLabelText(/Email addresses/);
    fireEvent.change(box, { target: { value: "not-an-email, qa1@" } });
    expect(screen.getByRole("alert").textContent).toBe(
      "Not email addresses: not-an-email, qa1@. Fix or remove them to send.",
    );
    expect(box.getAttribute("aria-invalid")).toBe("true");

    fireEvent.change(box, { target: { value: "a@acme.in, qa1@" } });
    expect(screen.getByRole("alert").textContent).toMatch(
      /^Not an email address: qa1@\./,
    );
    expect(
      (
        screen.getByRole("button", {
          name: /Send 1 invite/,
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);

    fireEvent.change(box, { target: { value: "a@acme.in" } });
    expect(screen.queryByRole("alert")).toBeNull();
    expect(
      (
        screen.getByRole("button", {
          name: /Send 1 invite/,
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(false);
    expect(m.createInvitations).not.toHaveBeenCalled();
  });

  it("asks for a reason inline before suspending", async () => {
    m.suspendUser.mockResolvedValue({ sessions_ended: 2 });
    view();
    await screen.findByText("Owner One");
    openMenu("ana@acme.in");
    fireEvent.click(await screen.findByRole("menuitem", { name: "Suspend…" }));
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

  it("lists an Admin invitation held for approval, so it is not filed again", async () => {
    m.invitationsAndPending.mockResolvedValue({
      invitations,
      pending: [
        {
          approval_id: "a-9",
          emails: ["cto@acme.in"],
          role: "admin",
          expires_at: "2026-12-06T10:00:00Z",
        },
      ],
    });
    view();
    const held = await screen.findByRole("region", {
      name: "Invitations waiting for approval",
    });
    expect(held.textContent).toMatch(/1 invitation is waiting for approval/);
    expect(held.textContent).toMatch(
      /cto@acme\.in as Admin\. Nothing is sent until another member/,
    );
    expect(
      within(held)
        .getByRole("link", { name: "Change approvals" })
        .getAttribute("href"),
    ).toBe("/change-approvals");
  });

  it("reads the filter, the facets and the sort from the URL and keeps changes there", async () => {
    let search = "";
    function Where() {
      search = useLocation().search;
      return null;
    }
    render(
      <MemoryRouter
        initialEntries={["/members?q=ana&role=analyst&sort=-member"]}
      >
        <Members session={session("owner")} onUnauthenticated={() => {}} />
        <Where />
      </MemoryRouter>,
    );
    await screen.findAllByText("ana@acme.in");
    expect(screen.queryByText("Owner One")).toBeNull();
    expect(
      (
        screen.getByPlaceholderText(
          "Filter by name or email…",
        ) as HTMLInputElement
      ).value,
    ).toBe("ana");
    fireEvent.change(screen.getByPlaceholderText("Filter by name or email…"), {
      target: { value: "" },
    });
    await waitFor(() => expect(search).not.toContain("q="));
    expect(search).toContain("role=analyst");
    expect(search).toContain("sort=-member");
  });

  it("changes the role of the selected members in bulk after one confirm, leaving the ones it can't change", async () => {
    m.changeRole.mockResolvedValue({});
    view();
    await screen.findByText("Owner One");
    // Select every row: owners, Ana, the suspended auditor, the invitation.
    fireEvent.click(
      screen.getAllByRole("checkbox", {
        name: "Select all rows on this page",
      })[0]!,
    );
    const bar = await screen.findByRole("region", {
      name: "Bulk member actions",
    });
    fireEvent.keyDown(
      within(bar).getByLabelText("Change role of the selected members"),
      { key: "ArrowDown" },
    );
    fireEvent.click(screen.getByRole("option", { name: "Auditor" }));
    const confirm = await screen.findByRole("region", {
      name: "Confirm the bulk action",
    });
    // Ana alone: the owners are the owner's own row and another owner (an
    // owner can change those, so they count), the auditor is already one.
    expect(confirm.textContent).toMatch(
      /Change \d+ (person|people) to Auditor\?/,
    );
    expect(m.changeRole).not.toHaveBeenCalled();
    fireEvent.click(
      within(confirm).getByRole("button", { name: "Change to Auditor" }),
    );
    await waitFor(() =>
      expect(m.changeRole).toHaveBeenCalledWith("u-ana", "auditor"),
    );
    expect(m.changeRole).not.toHaveBeenCalledWith("u-sus", "auditor");
    expect(m.changeRole).not.toHaveBeenCalledWith("u-owner", "auditor");
    expect(
      (
        await screen.findAllByText(
          /Changed \d+ (person|people) to Auditor\. Written to the audit log\./,
        )
      ).length,
    ).toBeGreaterThan(0);
  });

  it("suspends the selected members in bulk with one reason", async () => {
    m.suspendUser.mockResolvedValue({ sessions_ended: 0 });
    view();
    await screen.findByText("Owner One");
    const anaRow = screen.getAllByText("ana@acme.in")[0]!.closest("tr")!;
    fireEvent.click(within(anaRow).getByRole("checkbox"));
    const bar = await screen.findByRole("region", {
      name: "Bulk member actions",
    });
    fireEvent.click(within(bar).getByRole("button", { name: "Suspend…" }));
    const confirm = await screen.findByRole("region", {
      name: "Confirm the bulk action",
    });
    expect(confirm.textContent).toMatch(/Suspend 1 person\?/);
    fireEvent.change(within(confirm).getByRole("textbox"), {
      target: { value: "left the company" },
    });
    fireEvent.click(within(confirm).getByRole("button", { name: "Suspend" }));
    await waitFor(() =>
      expect(m.suspendUser).toHaveBeenCalledWith("u-ana", "left the company"),
    );
    expect(m.suspendUser).toHaveBeenCalledTimes(1);
  });

  it("asks before revoking an invitation, and Keep it sends nothing", async () => {
    m.revokeInvitation.mockResolvedValue({ revoked: true });
    view();
    await screen.findByText("Owner One");
    openMenu("new@acme.in");
    fireEvent.click(
      await screen.findByRole("menuitem", { name: "Revoke invitation" }),
    );
    const confirm = await screen.findByRole("region", {
      name: "Confirm revoking the invitation",
    });
    expect(confirm.textContent).toMatch(/link stops working at once/);
    fireEvent.click(within(confirm).getByRole("button", { name: "Keep it" }));
    expect(m.revokeInvitation).not.toHaveBeenCalled();
    openMenu("new@acme.in");
    fireEvent.click(
      await screen.findByRole("menuitem", { name: "Revoke invitation" }),
    );
    fireEvent.click(
      within(
        await screen.findByRole("region", {
          name: "Confirm revoking the invitation",
        }),
      ).getByRole("button", {
        name: "Revoke invitation",
      }),
    );
    await waitFor(() =>
      expect(m.revokeInvitation).toHaveBeenCalledWith("inv-1"),
    );
  });

  it("asks before discarding typed invite addresses, and keeps them on Keep editing", async () => {
    view();
    await screen.findByText("Owner One");
    fireEvent.click(screen.getByRole("button", { name: /Invite people/ }));
    const box = await screen.findByLabelText(/Email addresses/);
    fireEvent.change(box, { target: { value: "a@acme.in, b@acme.in" } });
    fireEvent.keyDown(box, { key: "Escape" });
    const ask = await screen.findByRole("alertdialog", {
      name: "Discard these invites?",
    });
    expect(ask.textContent).toMatch(/2 addresses you typed will be cleared/);
    fireEvent.click(within(ask).getByRole("button", { name: "Keep editing" }));
    expect(
      (screen.getByLabelText(/Email addresses/) as HTMLTextAreaElement).value,
    ).toBe("a@acme.in, b@acme.in");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    fireEvent.click(
      within(
        await screen.findByRole("alertdialog", {
          name: "Discard these invites?",
        }),
      ).getByRole("button", {
        name: "Discard",
      }),
    );
    await waitFor(() =>
      expect(screen.queryByLabelText(/Email addresses/)).toBeNull(),
    );
    expect(m.createInvitations).not.toHaveBeenCalled();
  });

  it("ends a member's sessions from the row menu", async () => {
    m.revokeUserSessions.mockResolvedValue({ sessions_ended: 1 });
    view();
    await screen.findByText("Owner One");
    openMenu("ana@acme.in");
    fireEvent.click(
      await screen.findByRole("menuitem", { name: "End all sessions" }),
    );
    expect(
      await screen.findByText(
        "Ended 1 session for ana@acme.in. Written to the audit log.",
      ),
    ).toBeTruthy();
  });

  it("Tab out of a row menu closes it and moves on, not stuck on its first item", async () => {
    view();
    await screen.findByText("Owner One");
    const trigger = screen.getByRole("button", {
      name: "Actions for ana@acme.in",
    });
    trigger.focus();
    fireEvent.keyDown(trigger, { key: "Enter" });
    const first = (await screen.findAllByRole("menuitem"))[0]!;
    await waitFor(() => expect(document.activeElement).toBe(first));
    fireEvent.keyDown(first, { key: "Tab" });
    await waitFor(() => expect(screen.queryByRole("menu")).toBeNull());
    await waitFor(() => {
      expect(document.activeElement).not.toBe(document.body);
      expect(document.activeElement).not.toBe(trigger);
      // Focus went forward in the page, past the trigger.
      expect(
        trigger.compareDocumentPosition(document.activeElement!) &
          Node.DOCUMENT_POSITION_FOLLOWING,
      ).toBeTruthy();
    });
  });

  it("says on the row when an Owner or Admin grant from SAML is waiting", async () => {
    m.members.mockResolvedValue([
      ...members,
      {
        id: "u-new",
        email: "neha@acme.in",
        role: "analyst",
        may_view_evidence: false,
        disabled: false,
        auth: "sso",
        pending_role: {
          approval_id: "a-9",
          role: "admin",
          via: "saml",
          expires_at: "2026-11-29T09:00:00Z",
        },
      },
    ]);
    view();
    await screen.findByText("Owner One");
    const chips = await screen.findAllByText("Admin pending");
    expect(chips.length).toBeGreaterThan(0);
    const links = screen.getAllByRole("link", {
      name: /Making them an Admin \(from SAML\) is waiting for another member of this workspace/,
    });
    expect(links[0]?.getAttribute("href")).toBe("/change-approvals");
    // Nobody else's row says anything is waiting.
    expect(screen.getAllByText("Admin pending")).toHaveLength(chips.length);
  });

  it("says a role change waits for a second person instead of claiming it applied", async () => {
    m.changeRole.mockResolvedValue({
      approval_id: "a-1",
      status: "pending",
      action: "role.grant_admin",
    });
    view();
    await screen.findByText("Owner One");
    const select = screen
      .getAllByLabelText("Role")
      .find((s) => s.textContent?.includes("Analyst"))!;
    fireEvent.keyDown(select, { key: "ArrowDown" });
    fireEvent.click(screen.getByRole("option", { name: "Admin" }));
    fireEvent.click(
      await screen.findByRole("button", {
        name: /Ask for approval|Change to Admin/,
      }),
    );
    expect(
      (await screen.findAllByText(/waits for another member of this workspace/))
        .length,
    ).toBeGreaterThan(0);
    expect(screen.queryByText(/is now Admin/)).toBeNull();
  });

  it("shows the server's message when the list fails to load", async () => {
    m.members.mockRejectedValue(new Error("database is down"));
    view();
    expect(await screen.findByText("Couldn't load members")).toBeTruthy();
    expect(screen.getByText("database is down")).toBeTruthy();
  });
});

describe("membersCsv", () => {
  it("lists each row with its status, quoting and defusing what a spreadsheet would misread", () => {
    const csv = membersCsv([
      {
        kind: "member",
        id: "1",
        email: "a@x.in",
        display_name: "Rao, Arjun",
        role: "admin",
        auth: "sso",
        last_seen_at: "2026-11-01T00:00:00Z",
        disabled: false,
        expired: false,
        isYou: false,
        mayViewEvidence: false,
      },
      {
        kind: "member",
        id: "2",
        email: "b@x.in",
        display_name: "=SUM(A1)",
        role: "analyst",
        auth: "email_code",
        disabled: true,
        expired: false,
        isYou: false,
        mayViewEvidence: false,
      },
      {
        kind: "invited",
        id: "3",
        email: "c@x.in",
        role: "auditor",
        auth: "email_code",
        disabled: false,
        expired: true,
        isYou: false,
        mayViewEvidence: false,
      },
    ]);
    const lines = csv.trimEnd().split("\r\n");
    expect(lines[0]).toBe("Name,Email,Role,Sign-in method,Last active,Status");
    expect(lines[1]).toBe(
      '"Rao, Arjun",a@x.in,admin,SSO,2026-11-01T00:00:00Z,Active',
    );
    expect(lines[2]).toBe("'=SUM(A1),b@x.in,analyst,Email code,,Suspended");
    expect(lines[3]).toBe(",c@x.in,auditor,Not signed in yet,,Invite expired");
  });
});
