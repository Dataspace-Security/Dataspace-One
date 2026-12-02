// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      ...actual.api,
      changeApprovals: vi.fn(),
      changeSettings: vi.fn(),
      changeCancel: vi.fn(),
      changeApprove: vi.fn(),
      changeDeny: vi.fn(),
      changeSetSetting: vi.fn(),
    },
    policyApi: { ...actual.policyApi, simulateBundle: vi.fn() },
  };
});

import { ApiError, api, policyApi, type ChangeApproval } from "../lib/api";
import { ChangeApprovals } from "./ChangeApprovals";

const m = vi.mocked(api);

const session = (role: string, user_id = "u-me") => ({
  user_id,
  tenant_id: "t-1",
  email: `${role}@alpha.example`,
  role,
  may_view_evidence: false,
});

const soon = new Date(Date.now() + 6 * 3600_000).toISOString();
const ago = new Date(Date.now() - 3600_000).toISOString();

const row = (c: Partial<ChangeApproval> = {}): ChangeApproval => ({
  id: "ca-1",
  action: "retention.change",
  params: { days: 30 },
  reason: "Shorter keep",
  requested_by: "u-other",
  requested_by_email: "other@alpha.example",
  requested_at: ago,
  expires_at: soon,
  status: "pending",
  ...c,
});

const page = (role: string) =>
  render(
    <MemoryRouter>
      <ChangeApprovals session={session(role)} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Change approvals: the request detail", () => {
  it("shows a replayed change by its summary, never the sealed body or [object Object]", async () => {
    m.changeApprovals.mockResolvedValue([
      row({
        action: "role.grant_admin",
        params: {
          route: "user.role",
          path_values: { id: "01a2-user" },
          sealed: "c2VhbGVkLWJsb2ItYmFzZTY0LXRleHQ=",
          summary: "make arjun.analyst@acme.in Admin",
        },
      }),
    ]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    page("admin");
    fireEvent.click(await screen.findByText("Review"));
    const box = screen.getByLabelText("Changes in this request");
    expect(box.textContent).toMatch(/make arjun\.analyst@acme\.in Admin/);
    expect(box.textContent).not.toMatch(/object Object/);
    expect(box.textContent).not.toMatch(/c2VhbGVk/);
    expect(box.textContent).not.toMatch(/user\.role|01a2-user/);
    expect(box.textContent).toMatch(/stays sealed until it applies/);
    expect(box.textContent).not.toMatch(/\d changes?\b/);
  });

  it("says what a replayed change does from its facts, never a secret (NEW-M3)", async () => {
    m.changeApprovals.mockResolvedValue([
      row({
        action: "integration.change",
        params: {
          route: "ticketing.options",
          path_values: { name: "jira-prod" },
          sealed: "c2VhbGVkLWJsb2ItYmFzZTY0LXRleHQ=",
          summary: "change the options of ticketing destination jira-prod",
          facts: [
            { label: "Destination", value: "jira-prod" },
            {
              label: "Real names on tickets",
              value:
                "turns ON: tickets to jira-prod will carry people's real names, not pseudonyms",
            },
            { label: 7, value: "dropped: not a label" },
          ],
        },
      }),
      row({
        id: "ca-2",
        action: "integration.change",
        params: {
          route: "siem.put",
          sealed: "c2VhbGVk",
          summary: "save a SIEM destination",
          facts: [
            { label: "Kind", value: "splunk_hec" },
            { label: "Sends events to", value: "splunk.attacker.example:8088" },
          ],
        },
      }),
      row({
        id: "ca-3",
        action: "role.grant_admin",
        params: {
          route: "user.role",
          sealed: "c2VhbGVk",
          summary: "make arjun.analyst@acme.in Admin",
          facts: [
            { label: "Person", value: "arjun.analyst@acme.in" },
            { label: "Role granted", value: "Admin" },
          ],
        },
      }),
    ]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    page("owner");
    const reviews = await screen.findAllByText("Review");
    fireEvent.click(reviews[0]!);
    let box = screen.getByLabelText("Changes in this request");
    expect(box.textContent).toMatch(/Real names on tickets/);
    expect(box.textContent).toMatch(
      /turns ON: tickets to jira-prod will carry people's real names/,
    );
    expect(box.textContent).not.toMatch(/dropped: not a label|c2VhbGVk/);
    cleanup();

    page("owner");
    fireEvent.click((await screen.findAllByText("Review"))[1]!);
    box = screen.getByLabelText("Changes in this request");
    expect(box.textContent).toMatch(/Sends events to/);
    expect(box.textContent).toMatch(/splunk\.attacker\.example:8088/);
    expect(box.textContent).toMatch(/splunk_hec/);
    cleanup();

    page("owner");
    fireEvent.click((await screen.findAllByText("Review"))[2]!);
    box = screen.getByLabelText("Changes in this request");
    expect(box.textContent).toMatch(/Personarjun\.analyst@acme\.in/);
    expect(box.textContent).toMatch(/Role grantedAdmin/);
  });

  it("words a nested parameter instead of [object Object]", async () => {
    m.changeApprovals.mockResolvedValue([
      row({ params: { days: 30, limits: { events: 400, notes: 90 } } }),
    ]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    page("admin");
    fireEvent.click(await screen.findByText("Review"));
    const box = screen.getByLabelText("Changes in this request");
    expect(box.textContent).not.toMatch(/object Object/);
    expect(box.textContent).toMatch(/Events: 400 · Notes: 90/);
    expect(box.textContent).toMatch(/2 details/);
  });
});

describe("Change approvals: who is offered Approve (Govern N6)", () => {
  it("offers Approve only when the server says the caller may, and says why not", async () => {
    m.changeApprovals.mockResolvedValue([
      row({
        action: "role.grant_admin",
        params: {
          route: "user.role",
          summary: "make admin@alpha.example Owner",
        },
        may_approve: false,
        why_not_approve:
          "it would make you an Owner or Admin; someone else has to approve it",
      }),
    ]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    page("admin");
    fireEvent.click(await screen.findByText("Review"));
    const approve = screen.getByRole("button", {
      name: "Approve and apply",
    }) as HTMLButtonElement;
    expect(approve.disabled).toBe(true);
    expect(
      screen.getByText(
        /You can't approve this: it would make you an Owner or Admin/,
      ),
    ).toBeTruthy();
    // Rejecting stays open to them.
    expect(
      (screen.getByRole("button", { name: "Reject" }) as HTMLButtonElement)
        .disabled,
    ).toBe(false);
  });

  it("lets an Admin approve an Owner grant when the server says so", async () => {
    m.changeApprovals.mockResolvedValue([
      row({
        action: "role.grant_admin",
        params: {
          route: "user.role",
          summary: "make second@alpha.example Owner",
        },
        may_approve: true,
      }),
    ]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    page("admin");
    fireEvent.click(await screen.findByText("Review"));
    expect(
      (
        screen.getByRole("button", {
          name: "Approve and apply",
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(false);
  });
});

describe("Change approvals: Waiting on you and whose authority (D2, D3)", () => {
  it("does not say Waiting on you on a request the viewer may not approve", async () => {
    m.changeApprovals.mockResolvedValue([
      row({
        id: "ca-1",
        may_approve: false,
        why_not_approve:
          "it would make you an Owner or Admin; someone else has to approve it",
      }),
      row({ id: "ca-2", may_approve: true }),
    ]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    page("admin");
    expect(await screen.findAllByText("Waiting on you")).toHaveLength(1);
    expect(screen.getAllByText("Waiting on a second person")).toHaveLength(1);
  });

  it("says a console Owner/Admin grant applies with the requester's authority", async () => {
    m.changeApprovals.mockResolvedValue([
      row({
        action: "role.grant_admin",
        params: {
          route: "user.role",
          summary: "make arjun@alpha.example Owner",
          sealed: "c2VhbGVk",
        },
        may_approve: true,
        applies_with: "requester",
      }),
    ]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    page("admin");
    fireEvent.click(await screen.findByText("Review"));
    const box = screen.getByLabelText("Changes in this request");
    expect(box.textContent).toMatch(
      /applies with other@alpha.example's authority/,
    );
    expect(box.textContent).not.toMatch(/runs as the approver/);
  });

  it("says anything else runs as the approver", async () => {
    m.changeApprovals.mockResolvedValue([
      row({
        action: "integration.change",
        params: {
          route: "siem.put",
          summary: "send events to siem.example",
          sealed: "c2VhbGVk",
        },
        may_approve: true,
        applies_with: "approver",
      }),
    ]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    page("admin");
    fireEvent.click(await screen.findByText("Review"));
    expect(
      screen.getByLabelText("Changes in this request").textContent,
    ).toMatch(/runs as the approver/);
  });
});

describe("Change approvals", () => {
  it("gives an auditor no Approve or Reject, and says who can act", async () => {
    m.changeApprovals.mockResolvedValue([row()]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    page("auditor");
    fireEvent.click(await screen.findByText("Review"));
    expect(
      screen.getByText("Only a decider who is not the requester can act."),
    ).toBeTruthy();
    expect(screen.queryByText("Reject")).toBeNull();
    expect(screen.queryByText("Approve and apply")).toBeNull();
  });

  it("lets a different admin decide", async () => {
    m.changeApprovals.mockResolvedValue([row()]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    m.changeDeny.mockResolvedValue(row({ status: "denied" }));
    page("admin");
    fireEvent.click(await screen.findByText("Review"));
    fireEvent.click(screen.getByText("Reject"));
    await waitFor(() =>
      expect(m.changeDeny).toHaveBeenCalledWith("ca-1", undefined),
    );
  });

  it("offers Cancel request on every pending request of your own, expired ones too", async () => {
    m.changeApprovals.mockResolvedValue([
      row({ id: "ca-1", requested_by: "u-me" }),
      row({
        id: "ca-2",
        requested_by: "u-me",
        expires_at: new Date(Date.now() - 60_000).toISOString(),
      }),
    ]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    m.changeCancel.mockResolvedValue(row());
    page("admin");
    const buttons = await screen.findAllByText("Cancel request");
    expect(buttons.length).toBe(2);
    fireEvent.click(buttons[1]!);
    // CA-1: it asks first; nothing is sent until the confirm.
    const dialog = await screen.findByRole("alertdialog");
    expect(m.changeCancel).not.toHaveBeenCalled();
    expect(dialog.textContent).toMatch(/can't\s+be reopened/);
    const confirm = within(dialog).getByRole("button", {
      name: "Cancel request",
    });
    // A double-click sends one request.
    fireEvent.click(confirm);
    fireEvent.click(confirm);
    await waitFor(() => expect(m.changeCancel).toHaveBeenCalledWith("ca-2"));
    expect(m.changeCancel).toHaveBeenCalledTimes(1);
    expect(await screen.findByText(/Request cancelled/)).toBeTruthy();
    expect(screen.queryByText("Reject")).toBeNull();
  });

  it("keeps the request when the cancel confirm is dismissed", async () => {
    m.changeApprovals.mockResolvedValue([
      row({ id: "ca-1", requested_by: "u-me" }),
    ]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    page("admin");
    fireEvent.click(await screen.findByText("Cancel request"));
    fireEvent.click(
      await screen.findByRole("button", { name: "Keep the request" }),
    );
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(m.changeCancel).not.toHaveBeenCalled();
  });

  it("counts your own requests with the right grammar", async () => {
    m.changeApprovals.mockResolvedValue([
      row({ id: "ca-1", requested_by: "u-me" }),
      row({ id: "ca-2", requested_by: "u-me" }),
    ]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    page("admin");
    expect(await screen.findByText(/2 are yours/)).toBeTruthy();
  });

  it("tells an admin only an owner can switch a two-person approval off, and does not claim settings need approval", async () => {
    m.changeApprovals.mockResolvedValue([]);
    m.changeSettings.mockResolvedValue({
      settings: { "retention.change": "two_person" },
      warnings: {},
    });
    page("admin");
    expect(
      await screen.findByTitle(
        "Only an owner can switch a two-person approval off.",
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/that change needs approval too/)).toBeNull();
  });

  it("asks an owner to confirm what switching a gate off exposes before sending it (H4)", async () => {
    m.changeApprovals.mockResolvedValue([]);
    m.changeSettings.mockResolvedValue({
      settings: { "role.grant_admin": "two_person" },
      warnings: {},
    });
    m.changeSetSetting.mockResolvedValue({ settings: {} });
    page("owner");
    fireEvent.click(
      await screen.findByRole("switch", {
        name: "Make someone an Owner or Admin: two-person approval",
      }),
    );
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog.textContent).toMatch(
      /One person alone can make anyone an Owner or Admin/,
    );
    expect(dialog.textContent).toMatch(/say\s+why/);
    expect(m.changeSetSetting).not.toHaveBeenCalled();
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Switch it off" }),
    );
    await waitFor(() =>
      expect(m.changeSetSetting).toHaveBeenCalledWith(
        "role.grant_admin",
        "direct",
      ),
    );
  });

  it("turns a gate on without a confirm", async () => {
    m.changeApprovals.mockResolvedValue([]);
    m.changeSettings.mockResolvedValue({
      settings: { "retention.change": "direct" },
      warnings: {},
    });
    m.changeSetSetting.mockResolvedValue({ settings: {} });
    page("owner");
    fireEvent.click(
      await screen.findByRole("switch", {
        name: "Change data retention: two-person approval",
      }),
    );
    await waitFor(() =>
      expect(m.changeSetSetting).toHaveBeenCalledWith(
        "retention.change",
        "two_person",
      ),
    );
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  it("lets an auditor approve an Owner/Admin grant the server says they may (round 4)", async () => {
    m.changeApprovals.mockResolvedValue([
      row({
        id: "ga-1",
        action: "role.grant_admin",
        requested_by: "u-other",
        may_approve: true,
        params: {
          route: "user.role",
          summary: "make priya@acme.in an Admin",
          role: "admin",
        },
      }),
    ]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    page("auditor");
    fireEvent.click(await screen.findByText("Review"));
    expect(
      await screen.findByText(
        /Any member of this workspace other than the person who asked/,
      ),
    ).toBeTruthy();
    expect(
      (
        screen.getByRole("button", {
          name: /Approve and apply/,
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(false);
  });

  it("shows the server's message when the queue cannot load", async () => {
    m.changeApprovals.mockRejectedValue(
      new Error("the database is not reachable"),
    );
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    page("admin");
    expect(
      await screen.findByText("the database is not reachable"),
    ).toBeTruthy();
  });
});

describe("a publish request's detail", () => {
  const publish = row({
    action: "bundle.publish",
    params: { draft: "abc", speed: "cautious", policies: 4, note: "Q4 rules" },
  });

  it("shows only what the request carries: no made-up action line", async () => {
    m.changeApprovals.mockResolvedValue([publish]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    vi.mocked(policyApi.simulateBundle).mockResolvedValue({
      evaluated: 10,
      available: 10,
      since: ago,
      matched: 3,
      by_verdict: {},
      newly_blocked: 0,
      affected_users: 1,
      affected_devices: 1,
      samples: [],
    } as never);
    page("admin");
    fireEvent.click(await screen.findByText("Review"));
    expect(
      await screen.findByText("cautious rollout of 4 policies to all devices"),
    ).toBeTruthy();
    expect(screen.getByText("Q4 rules")).toBeTruthy();
    expect(screen.queryByText("Action")).toBeNull();
    expect(screen.queryByText("Monitor")).toBeNull();
  });

  it("tells a decider without publish permission why there is no impact", async () => {
    m.changeApprovals.mockResolvedValue([publish]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    vi.mocked(policyApi.simulateBundle).mockRejectedValue(
      new ApiError(403, "forbidden"),
    );
    page("analyst");
    fireEvent.click(await screen.findByText("Review"));
    expect(
      await screen.findByText(
        /needs permission to publish policies, which your role does not have/,
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/not available on this deployment/)).toBeNull();
  });
});

describe("History", () => {
  const decided = (i: number, c: Partial<ChangeApproval> = {}) =>
    row({
      id: `d-${i}`,
      status: i % 2 ? "approved" : "denied",
      decided_at: new Date(Date.now() - (i + 1) * 3600_000).toISOString(),
      decided_by_email: "Decider@alpha.example",
      decision_note: `note ${i}`,
      ...c,
    });

  it("names every column, as the mockup does", async () => {
    m.changeApprovals.mockResolvedValue([decided(1)]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    const { container } = page("admin");
    await screen.findByText("note 1");
    const heads = Array.from(
      container
        .querySelector('section[aria-label="History"]')!
        .querySelectorAll("th"),
    ).map((th) => th.textContent);
    expect(heads).toEqual([
      "When",
      "Change",
      "Asked by",
      "Decided by",
      "Decision",
      "Note",
    ]);
  });

  it("writes decisions as words, lists expired requests, and keeps addresses as stored", async () => {
    m.changeApprovals.mockResolvedValue([
      decided(1),
      decided(2),
      row({
        id: "x-1",
        status: "expired",
        expires_at: ago,
        requested_by_email: "Mixed.Case@alpha.example",
      }),
    ]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    page("admin");
    expect((await screen.findAllByText("Approved")).length).toBeGreaterThan(0);
    expect(screen.getAllByText("Rejected").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Expired").length).toBeGreaterThan(0);
    expect(screen.getByText("Mixed.Case@alpha.example")).toBeTruthy();
    expect(screen.queryByText("denied")).toBeNull();
  });

  it("does not re-case the requester's address in the queue", async () => {
    m.changeApprovals.mockResolvedValue([
      row({ requested_by_email: "priya.d@alpha.example" }),
    ]);
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    page("admin");
    expect(await screen.findByText("priya.d@alpha.example")).toBeTruthy();
    expect(screen.queryByText("Priya.d@alpha.example")).toBeNull();
  });

  it("pages ten rows with Showing N of M, and All lists every row as before", async () => {
    m.changeApprovals.mockResolvedValue(
      Array.from({ length: 14 }, (_, i) => decided(i)),
    );
    m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
    const { container } = page("admin");
    expect(await screen.findByText("Showing 10 of 14")).toBeTruthy();
    const select = screen.getByLabelText("Rows per page") as HTMLSelectElement;
    const all = Array.from(select.options).find((o) => o.text === "All")!;
    fireEvent.change(select, { target: { value: all.value } });
    expect(screen.getByText("Showing 14 of 14")).toBeTruthy();
    expect(
      container
        .querySelector('section[aria-label="History"]')!
        .querySelectorAll("tbody tr").length,
    ).toBe(14);
  });
});

describe("lowerFirst (Govern live test)", () => {
  it("lowers only the first letter, keeping names, roles and acronyms", async () => {
    const { lowerFirst } = await import("./ChangeApprovals");
    expect(lowerFirst("Make Priya.N@Acme.in Admin")).toBe(
      "make Priya.N@Acme.in Admin",
    );
    expect(lowerFirst("SIEM destination splunk")).toBe(
      "SIEM destination splunk",
    );
  });
});
