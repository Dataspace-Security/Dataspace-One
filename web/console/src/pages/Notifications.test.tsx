// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      notifications: vi.fn(),
      approvals: vi.fn(() => Promise.resolve([])),
      summaryRange: vi.fn(() => Promise.reject(new Error("offline"))),
      notificationPreferences: vi.fn(() =>
        Promise.reject(new Error("offline")),
      ),
      notificationRoutes: vi.fn(() => Promise.reject(new Error("offline"))),
      markNotificationsRead: vi.fn(),
      setNotificationPreferences: vi.fn(),
    },
  };
});

// The inbox asks the gaps-p3 feed (server-side tab and week); the mock hands
// the call to api.notifications so each test's rows stay where they were.
vi.mock("../lib/api-p3", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p3")>("../lib/api-p3");
  const { api } = await import("../lib/api");
  return {
    ...actual,
    inboxApi3: {
      feed: vi.fn((opts: unknown) => (api.notifications as (o: unknown) => Promise<unknown>)(opts)),
    },
  };
});

import { api, type NotificationRow } from "../lib/api";
import { inboxApi3 } from "../lib/api-p3";
import { absoluteTime } from "../lib/format";
import { TooltipProvider } from "@/components/ui/tooltip";
import { dayGroups, deliveryChannels, Notifications } from "./Notifications";

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const session = {
  user_id: "u",
  tenant_id: "t",
  email: "o@example.com",
  role: "owner",
  may_view_evidence: true,
};

function row(id: string, created_at: string): NotificationRow {
  return { id, kind: "incident.new", title: `Notice ${id}`, created_at };
}

afterEach(() => {
  cleanup();
});

describe("dayGroups", () => {
  const now = new Date(2026, 10, 27, 12, 0);

  it("keeps every notice, with a date on Yesterday and on older days", () => {
    const rows = [
      row("a", new Date(2026, 10, 27, 9).toISOString()),
      row("b", new Date(2026, 10, 26, 9).toISOString()),
      row("c", new Date(2026, 10, 10, 9).toISOString()),
      row("d", new Date(2026, 10, 10, 8).toISOString()),
      row("e", new Date(2025, 0, 2, 8).toISOString()),
    ];
    const groups = dayGroups(rows, now);
    expect(groups.flatMap((g) => g.rows.map((r) => r.id))).toEqual([
      "a",
      "b",
      "c",
      "d",
      "e",
    ]);
    expect(groups.map((g) => g.label)[0]).toBe("Today");
    expect(groups[1]!.label).toBe("Yesterday");
    expect(groups[1]!.date).toBeTruthy();
    // Older days are named by their own date, one group per day.
    expect(groups.length).toBe(4);
    expect(groups[2]!.rows.length).toBe(2);
    expect(groups[2]!.label).not.toBe("Earlier");
    expect(groups[3]!.label).toContain("2025");
  });
});

describe("Notifications inbox", () => {
  it("asks the server for the last seven days and says so, with a relative time and the exact time as its title", async () => {
    const recent = new Date(Date.now() - 3 * 86_400_000).toISOString();
    vi.mocked(api.notifications).mockResolvedValue({
      notifications: [row("recent", recent)],
      unread: 1,
    });
    render(
      <TooltipProvider>
        <MemoryRouter>
          <Notifications session={session} onUnauthenticated={() => {}} />
        </MemoryRouter>
      </TooltipProvider>,
    );
    const item = (await screen.findByText("Notice recent")).closest("li")!;
    const time = within(item).getByText("3d ago");
    expect(time.tagName).toBe("TIME");
    expect(time.getAttribute("title")).toBe(absoluteTime(recent));
    const asked = vi.mocked(inboxApi3.feed).mock.calls[0]![0] as { since: string };
    const days = (Date.now() - new Date(asked.since).getTime()) / 86_400_000;
    expect(Math.round(days)).toBe(7);
    expect(document.querySelector(".notif-foot")!.textContent).toContain("Showing the last 7 days");
  });

  it("passes the server's message on when the feed fails", async () => {
    vi.mocked(api.notifications).mockRejectedValue(
      new Error("database is unavailable"),
    );
    render(
      <TooltipProvider>
        <MemoryRouter>
          <Notifications session={session} onUnauthenticated={() => {}} />
        </MemoryRouter>
      </TooltipProvider>,
    );
    const alert = await screen.findByRole("alert", {
      name: "Couldn't load notifications",
    });
    expect(alert.textContent).toContain("database is unavailable");
  });
});

describe("deliveryChannels", () => {
  const prefs = (available: boolean) => ({
    email: "o@example.com",
    channels: {
      email: { available, detail: available ? undefined : "No mail relay on this deployment" },
      push: { available: false },
      slack_dm: { available: false },
    },
    preferences: [
      { kind: "incident.new", label: "New incident", note: "", email: true, push: false, slack_dm: false, timing: "instant" },
    ],
  }) as unknown as Parameters<typeof deliveryChannels>[0];

  it("never switches on an email channel the deployment does not offer, and counts its row as off", () => {
    expect(deliveryChannels(prefs(false), [])).toEqual({
      on: 0,
      total: 1,
      emailAvailable: false,
      emailOn: false,
    });
  });

  it("counts email when it is offered", () => {
    expect(deliveryChannels(prefs(true), [])).toMatchObject({ on: 1, total: 1, emailOn: true });
  });

  it("counts over the four rows an admin sees, connected or not", () => {
    const route = (kind: string, over: object = {}) =>
      ({ id: kind, kind, destination: "#sec", enabled: true, events: [], ...over }) as never;
    // Nothing connected and no email relay: 0 of the 4 rows shown.
    expect(deliveryChannels(prefs(false), [], true)).toMatchObject({ on: 0, total: 4 });
    // Slack on, Teams paused, PagerDuty failing: only Slack delivers.
    expect(
      deliveryChannels(
        prefs(true),
        [route("slack"), route("teams", { enabled: false }), route("pagerduty", { failing: true })],
        true,
      ),
    ).toMatchObject({ on: 2, total: 4 });
  });
});

describe("the inbox's counts and words", () => {
  const renderAt = (path: string, role = "owner") =>
    render(
      <TooltipProvider>
        <MemoryRouter initialEntries={[path]}>
          <Notifications session={{ ...session, role }} onUnauthenticated={() => {}} />
        </MemoryRouter>
      </TooltipProvider>,
    );

  it("counts the footer's unread over the tab's own rows", async () => {
    const at = new Date().toISOString();
    vi.mocked(api.notifications).mockResolvedValue({
      notifications: [
        { ...row("i1", at), kind: "incident.high" },
        { ...row("i2", at), kind: "incident.high", read_at: at },
        { ...row("f1", at), kind: "device.isolated" },
        { ...row("f2", at), kind: "device.isolated" },
      ],
      // The workspace total, more than any one tab holds.
      unread: 13,
    });
    renderAt("/notifications?tab=incidents");
    await screen.findByText("Notice i1");
    const foot = document.querySelector(".notif-foot")!;
    expect(foot.textContent).toContain("2 notifications · 1 unread");
    expect(foot.textContent).not.toContain("13");
  });

  it("pluralises the requests waiting on you", async () => {
    vi.mocked(api.notifications).mockResolvedValue({ notifications: [], unread: 0 });
    vi.mocked(api.approvals).mockResolvedValueOnce([]);
    renderAt("/notifications");
    expect(await screen.findByText("requests waiting on you")).toBeTruthy();
    cleanup();
    vi.mocked(api.approvals).mockResolvedValueOnce([{ id: "a" }] as never);
    renderAt("/notifications");
    expect(await screen.findByText("request waiting on you")).toBeTruthy();
  });

  it("names a tab's empty state in good English", async () => {
    vi.mocked(api.notifications).mockResolvedValue({ notifications: [], unread: 0 });
    renderAt("/notifications?tab=requests");
    expect(
      await screen.findByText("No request notifications in the last 7 days."),
    ).toBeTruthy();
  });
});

describe("the Delivery card's Email switch", () => {
  const mixed = {
    email: "o@example.com",
    channels: {
      email: { available: true },
      push: { available: false },
      slack_dm: { available: false },
    },
    preferences: [
      { kind: "incident.new", label: "New incident", note: "", email: true, push: false, slack_dm: false, timing: "instant" },
      { kind: "approval.new", label: "New request", note: "", email: false, push: false, slack_dm: false, timing: "instant" },
      { kind: "incident.assigned", label: "Assigned to you", note: "", email: true, push: false, slack_dm: false, timing: "instant", locked: true },
    ],
  };

  it("asks before it replaces email choices made kind by kind, and keeps them on Cancel", async () => {
    vi.mocked(api.notifications).mockResolvedValue({ notifications: [], unread: 0 });
    vi.mocked(api.notificationPreferences).mockResolvedValue(mixed as never);
    vi.mocked(api.setNotificationPreferences).mockResolvedValue(undefined as never);
    render(
      <TooltipProvider>
        <MemoryRouter>
          <Notifications session={session} onUnauthenticated={() => {}} />
        </MemoryRouter>
      </TooltipProvider>,
    );
    const toggle = await screen.findByRole("switch", { name: "Email delivery" });
    await waitFor(() => expect((toggle as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(toggle);
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog.textContent).toContain("(1 of 2 on)");
    // It names exactly the rows the switch leaves alone: the locked ones.
    expect(dialog.textContent).toContain("Assigned to you keeps its own setting.");
    expect(api.setNotificationPreferences).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(api.setNotificationPreferences).not.toHaveBeenCalled();
    fireEvent.click(toggle);
    fireEvent.click(
      within(await screen.findByRole("alertdialog")).getByRole("button", { name: /Turn email off/ }),
    );
    await waitFor(() => expect(api.setNotificationPreferences).toHaveBeenCalled());
    const sent = vi.mocked(api.setNotificationPreferences).mock.calls[0]![0] as { kind: string; email: boolean }[];
    expect(sent.find((p) => p.kind === "incident.new")!.email).toBe(false);
    expect(sent.find((p) => p.kind === "approval.new")!.email).toBe(false);
    // The locked row keeps its own setting.
    expect(sent.find((p) => p.kind === "incident.assigned")!.email).toBe(true);
  });
});

describe("the Email switch's confirm with several locked kinds", () => {
  it("lists every kind the switch keeps, from the locked rows", async () => {
    vi.mocked(api.notifications).mockResolvedValue({ notifications: [], unread: 0 });
    vi.mocked(api.notificationPreferences).mockResolvedValue({
      email: "o@example.com",
      channels: {
        email: { available: true },
        push: { available: false },
        slack_dm: { available: false },
      },
      preferences: [
        { kind: "incident.high", label: "High incident opened", note: "", email: true, push: false, slack_dm: false, timing: "instant" },
        { kind: "weekly.summary", label: "Weekly summary", note: "", email: false, push: false, slack_dm: false, timing: "instant" },
        { kind: "incident.assigned", label: "Incident assigned to me", note: "", email: true, push: false, slack_dm: false, timing: "instant", locked: true },
        { kind: "breakglass.requested", label: "Break-glass access requested", note: "", email: true, push: false, slack_dm: false, timing: "instant", locked: true },
        { kind: "remote.unattended", label: "Unattended remote session started", note: "", email: true, push: false, slack_dm: false, timing: "instant", locked: true },
      ],
    } as never);
    render(
      <TooltipProvider>
        <MemoryRouter>
          <Notifications session={session} onUnauthenticated={() => {}} />
        </MemoryRouter>
      </TooltipProvider>,
    );
    const toggle = await screen.findByRole("switch", { name: "Email delivery" });
    await waitFor(() => expect((toggle as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(toggle);
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog.textContent).toContain(
      "Incident assigned to me, Break-glass access requested and Unattended remote session started keep their own setting.",
    );
  });
});

describe("the Delivery card when a read fails (N1)", () => {
  it("says so with Retry, and the band does not count the channels as off", async () => {
    vi.mocked(api.notifications).mockResolvedValue({ notifications: [], unread: 0 });
    vi.mocked(api.notificationPreferences).mockRejectedValue(new Error("offline"));
    vi.mocked(api.notificationRoutes).mockRejectedValue(new Error("offline"));
    render(
      <TooltipProvider>
        <MemoryRouter>
          <Notifications session={session} onUnauthenticated={() => {}} />
        </MemoryRouter>
      </TooltipProvider>,
    );
    expect(
      await screen.findByText(/Couldn.t load the workspace channels/),
    ).toBeTruthy();
    expect(await screen.findByText(/Couldn.t load your email setting/)).toBeTruthy();
    expect(screen.queryByText("Not connected")).toBeNull();
    const band = screen.getByRole("group", { name: "Page summary" });
    expect(within(band).queryByText(/of 4|\/4/)).toBeNull();
    // Retry asks again.
    const calls = vi.mocked(api.notificationRoutes).mock.calls.length;
    fireEvent.click(screen.getAllByRole("button", { name: "Retry" }).at(-1)!);
    await waitFor(() =>
      expect(vi.mocked(api.notificationRoutes).mock.calls.length).toBeGreaterThan(calls),
    );
  });

  it("names the delivery channels as the mockup does, and counts them as n/4", async () => {
    vi.mocked(api.notifications).mockResolvedValue({ notifications: [], unread: 0 });
    vi.mocked(api.notificationPreferences).mockResolvedValue({
      email: "o@example.com",
      channels: { email: { available: true }, push: { available: false }, slack_dm: { available: false } },
      preferences: [
        { kind: "incident.new", label: "New incident", note: "", email: true, push: false, slack_dm: false, timing: "instant" },
      ],
    } as never);
    vi.mocked(api.notificationRoutes).mockResolvedValue({ routes: [] } as never);
    render(
      <TooltipProvider>
        <MemoryRouter>
          <Notifications session={session} onUnauthenticated={() => {}} />
        </MemoryRouter>
      </TooltipProvider>,
    );
    expect(await screen.findByText("Microsoft Teams")).toBeTruthy();
    expect(screen.getByText("Slack")).toBeTruthy();
    expect(await screen.findByText("1/4")).toBeTruthy();
  });
});

describe("Today's date", () => {
  it("dates the Today group too", () => {
    const now = new Date(2026, 10, 26, 12, 0);
    const [today] = dayGroups([row("a", new Date(2026, 10, 26, 9).toISOString())], now);
    expect(today!.label).toBe("Today");
    expect(today!.date).toBeTruthy();
  });
});

describe("categoryOf (Detect live test D2)", () => {
  it("lists a change approval under Requests and an unknown kind under System, as the server counts them", async () => {
    const { categoryOf } = await import("./Notifications");
    expect(categoryOf("change_approval.requested")).toBe("requests");
    expect(categoryOf("weekly.summary")).toBe("system");
    expect(categoryOf("something.new")).toBe("system");
  });
});
