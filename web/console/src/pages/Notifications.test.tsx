// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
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
    },
  };
});

import { api, type NotificationRow } from "../lib/api";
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
  it("lists notices older than seven days, with a relative time and the exact time as its title", async () => {
    const old = new Date(Date.now() - 20 * 86_400_000).toISOString();
    vi.mocked(api.notifications).mockResolvedValue({
      notifications: [row("old", old)],
      unread: 1,
    });
    render(
      <TooltipProvider>
        <MemoryRouter>
          <Notifications session={session} onUnauthenticated={() => {}} />
        </MemoryRouter>
      </TooltipProvider>,
    );
    const item = (await screen.findByText("Notice old")).closest("li")!;
    const time = within(item).getByText("20d ago");
    expect(time.tagName).toBe("TIME");
    expect(time.getAttribute("title")).toBe(absoluteTime(old));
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

  it("neither counts nor switches on an email channel the deployment does not offer", () => {
    expect(deliveryChannels(prefs(false), [])).toEqual({
      on: 0,
      total: 0,
      emailAvailable: false,
      emailOn: false,
    });
  });

  it("counts email when it is offered", () => {
    expect(deliveryChannels(prefs(true), [])).toMatchObject({ on: 1, total: 1, emailOn: true });
  });
});
