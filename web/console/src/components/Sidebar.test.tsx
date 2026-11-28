// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";
import { api, type LicenseState, type WorkspaceRow } from "../lib/api";
import { activeRowFor } from "../lib/shellLayout";
import { Sidebar, scrollFadeOf } from "./Sidebar";
import { useShellRail } from "../store/shellRail";

// Every other call fails quietly: the sidebar's counts are best effort.
vi.stubGlobal(
  "fetch",
  vi.fn(() => Promise.reject(new Error("offline"))),
);
// No query matches: the "wide" band, the expanded column.
vi.stubGlobal(
  "matchMedia",
  (query: string) =>
    ({
      matches: false,
      media: query,
      addEventListener: () => {},
      removeEventListener: () => {},
    }) as unknown as MediaQueryList,
);

const session = {
  user_id: "u",
  tenant_id: "t",
  email: "o@example.com",
  role: "owner",
  may_view_evidence: true,
};

function workspace(over: Partial<WorkspaceRow>): WorkspaceRow {
  return {
    id: "1",
    slug: "acme",
    name: "Acme",
    region: "eu",
    plan: "team",
    role: "owner",
    seats: { used: 1, max: 10 },
    reporting: 1,
    open_incidents: 0,
    overdue_incidents: 0,
    enforcement: "enforce",
    current: false,
    ...over,
  };
}

function renderAt(path: string, license?: LicenseState) {
  return render(
    <TooltipProvider>
      <MemoryRouter initialEntries={[path]}>
        <Sidebar
          session={session}
          tenantName="Acme"
          license={license}
          onSignOut={() => {}}
        />
      </MemoryRouter>
    </TooltipProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("activeRowFor", () => {
  const rows = [
    { to: "/" },
    { to: "/incidents" },
    { to: "/events" },
    { to: "/approvals" },
    { to: "/policies" },
    { to: "/data-types" },
    { to: "/devices" },
    { to: "/compliance" },
  ];

  it("lights the row for the page's own route", () => {
    expect(activeRowFor("/", rows)).toBe("/");
    expect(activeRowFor("/events", rows)).toBe("/events");
    expect(activeRowFor("/approvals", rows)).toBe("/approvals");
    expect(activeRowFor("/data-types/fingerprints", rows)).toBe("/data-types");
    expect(activeRowFor("/devices/abc", rows)).toBe("/devices");
  });

  it("falls back to the section's landing row for an unlisted page", () => {
    expect(activeRowFor("/policy-templates", rows)).toBe("/policies");
    expect(activeRowFor("/scripts", rows)).toBe("/devices");
  });

  it("lights nothing outside the sections", () => {
    expect(activeRowFor("/my-activity", rows)).toBeUndefined();
  });
});

describe("Sidebar", () => {
  it("lists Overview (Home) and lights exactly one row, the current page", () => {
    renderAt("/events");
    const nav = screen.getByRole("navigation", { name: "Sections" });
    // The mockup's labels: Overview, Events, Requests.
    const home = within(nav).getByRole("link", { name: "Overview" });
    expect(home.getAttribute("href")).toBe("/");
    const current = nav.querySelectorAll('[aria-current="page"]');
    expect(current.length).toBe(1);
    expect(current[0]!.textContent).toContain("Events");
    expect(within(nav).getByRole("link", { name: "Requests" }).getAttribute("href")).toBe(
      "/approvals",
    );
  });

  it("lights Home on the home page", () => {
    renderAt("/");
    const nav = screen.getByRole("navigation", { name: "Sections" });
    const current = nav.querySelectorAll('[aria-current="page"]');
    expect(current.length).toBe(1);
    expect(current[0]!.getAttribute("href")).toBe("/");
  });

  it("names the workspace card with its seat line", () => {
    renderAt("/", {
      licensed: true,
      customer: "Acme",
      edition: "team",
      deployment: "d",
      bound: true,
      in_grace: false,
      seats_used: 9,
      seats_max: 10,
      over_seats: false,
    } as LicenseState);
    const card = screen.getByRole("link", {
      name: "Acme: 1 of 10 seats free",
    });
    expect(card.getAttribute("title")).toBe("Acme: 1 of 10 seats free");
    expect(card.getAttribute("data-tone")).toBe("warn");
  });

  it("switcher offers Create a workspace and shows open incidents", async () => {
    vi.spyOn(api, "workspaces").mockResolvedValue({
      workspaces: [
        workspace({ id: "1", slug: "acme", name: "Acme", current: true }),
        workspace({ id: "2", slug: "beta", name: "Beta", open_incidents: 3 }),
      ],
    });
    renderAt("/");
    const button = await screen.findByRole("button", {
      name: "Workspace Acme. Switch workspace",
    });
    expect(button.getAttribute("title")).toBe("Workspace Acme");
    fireEvent.click(button);
    const menu = screen.getByRole("dialog", { name: "Workspaces" });
    expect(
      within(menu).getByRole("link", { name: "Create a workspace" }),
    ).toHaveProperty("pathname", "/signup");
    expect(
      within(menu).getByRole("link", { name: "Manage all workspaces" }),
    ).toHaveProperty("pathname", "/workspaces");
    expect(within(menu).getByTitle("3 open incidents").textContent).toBe("3");
  });
});

describe("the collapsed rail's footer", () => {
  afterEach(() => useShellRail.getState().setRail(false));

  it("renders What changed and Status as centred icon items with names, not the wide version row", () => {
    useShellRail.getState().setRail(true);
    const { container } = renderAt("/");
    const row = container.querySelector(".sidebar-version-row");
    expect(row?.getAttribute("data-rail")).toBe("true");
    // Both footer links are rail items like the nav rows above them…
    const items = row!.querySelectorAll(".nav-item.sidebar-rail-item");
    expect(items).toHaveLength(2);
    // …named for a screen reader, with no visible version text to overflow.
    expect(
      within(row as HTMLElement).getByRole("button", { name: /What changed/ }),
    ).toBeTruthy();
    expect(within(row as HTMLElement).getByRole("link", { name: "Status" })).toBeTruthy();
    expect(row!.textContent?.trim()).toBe("");
  });
});

describe("the rail's What changed tooltip", () => {
  afterEach(() => useShellRail.getState().setRail(false));

  it("stays closed when closing the notes hands focus back, and opens on a later focus", async () => {
    // Radix measures an open tooltip; jsdom has no ResizeObserver.
    globalThis.ResizeObserver ??= class {
      observe() {}
      unobserve() {}
      disconnect() {}
    } as unknown as typeof ResizeObserver;
    useShellRail.getState().setRail(true);
    vi.spyOn(api, "releases").mockResolvedValue({
      current: "2026.11.1",
      releases: [{ version: "2026.11.1", date: "2026-11-27", items: [] }],
    } as never);
    vi.spyOn(api, "releasesSeen").mockResolvedValue({
      last_seen_release: "2026.11.1",
    } as never);
    const { container } = renderAt("/");
    const row = container.querySelector(".sidebar-version-row") as HTMLElement;
    const button = within(row).getByRole("button", { name: /What changed/ });
    await vi.waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
    button.focus();
    fireEvent.click(button);
    expect(await screen.findByRole("dialog")).toBeTruthy();
    fireEvent.keyDown(document, { key: "Escape" });
    await vi.waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    // Focus came back to the button without opening its tooltip.
    fireEvent.focus(button);
    expect(screen.queryByRole("tooltip")).toBeNull();
    // A later keyboard focus still shows the label.
    const now = Date.now();
    vi.spyOn(Date, "now").mockReturnValue(now + 2000);
    fireEvent.blur(button);
    fireEvent.focus(button);
    expect((await screen.findAllByText(/What changed in this release/)).length).toBeGreaterThan(0);
  });
});

describe("the footer's Posture card", () => {
  const home = (counts: Record<string, number>) =>
    ({
      devices: [],
      counts: {
        live: 0,
        protected: 0,
        enforcing: 0,
        monitoring: 0,
        offline: 0,
        quarantined: 0,
        no_policies: 0,
        os_cannot_block: 0,
        emergency_stop: 0,
        uninstalled: 0,
        ...counts,
      },
    }) as never;

  it("counts the whole enrolled fleet, as the Overview hero does, even when none report", async () => {
    // 14 enrolled, none reporting today, none protected: Overview says
    // "0/14 devices protected"; the footer must not say "no data yet".
    vi.spyOn(api, "home").mockResolvedValue(home({ live: 0, offline: 14 }));
    renderAt("/");
    expect(await screen.findByText("0 of 14 devices protected")).toBeTruthy();
    expect(screen.queryByText("no data yet")).toBeNull();
  });

  it("divides protected by live plus offline", async () => {
    vi.spyOn(api, "home").mockResolvedValue(
      home({ live: 6, offline: 2, protected: 4 }),
    );
    renderAt("/");
    expect(await screen.findByText("4 of 8 devices protected")).toBeTruthy();
  });

  it("says no data yet only when nothing is enrolled", async () => {
    vi.spyOn(api, "home").mockResolvedValue(home({}));
    renderAt("/");
    await vi.waitFor(() => expect(api.home).toHaveBeenCalled());
    await Promise.resolve();
    expect(await screen.findByText("no data yet")).toBeTruthy();
  });
});

describe("the Incidents badge", () => {
  it("counts open incidents as Overview does: new plus investigating", async () => {
    vi.spyOn(api, "summary").mockResolvedValue({
      incidents_open: 1,
      incidents_investigating: 3,
    } as never);
    renderAt("/");
    const row = screen.getByRole("link", { name: /Incidents/ });
    await vi.waitFor(() =>
      expect(row.querySelector(".nav-count")?.textContent).toBe("4"),
    );
  });
});

describe("the bell's Notifications page", () => {
  it("lights no sidebar row, Settings included", () => {
    for (const path of ["/notifications", "/notifications/settings"]) {
      const { container } = renderAt(path);
      expect(container.querySelector('.nav-item[aria-current="page"]')).toBeNull();
      cleanup();
    }
    // A real settings page still lights Settings.
    renderAt("/members");
    expect(
      screen.getByRole("link", { name: "Settings" }).getAttribute("aria-current"),
    ).toBe("page");
  });
});

describe("the workspace card on an unlicensed deployment", () => {
  it("adds no 'Unlicensed' line, as the licence banner says nothing there", () => {
    renderAt("/", { licensed: false } as LicenseState);
    expect(screen.queryByText(/unlicensed/i)).toBeNull();
  });
});

describe("the nav list's scroll fade (a short window shows there is more)", () => {
  it("fades nothing when every row fits", () => {
    expect(scrollFadeOf(0, 640, 640)).toBeUndefined();
  });
  it("fades the bottom edge while rows are hidden below", () => {
    expect(scrollFadeOf(0, 576, 640)).toBe("bottom");
  });
  it("fades both edges part-way down, and only the top at the end", () => {
    expect(scrollFadeOf(30, 576, 640)).toBe("both");
    expect(scrollFadeOf(64, 576, 640)).toBe("top");
  });
});
