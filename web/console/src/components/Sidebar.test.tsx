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
import {
  Sidebar,
  countHint,
  devicesNeedingAttention,
  scrollFadeOf,
} from "./Sidebar";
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
    { to: "/approval-inbox" },
    { to: "/policies" },
    { to: "/data-types" },
    { to: "/devices" },
    { to: "/compliance" },
  ];

  it("lights the row for the page's own route", () => {
    expect(activeRowFor("/", rows)).toBe("/");
    expect(activeRowFor("/events", rows)).toBe("/events");
    expect(activeRowFor("/requests", rows)).toBe("/approval-inbox");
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
    expect(
      within(nav).getByRole("link", { name: "Requests" }).getAttribute("href"),
    ).toBe("/approval-inbox");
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

describe("the footer's Help & docs (the version and Status moved in here)", () => {
  afterEach(() => useShellRail.getState().setRail(false));

  it("is one rail item in the collapsed rail, named for a screen reader", () => {
    useShellRail.getState().setRail(true);
    const { container } = renderAt("/");
    expect(container.querySelector(".sidebar-version-row")).toBeNull();
    const help = screen.getByRole("button", { name: "Help & docs" });
    expect(help.classList.contains("sidebar-rail-item")).toBe(true);
    expect(help.textContent?.trim()).toBe("");
  });

  it("offers the docs, Get started, What changed with the version, and Status", async () => {
    // Radix measures an open menu; jsdom has no ResizeObserver.
    globalThis.ResizeObserver ??= class {
      observe() {}
      unobserve() {}
      disconnect() {}
    } as unknown as typeof ResizeObserver;
    vi.spyOn(api, "releases").mockResolvedValue({
      current: "2026.11.1",
      releases: [{ version: "2026.11.1", date: "2026-11-27", items: [] }],
    } as never);
    vi.spyOn(api, "releasesSeen").mockResolvedValue({
      last_seen_release: "2026.11.1",
    } as never);
    renderAt("/");
    const help = screen.getByRole("button", { name: /Help & docs/ });
    fireEvent.pointerDown(help, { button: 0, ctrlKey: false });
    const docs = await screen.findByRole("menuitem", { name: /Documentation/ });
    expect(docs.getAttribute("href")).toBe(
      "https://one.dataspacesecurity.com/docs/",
    );
    expect(docs.getAttribute("target")).toBe("_blank");
    expect(
      screen
        .getByRole("menuitem", { name: /Get started/ })
        .getAttribute("href"),
    ).toBe("/welcome");
    expect(
      screen
        .getByRole("menuitem", { name: /Platform status/ })
        .getAttribute("href"),
    ).toBe("/status");
    const changed = screen.getByRole("menuitem", { name: /What changed/ });
    await vi.waitFor(() => expect(changed.textContent).toContain("2026.11.1"));
    fireEvent.click(changed);
    expect(await screen.findByRole("dialog")).toBeTruthy();
  });
});

describe("the footer's Posture card from the posture score (G2)", () => {
  it("shows the score, last week's change and the quick wins", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn((url: string) =>
        String(url).includes("/api/v1/posture")
          ? Promise.resolve(
              new Response(
                JSON.stringify({
                  score: 72,
                  max: 100,
                  factors: [],
                  band: "mostly protected",
                  formula: "Out of 100: four equal parts of 25 points.",
                  quick_wins: [
                    {
                      key: "policies",
                      label: "Policies enforcing",
                      gain: 10,
                      action: "",
                    },
                    {
                      key: "sla",
                      label: "Incidents within SLA",
                      gain: 6,
                      action: "",
                    },
                  ],
                  previous: 66,
                  previous_on: "2026-11-21",
                  change: 6,
                  history: [],
                  requests_pending_series: null,
                  computed_at: "",
                }),
                {
                  status: 200,
                  headers: { "Content-Type": "application/json" },
                },
              ),
            )
          : Promise.reject(new Error("offline")),
      ),
    );
    renderAt("/");
    expect(await screen.findByText("Posture 72")).toBeTruthy();
    expect(screen.getByText("+6 this week · 2 quick wins")).toBeTruthy();
    const card = screen.getByText("Posture 72").closest("a")!;
    expect(card.getAttribute("title")).toContain("Out of 100");
    vi.stubGlobal(
      "fetch",
      vi.fn(() => Promise.reject(new Error("offline"))),
    );
  });
});

describe("the workspace card's second line", () => {
  it("reads the plan and region of this workspace, with the chevron", async () => {
    vi.spyOn(api, "workspaces").mockResolvedValue({
      workspaces: [
        workspace({ plan: "enterprise", region: "ap-south-1", current: true }),
      ],
    });
    const { container } = renderAt("/");
    expect(await screen.findByText("Enterprise · India")).toBeTruthy();
    expect(container.querySelector(".ws-switcher-chevron svg")).toBeTruthy();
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

describe("the Devices and Patches badges (O8)", () => {
  const counts = (over: Record<string, number>) =>
    ({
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
      ...over,
    }) as never;

  it("counts devices offline or reached by no live policy, not Monitor, OS limits or the stop", () => {
    expect(
      devicesNeedingAttention(
        counts({
          live: 10,
          monitoring: 6,
          os_cannot_block: 2,
          no_policies: 2,
          offline: 3,
          quarantined: 1,
        }),
      ),
    ).toBe(5);
    expect(devicesNeedingAttention(counts({ live: 4, monitoring: 4 }))).toBe(0);
  });

  it("badges Devices with the devices that need attention, and says what it counts", async () => {
    vi.spyOn(api, "home").mockResolvedValue({
      devices: [],
      counts: counts({ live: 2, monitoring: 2, offline: 12, quarantined: 2 }),
    } as never);
    renderAt("/");
    const row = screen.getByRole("link", { name: /^Devices/ });
    await vi.waitFor(() =>
      expect(row.querySelector(".nav-count")?.textContent).toBe("12"),
    );
    expect(row.querySelector(".nav-count")?.getAttribute("data-tone")).toBe(
      "warn",
    );
    expect(row.querySelector(".nav-count")?.getAttribute("title")).toBe(
      "12 devices need attention: not checked in within the last day, or no live policy reaches them.",
    );
    expect(row.textContent).toContain("12 devices need attention");
  });

  it("shows no Devices badge when every device is fine", async () => {
    vi.spyOn(api, "home").mockResolvedValue({
      devices: [],
      counts: counts({ live: 3, protected: 3, enforcing: 3 }),
    } as never);
    renderAt("/");
    await vi.waitFor(() => expect(api.home).toHaveBeenCalled());
    await Promise.resolve();
    const row = screen.getByRole("link", { name: /^Devices/ });
    expect(row.querySelector(".nav-count")).toBeNull();
  });

  it("words each count truthfully, one or many", () => {
    expect(countHint("patches", 1)).toBe(
      "1 endpoint is missing at least one approved patch.",
    );
    expect(countHint("patches", 3)).toBe(
      "3 endpoints are missing at least one approved patch.",
    );
    expect(countHint("requests", 2)).toBe(
      "2 exception requests are waiting for a decision.",
    );
    expect(countHint("incidents", 1)).toBe(
      "1 open incident: every incident not yet resolved.",
    );
    expect(countHint("devices", 1)).toBe(
      "1 device needs attention: not checked in within the last day, or no live policy reaches it.",
    );
  });
});

describe("the bell's Notifications page", () => {
  it("lights no sidebar row, Settings included", () => {
    for (const path of ["/notifications", "/notifications/settings"]) {
      const { container } = renderAt(path);
      expect(
        container.querySelector('.nav-item[aria-current="page"]'),
      ).toBeNull();
      cleanup();
    }
    // A real settings page still lights Settings.
    renderAt("/members");
    expect(
      screen
        .getByRole("link", { name: "Settings" })
        .getAttribute("aria-current"),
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

describe("the Releases badge (v2)", () => {
  it("says what it counts", () => {
    expect(countHint("releases", 1)).toBe(
      "1 release needs a person: held by a check, or paused.",
    );
    expect(countHint("releases", 3)).toBe(
      "3 releases need a person: held by a check, or paused.",
    );
  });
});
