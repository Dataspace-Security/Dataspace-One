// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

/*
 * The Overview keeps everything the pre-revamp Home showed: the posture
 * cards, the five stat tiles, the open incidents by risk, the Protection
 * card, the newest "new" incidents and the always-visible emergency stop.
 */

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      summaryRange: vi.fn(),
      incidents: vi.fn(),
      enforcementCapability: vi.fn(),
      rolloutStatus: vi.fn(),
      siem: vi.fn(),
      enrollmentTokens: vi.fn(),
      onboarding: vi.fn(),
      devices: vi.fn(),
      home: vi.fn(),
      policies: vi.fn(),
      policyEvidence: vi.fn(),
      approvals: vi.fn(),
      changeApprovals: vi.fn(),
      decidedApprovals: vi.fn(),
      patchNeeded: vi.fn(),
      enforcement: vi.fn(),
      setEnforcement: vi.fn(),
    },
  };
});

vi.mock("../lib/patchLive", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/patchLive")>("../lib/patchLive");
  return { ...actual, patchLiveApi: { compliance: vi.fn() } };
});

// The p1 endpoints (posture, top destinations, per-OS capability) fail by
// default, so every block above shows its fallback; the "server gaps"
// block below answers them.
vi.mock("../lib/api-p1", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p1")>("../lib/api-p1");
  return {
    ...actual,
    p1Api: {
      posture: vi.fn(() => Promise.reject(new Error("not served"))),
      topDestinations: vi.fn(() => Promise.reject(new Error("not served"))),
      enforcementByOS: vi.fn(() => Promise.reject(new Error("not served"))),
      peopleRisk: vi.fn(() => Promise.reject(new Error("not served"))),
    },
  };
});

vi.mock("../lib/coverage", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/coverage")>("../lib/coverage");
  return { ...actual, coverageApi: { coverageGaps: vi.fn() } };
});

import { api, type Incident, type SessionInfo } from "../lib/api";
import { coverageApi } from "../lib/coverage";
import { patchLiveApi, type PatchCompliance } from "../lib/patchLive";
import { PlanContext } from "../components/PlanNotice";
import { Dashboard, kpiStripCells, topDestinations } from "./Dashboard";
import { p1Api } from "../lib/api-p1";

const session = {
  user_id: "u-1",
  email: "sam@acme.in",
  role: "owner",
} as unknown as SessionInfo;

function incident(n: number, over: Partial<Incident> = {}): Incident {
  return {
    id: `i-${n}`,
    status: "new",
    severity: "high",
    risk_score: 70,
    channel: "usb",
    user_ref: `user${n}@acme.in`,
    first_seen: new Date(Date.now() - n * 60_000).toISOString(),
    last_seen: new Date(Date.now() - n * 60_000).toISOString(),
    event_count: n,
    ...over,
  } as Incident;
}

const summary = {
  range: "24h",
  devices: 10,
  devices_quarantined: 2,
  devices_seen_today: 8,
  incidents_open: 9,
  incidents_opened: 4,
  incidents_investigating: 3,
  incidents_resolved_week: 5,
  incidents_overdue: 1,
  risk_bands: { low: 2, medium: 3, high: 4, critical: 3 },
  events_day: 1234,
  events_block_day: 17,
  events_enforced_day: 0,
  policies_enabled: 0,
  bundle_version: 7,
  events_series: Array.from({ length: 24 }, (_, i) => i),
};

beforeEach(() => {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
  vi.stubGlobal(
    "matchMedia",
    (query: string) =>
      ({
        matches: false,
        media: query,
        addEventListener: () => {},
        removeEventListener: () => {},
        addListener: () => {},
        removeListener: () => {},
      }) as unknown as MediaQueryList,
  );
  const incidents = [
    // Overdue and picked up: open, but not "new".
    incident(0, {
      status: "investigating",
      sla_due_at: new Date(Date.now() - 3_600_000).toISOString(),
    }),
    ...Array.from({ length: 10 }, (_, i) => incident(i + 1)),
  ];
  vi.mocked(api.summaryRange).mockResolvedValue(summary as never);
  vi.mocked(api.incidents).mockResolvedValue(incidents);
  vi.mocked(api.enforcementCapability).mockResolvedValue({
    in_enforce: 0,
    blocking: 0,
    silent: 0,
    monitoring: 8,
  });
  vi.mocked(api.rolloutStatus).mockResolvedValue({
    rings: [],
    recent: null,
    enforcement: { disabled: false },
  } as never);
  vi.mocked(api.siem).mockResolvedValue({ destinations: [] } as never);
  vi.mocked(api.enrollmentTokens).mockResolvedValue([]);
  vi.mocked(api.onboarding).mockResolvedValue(undefined as never);
  vi.mocked(api.devices).mockResolvedValue([]);
  vi.mocked(api.home).mockResolvedValue({
    devices: [],
    counts: {
      live: 8,
      protected: 6,
      enforcing: 0,
      monitoring: 8,
      offline: 2,
      quarantined: 2,
      no_policies: 0,
      os_cannot_block: 0,
      emergency_stop: 0,
      uninstalled: 0,
    },
    emergency_stop: false,
    events_enforced_day: 0,
    incidents_open: 9,
    incidents_overdue: 1,
  } as never);
  vi.mocked(api.policies).mockResolvedValue([]);
  vi.mocked(api.policyEvidence).mockResolvedValue([]);
  vi.mocked(api.approvals).mockResolvedValue([]);
  vi.mocked(api.changeApprovals).mockResolvedValue([]);
  vi.mocked(api.decidedApprovals).mockResolvedValue([]);
  vi.mocked(api.enforcement).mockResolvedValue({ disabled: false });
  vi.mocked(coverageApi.coverageGaps).mockResolvedValue([] as never);
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
  vi.mocked(p1Api.posture).mockImplementation(() => Promise.reject(new Error("not served")));
  vi.mocked(p1Api.topDestinations).mockImplementation(() => Promise.reject(new Error("not served")));
  vi.mocked(p1Api.enforcementByOS).mockImplementation(() => Promise.reject(new Error("not served")));
  vi.mocked(p1Api.peopleRisk).mockImplementation(() => Promise.reject(new Error("not served")));
});

function renderOverview(path = "/") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Dashboard session={session} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );
}

describe("Overview parity with the pre-revamp Home", () => {
  it("defaults to the last 7 days, and keeps ?range=24h selectable (O5)", async () => {
    renderOverview();
    await screen.findByRole("heading", { level: 1 });
    expect(api.summaryRange).toHaveBeenCalledWith("7d");
    expect(
      screen.getByRole("tab", { name: "7 days" }).getAttribute("aria-selected"),
    ).toBe("true");
    cleanup();
    vi.mocked(api.summaryRange).mockClear();
    renderOverview("/?range=24h");
    await screen.findByRole("heading", { level: 1 });
    expect(api.summaryRange).toHaveBeenCalledWith("24h");
    expect(
      screen.getByRole("tab", { name: "24 h" }).getAttribute("aria-selected"),
    ).toBe("true");
  });

  it("has an h1 and the enrolled / bundle subtitle", async () => {
    renderOverview();
    const h1 = await screen.findByRole("heading", { level: 1 });
    expect(h1.textContent).toContain("Your data is");
    expect(
      await screen.findByText(/10 devices enrolled · policy bundle v7/),
    ).toBeTruthy();
  });

  it("says 'would have been stopped' while nothing enforces", async () => {
    renderOverview();
    expect(
      await screen.findByText(/17 events would have been stopped/),
    ).toBeTruthy();
  });

  it("says 'blocked' when a device enforces", async () => {
    vi.mocked(api.enforcementCapability).mockResolvedValue({
      in_enforce: 2,
      blocking: 2,
      silent: 0,
      monitoring: 6,
    });
    renderOverview();
    expect(await screen.findByText(/17 events were blocked/)).toBeTruthy();
  });

  it("shows the five stat tiles with every figure", async () => {
    renderOverview();
    await screen.findByRole("heading", { level: 1 });
    const row = screen.getByRole("group", { name: "Key numbers" });
    const text = () => row.textContent ?? "";
    await vi.waitFor(() => expect(text()).toContain("8/10"));
    expect(text()).toContain("New incidents");
    expect(text()).toContain("4 opened last 24 hours · 3 under investigation");
    expect(text()).toContain("Would block today");
    expect(text()).toContain("of 1,234 events · fleet is monitoring");
    expect(text()).toContain("Overdue");
    expect(text()).toContain("past SLA, still open");
    expect(text()).toContain("Devices reporting");
    expect(text()).toContain("some have not checked in");
    expect(text()).toContain("Quarantined");
    expect(text()).toContain("no contact for 60 days");
  });

  it("restores the four posture cards, each a link", async () => {
    renderOverview();
    // "Devices protected" is also the mockup's KPI strip cell under the
    // hero; the posture card is the one in the posture row.
    const all = await screen.findAllByRole("link", {
      name: /Devices protected/,
    });
    const devices = all.find((a) => a.classList.contains("posture-card"))!;
    expect(devices.getAttribute("href")).toBeTruthy();
    expect(screen.getByRole("link", { name: /Policies enforcing/ })).toBeTruthy();
    expect(
      screen.getByRole("link", { name: /Incidents within SLA/ }),
    ).toBeTruthy();
  });

  it("leads with the mockup's KPI strip under the hero", async () => {
    renderOverview();
    const strip = await screen.findByRole("group", { name: "Key figures" });
    const labels = Array.from(strip.querySelectorAll("[data-kpi]")).map((a) =>
      a.getAttribute("data-kpi"),
    );
    expect(labels).toEqual(["events", "protected", "mttr", "exceptions"]);
    // Not measured by the server: an honest dash, never an invented figure.
    expect(strip.querySelector('[data-kpi="mttr"]')!.textContent).toContain("—");
  });

  it("counts open incidents from the server and splits them by risk", async () => {
    renderOverview();
    const bar = await screen.findByRole("img", {
      name: "Critical 3, High 4, Medium 3, Low 2",
    });
    const card = bar.closest(".card") as HTMLElement;
    // 9 new + 3 investigating or waiting, from the summary.
    expect(within(card).getByText("12")).toBeTruthy();
    expect(card.textContent).toContain("1 overdue");
  });

  it("restores the Protection card and its no-policies warning", async () => {
    renderOverview();
    const title = await screen.findByRole("heading", { name: "Protection" });
    const card = title.closest(".card") as HTMLElement;
    expect(card.textContent).toContain("Enabled policies");
    expect(card.textContent).toContain("v7");
    expect(card.textContent).toContain("Resolved this week");
    expect(card.textContent).toContain("Fleet mode");
    await vi.waitFor(() =>
      expect(card.textContent).toContain("Emergency stop"),
    );
    expect(card.textContent).toContain("No policies are enabled");
    expect(
      within(card).getByRole("link", { name: "Review & publish" }),
    ).toBeTruthy();
  });

  it("offers 'Review policies →' to every role once a policy is on", async () => {
    vi.mocked(api.summaryRange).mockResolvedValue({
      ...summary,
      policies_enabled: 2,
    } as never);
    render(
      <MemoryRouter>
        <Dashboard
          session={{ ...session, role: "analyst" } as SessionInfo}
          onUnauthenticated={() => {}}
        />
      </MemoryRouter>,
    );
    expect(
      await screen.findByRole("link", { name: "Review policies →" }),
    ).toBeTruthy();
  });

  it("lists the 8 newest new incidents with risk, channel and last seen", async () => {
    renderOverview();
    const title = await screen.findByRole("heading", {
      name: "Newest open incidents",
    });
    const card = title.closest(".card") as HTMLElement;
    await vi.waitFor(() =>
      expect(within(card).getAllByRole("row")).toHaveLength(9),
    );
    for (const h of ["Risk", "User", "Channel", "Events", "Last seen"])
      expect(within(card).getByRole("columnheader", { name: h })).toBeTruthy();
    // The investigating incident is not "new", so it is not listed.
    expect(card.textContent).not.toContain("user0@");
  });

  it("opens an incident from the Overview: the Newest rows and the table rows link to it (O2)", async () => {
    renderOverview();
    const title = await screen.findByRole("heading", { name: "Open incidents" });
    const card = title.closest(".card") as HTMLElement;
    await vi.waitFor(() =>
      expect(card.querySelector('[data-slot="newest-open"]')).not.toBeNull(),
    );
    const links = within(
      card.querySelector('[data-slot="newest-open"]') as HTMLElement,
    ).getAllByRole("link");
    expect(links.length).toBeGreaterThan(0);
    expect(links.length).toBeLessThanOrEqual(3);
    expect(links[0]!.getAttribute("href")).toMatch(/^\/incidents\/.+/);
    const table = (
      await screen.findByRole("heading", { name: "Newest open incidents" })
    ).closest(".card") as HTMLElement;
    await vi.waitFor(() =>
      expect(within(table).getAllByRole("link", { name: /Open the incident of/ }).length).toBeGreaterThan(0),
    );
  });

  it("keeps the five stat tiles of the old Home, without repeating the requests cell (OV3)", async () => {
    renderOverview();
    await screen.findByText("Quarantined");
    const strip = screen.getByRole("group", { name: "Key numbers" });
    expect(strip.children).toHaveLength(5);
    expect(strip.textContent).not.toContain("Exception requests");
  });

  it("gives every Needs-you row its label chip", async () => {
    renderOverview();
    const title = await screen.findByRole("heading", {
      name: "Needs your attention",
    });
    const card = title.closest(".card") as HTMLElement;
    await vi.waitFor(() => expect(card.textContent).toContain("Overdue"));
  });

  it("shows the emergency stop without opening a menu", async () => {
    renderOverview();
    const region = await screen.findByRole("region", {
      name: "Emergency stop",
    });
    expect(region.textContent).toContain("Not engaged");
    expect(
      within(region).getByRole("button", { name: "Engage emergency stop…" }),
    ).toBeTruthy();
  });

  it("puts the server's message on the load error", async () => {
    vi.mocked(api.summaryRange).mockRejectedValue(new Error("database is down"));
    renderOverview();
    const alert = await screen.findByRole("alert", {
      name: "Couldn't load the overview",
    });
    expect(alert.textContent).toContain("database is down");
  });
});

describe("topDestinations", () => {
  it("sums the data-flow edges per destination, biggest first", () => {
    const edge = (channel: string, kind: string, events: number) => ({
      label: "aadhaar",
      channel,
      destination_kind: kind,
      events,
      blocked: 0,
      max_risk: 0,
      last_seen: "",
    });
    const top = topDestinations([
      edge("usb", "removable", 4),
      edge("browser_upload", "personal_cloud", 9),
      edge("usb", "removable", 7),
      edge("email", "external", 0),
    ]);
    expect(top.map((d) => d.events)).toEqual([11, 9]);
    expect(top[1]!.name).toContain("personal cloud");
  });
});

describe("Patch posture on the Overview", () => {
  const compliance = (over: Partial<PatchCompliance>): PatchCompliance => ({
    percent: 7,
    compliant: 1,
    total: 14,
    missing: 0,
    unknown: 13,
    not_reporting: 0,
    excepted: 0,
    approved_packages: 0,
    kev_outstanding: 0,
    reboot_pending: 0,
    freshness_hours: 24,
    computed_at: new Date().toISOString(),
    ...over,
  });

  function renderWithPatcher() {
    vi.mocked(api.patchNeeded).mockResolvedValue({
      approved_packages: [],
      needed: [],
    } as never);
    return render(
      <PlanContext.Provider
        value={{
          account: { products: { patcher: { core: true } } } as never,
          isOwner: true,
        }}
      >
        <MemoryRouter>
          <Dashboard session={session} onUnauthenticated={() => {}} />
        </MemoryRouter>
      </PlanContext.Provider>,
    );
  }

  async function patchCard() {
    const h = await screen.findByRole("heading", { name: "Patch posture" });
    return h.closest(".card") as HTMLElement;
  }

  it("gives no percentage with an empty catalogue, as the Patch compliance tile and /patches do", async () => {
    vi.mocked(patchLiveApi.compliance).mockResolvedValue(compliance({}));
    renderWithPatcher();
    const card = await patchCard();
    await within(card).findByText("No catalogue yet");
    expect(card.textContent).not.toContain("7%");
    expect(card.textContent).not.toContain("fully patched");
    expect(card.textContent).toContain(
      "There is no approved patch to be missing yet: the catalogue is empty.",
    );
  });

  it("still gives the figure once a patch is approved", async () => {
    vi.mocked(patchLiveApi.compliance).mockResolvedValue(
      compliance({ approved_packages: 3 }),
    );
    renderWithPatcher();
    const card = await patchCard();
    expect(await within(card).findByText("1 of 14 fully patched")).toBeTruthy();
    expect(card.textContent).toContain("7%");
  });
});

describe("What your fleet can block", () => {
  async function card() {
    const h = await screen.findByRole("heading", { name: "What your fleet can block" });
    return h.closest(".card") as HTMLElement;
  }

  it("says a Monitor fleet blocks nothing, rather than that nothing has checked in", async () => {
    renderOverview();
    const c = await card();
    await within(c).findByText("No device is set to Enforce, so nothing is blocked.");
    expect(c.textContent).toContain("8 devices are in Monitor mode and only record.");
    expect(c.textContent).not.toContain("nothing has checked in");
  });

  it("counts the devices set to Enforce, with those that have not reported", async () => {
    vi.mocked(api.enforcementCapability).mockResolvedValue({
      in_enforce: 5,
      blocking: 3,
      silent: 1,
      monitoring: 2,
    });
    renderOverview();
    const c = await card();
    await within(c).findByText("Set to Enforce");
    expect(within(c).getByRole("img").getAttribute("aria-label")).toBe(
      "3 of 5 devices set to Enforce can block; 1 only record; 1 not reported yet",
    );
    expect(c.textContent).toContain("Not reported yet");
    expect(c.textContent).toContain("2 devices are in Monitor mode and only record.");
  });
});

describe("the hero before the fleet counts are known", () => {
  it("says it is checking, not 'waiting for your first device', while /home loads", async () => {
    vi.mocked(api.home).mockImplementation(() => new Promise(() => {}));
    renderOverview();
    const h1 = await screen.findByRole("heading", { level: 1 });
    expect(h1.textContent).not.toContain("waiting for your first device");
    expect(h1.textContent).not.toContain("Your data is");
    expect(screen.getByText("Checking how many devices are protected…")).toBeTruthy();
    expect(
      screen.getByRole("img", { name: "Devices protected: not known yet" }),
    ).toBeTruthy();
    // The KPI strip's cell says nothing it does not know: no "0 / 0".
    const cell = document.querySelector('[data-kpi="protected"]')!;
    expect(cell.textContent).toContain("—");
    expect(cell.textContent).not.toContain("0 / 0");
  });

  it("says it couldn't read the counts when /home fails", async () => {
    vi.mocked(api.home).mockRejectedValue(new Error("home unavailable"));
    renderOverview();
    expect(
      await screen.findByText(/Couldn't read how many devices are protected/),
    ).toBeTruthy();
    expect(screen.getByRole("heading", { level: 1 }).textContent).not.toContain(
      "waiting for your first device",
    );
    const cell = document.querySelector('[data-kpi="protected"]')!;
    expect(cell.textContent).toContain("—");
    expect(cell.textContent).not.toContain("/ 0");
  });
});

describe("the KPI strip's cells", () => {
  const base = {
    summary: { ...summary, range: "7d" } as never,
    protectedCount: 6,
    fleetCount: 9,
    reporting: 8,
    enrolled: 10,
    now: Date.now(),
  };

  it("opens Events on the strip's chosen range from Sensitive events", () => {
    const events = kpiStripCells(base).find((c) => c.key === "events")!;
    expect(events.to).toBe("/events?range=7d");
    const day = kpiStripCells({
      ...base,
      summary: { ...summary, range: "24h" } as never,
    }).find((c) => c.key === "events")!;
    expect(day.to).toBe("/events?range=24h");
  });

  it("compares with the previous period for 7 and 30 days, in words when there is no base (O10)", () => {
    const foot = (over: object, key: string) => {
      const c = kpiStripCells({ ...base, summary: { ...summary, ...over } as never })
        .find((x) => x.key === key)!;
      render(<MemoryRouter>{c.foot}</MemoryRouter>);
      const text = document.body.textContent;
      cleanup();
      return text;
    };
    expect(foot({ range: "7d", events_day: 12, events_prev: 10 }, "events")).toBe(
      "+20% vs previous 7 days",
    );
    expect(foot({ range: "30d", events_day: 5, events_prev: 10 }, "events")).toBe(
      "−50% vs previous 30 days",
    );
    expect(foot({ range: "7d", events_day: 42, events_prev: 0 }, "events")).toBe(
      "last 7 days · none in the previous 7 days",
    );
    expect(
      foot({ range: "7d", mttr_hours: 32, mttr_hours_prev: 20, incidents_resolved: 2 }, "mttr"),
    ).toBe("+12 h vs previous 7 days");
    expect(
      foot({ range: "30d", mttr_hours: 32, mttr_hours_prev: null, incidents_resolved: 2 }, "mttr"),
    ).toBe("2 resolved last 30 days · none in the previous 30 days");
  });

  it("shows protected of the fleet only once the fleet figures are real", () => {
    const ready = kpiStripCells({ ...base, fleetState: "ready" });
    const p = ready.find((c) => c.key === "protected")!;
    expect(`${p.value}${p.unit}`).toBe("6 / 9");
    for (const state of ["loading", "failed"] as const) {
      const c = kpiStripCells({ ...base, protectedCount: 0, fleetCount: 0, fleetState: state })
        .find((x) => x.key === "protected")!;
      expect(c.value).toBe("—");
      expect(c.unit).toBeUndefined();
    }
  });
});

describe("the Overview with the p1 server gaps", () => {
  const posture = {
    score: 58, max: 100, band: "partly protected",
    formula: "Out of 100: four equal parts of 25 points.",
    factors: [
      { key: "devices", label: "Devices protected", points: 16, max: 25, numerator: 9, denominator: 14, percent: 64, measured: true, detail: "", actionable: true },
      { key: "policies", label: "Policies enforcing", points: 0, max: 25, numerator: 0, denominator: 4, percent: 0, measured: true, detail: "", actionable: true },
      { key: "sla", label: "Incidents within SLA", points: 17, max: 25, numerator: 4, denominator: 6, percent: 67, measured: true, detail: "", actionable: true },
      { key: "patches", label: "Patch compliance", points: 25, max: 25, numerator: 3, denominator: 3, percent: 100, measured: true, detail: "", actionable: true },
    ],
    quick_wins: [
      { key: "policies", label: "Policies enforcing", gain: 25, action: "" },
      { key: "devices", label: "Devices protected", gain: 9, action: "" },
    ],
    previous: 52, previous_on: "2026-11-21", change: 6,
    history: [
      { day: "a", score: null, devices_protected: null, devices_fleet: null, live: false },
      { day: "b", score: 50, devices_protected: 7, devices_fleet: 14, live: false },
      { day: "c", score: 58, devices_protected: 9, devices_fleet: 14, live: true },
    ],
    requests_pending_series: [0, 1, 1, 2, 1, 0, 1],
    computed_at: "",
  };

  it("draws the posture score, the week's change and the quick-win clause", async () => {
    vi.mocked(p1Api.posture).mockResolvedValue(posture as never);
    renderOverview();
    expect(await screen.findByRole("img", { name: "Security posture 58 out of 100" })).toBeTruthy();
    expect(screen.getByTestId("posture-grade").textContent).toBe("Up 6 points this week");
    expect(screen.getByRole("heading", { level: 1 }).textContent).toContain("partly protected");
    expect(document.body.textContent).toContain(
      "Bringing policies enforcing and devices protected to full would lift your score to 92.",
    );
  });

  it("splits the chart by channel, with the change against the previous period", async () => {
    vi.mocked(api.summaryRange).mockResolvedValue({
      ...summary,
      range: "7d",
      events_day: 12,
      events_series: [0, 0, 0, 0, 0, 2, 10],
      events_series_by_channel: {
        browser: [0, 0, 0, 0, 0, 1, 4],
        email: [0, 0, 0, 0, 0, 1, 2],
        usb: [0, 0, 0, 0, 0, 0, 3],
        cloud: [0, 0, 0, 0, 0, 0, 0],
        ai: [0, 0, 0, 0, 0, 0, 1],
        other: [0, 0, 0, 0, 0, 0, 0],
      },
      events_series_prev: [0, 0, 0, 0, 0, 5, 5],
      events_prev: 10,
      mttr_hours: 18.2,
      mttr_hours_prev: 24,
      mttr_series: [null, null, null, null, null, 20, 18],
      incidents_resolved: 3,
    } as never);
    renderOverview("/?range=7d");
    expect(await screen.findByRole("button", { name: /Browser: shown/ })).toBeTruthy();
    // No "Other" chip while it carries nothing.
    expect(screen.queryByRole("button", { name: /Other: shown/ })).toBeNull();
    expect(document.body.textContent).toContain("↑ 20% vs previous 7 days");
    const events = document.querySelector('[data-kpi="events"]')!;
    expect(events.textContent).toContain("+20%");
    const mttr = document.querySelector('[data-kpi="mttr"]')!;
    expect(mttr.textContent).toContain("18 h");
    expect(mttr.textContent).toContain("−6 h");
  });

  it("lists where data tried to go and what each OS can block", async () => {
    vi.mocked(p1Api.topDestinations).mockResolvedValue({
      range: "24h", total: 4,
      destinations: [
        { channel: "usb", kind: "removable", detail: "SanDisk Ultra 64GB", label: "SanDisk Ultra 64GB", count: 3 },
        { channel: "cloud_sync", kind: "personal", detail: "Dropbox", label: "Dropbox", count: 1 },
      ],
    });
    vi.mocked(p1Api.enforcementByOS).mockResolvedValue({
      by_os: [
        { os: "windows", devices: 12, can_block: 0, records_only: 12, in_enforce: 0, monitoring: 12, reason: "Windows agents cannot block yet." },
        { os: "linux", devices: 2, can_block: 2, records_only: 0, in_enforce: 0, monitoring: 2 },
      ],
    });
    renderOverview();
    const row = await screen.findByRole("link", { name: /USB · SanDisk Ultra 64GB/ });
    expect(row.getAttribute("href")).toBe("/events?range=7d&channel=usb&to=SanDisk+Ultra+64GB");
    expect(screen.getByText("Dropbox · personal")).toBeTruthy();
    expect(await screen.findByRole("heading", { name: "What each OS can block" })).toBeTruthy();
    expect(screen.getByRole("img", { name: "Windows: 0 of 12 devices can block; 12 only record" })).toBeTruthy();
    expect(screen.getByRole("img", { name: "Linux: 2 of 2 devices can block; 0 only record" })).toBeTruthy();
  });
});

describe("People with the most risk (G4)", () => {
  const card = async () =>
    (await screen.findByRole("heading", { name: "People with the most risk" })).closest(".card") as HTMLElement;

  it("ranks people as the server sends them and opens their incidents", async () => {
    vi.mocked(p1Api.peopleRisk).mockResolvedValue({
      range: "24h", pseudonymous: false,
      formula: "Each person's score is the sum of the risk scores of their incidents.",
      people: [
        { user_ref: "ravi.k@acme.in", display: "ravi.k@acme.in", score: 438, events: 31, incidents: 6 },
        { user_ref: "sanjay.b@acme.in", display: "sanjay.b@acme.in", score: 120, events: 4, incidents: 1 },
      ],
    });
    renderOverview();
    const c = await card();
    const row = await within(c).findByRole("link", { name: /ravi\.k@acme\.in/ });
    expect(row.getAttribute("href")).toBe("/incidents?status=all&user=ravi.k%40acme.in");
    expect(row.textContent).toContain("438");
    expect(row.textContent).toContain("6 incidents · 31 events");
    expect(c.textContent).toContain("pseudonyms off");
  });

  it("shows pseudonyms as pseudonyms", async () => {
    vi.mocked(p1Api.peopleRisk).mockResolvedValue({
      range: "24h", pseudonymous: true, formula: "f",
      people: [{ user_ref: "User 3F2A1C", display: "User 3F2A1C", user_pseudonymous: true, score: 70, events: 1, incidents: 1 }],
    });
    renderOverview();
    const c = await card();
    const row = await within(c).findByRole("link", { name: /User 3F2A1C/ });
    expect(row.getAttribute("href")).toBe("/incidents?status=all&user=User+3F2A1C");
    expect(c.textContent).toContain("pseudonyms on");
  });

  it("says the role can't see it when the server refuses", async () => {
    const { ApiError } = await import("../lib/api");
    vi.mocked(p1Api.peopleRisk).mockRejectedValue(new ApiError(403, "insufficient permissions"));
    renderOverview();
    const c = await card();
    expect(await within(c).findByText("Your role can't see people with the most risk.")).toBeTruthy();
  });
});
