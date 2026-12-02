// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";

// Everything the page and its drawer sections ask for stays pending unless a
// test gives it an answer: the page renders its loading states, not errors.
const answers: Record<string, unknown> = {};
vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  const api = new Proxy(
    {},
    {
      get: (_t, name: string) => () =>
        name in answers
          ? Promise.resolve(answers[name])
          : new Promise(() => {}),
    },
  );
  return {
    ...actual,
    api,
    request: () => new Promise(() => {}),
  };
});

import { Devices } from "./Devices";

const session = {
  user_id: "u",
  tenant_id: "t",
  email: "admin@acme.in",
  role: "admin",
  may_view_evidence: false,
};

function device(over: Record<string, unknown>) {
  return {
    ID: "d1",
    TenantID: "t",
    MachineID: "m1",
    Hostname: "ACME-BLR-002",
    OS: "windows",
    OSVersion: "10.0.22631",
    AgentVersion: "1.4.0",
    Mode: "monitor",
    BundleVersion: 3,
    RolloutRing: 2,
    RingPinned: false,
    EnrolledAt: "2026-11-01T00:00:00Z",
    LastSeenAt: new Date().toISOString(),
    ExtensionOK: false,
    ShimHealthy: false,
    ContentVersion: 0,
    ContentRejected: false,
    SpoolDepth: 0,
    SpoolBytes: 0,
    EventsDropped: 0,
    InsecureTransport: false,
    UserMode: false,
    ...over,
  };
}

beforeEach(() => {
  for (const k of Object.keys(answers)) delete answers[k];
  answers.devices = [
    device({}),
    device({
      ID: "d2",
      Hostname: "mac-01",
      OS: "darwin",
      OSVersion: "23.5.0",
      ExtensionOK: true,
    }),
  ];
  answers.quarantinedDevices = [device({ ID: "d2" })];
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function Where() {
  const l = useLocation();
  return <div data-testid="where">{l.pathname + l.search}</div>;
}

function renderPage(at = "/devices") {
  return render(
    <MemoryRouter initialEntries={[at]}>
      <Routes>
        <Route
          path="/devices"
          element={
            <Devices session={session as never} onUnauthenticated={() => {}} />
          }
        />
        <Route path="/devices/:id" element={<Where />} />
      </Routes>
    </MemoryRouter>,
  );
}

describe("Devices table (L3)", () => {
  it("names the system, keeps hostnames on one line and drops the narrow-screen columns", async () => {
    renderPage();
    const host = await screen.findByRole("link", { name: "ACME-BLR-002" });
    expect(host.className).toContain("whitespace-nowrap");
    const row = host.closest("tr")!;
    expect(within(row).getByText("Windows 11")).toBeTruthy();
    expect(row.textContent).not.toContain("10.0.22631");
    expect(
      within(
        screen.getByRole("link", { name: "mac-01" }).closest("tr")!,
      ).getByText("macOS 14"),
    ).toBeTruthy();
    // In a narrow table Detection and the ring go; Device 360 has both.
    for (const name of ["Detection", "Ring"]) {
      expect(screen.getByRole("columnheader", { name }).className).toContain(
        "@max-[52rem]:hidden",
      );
    }
  });

  it("scrolls sideways when every column is shown, so Agent, Bundle and Enrolled stay reachable", async () => {
    renderPage();
    const host = await screen.findByRole("link", { name: "ACME-BLR-002" });
    const wrap = host.closest(".table-wrap")!;
    const cls = wrap.className.split(/\s+/);
    expect(cls).toContain("overflow-x-auto");
    expect(cls).not.toContain("overflow-hidden");
  });

  it("puts what no extension means in a tooltip, not a second line", async () => {
    renderPage();
    const chip = await screen.findByText("no extension");
    expect(chip.closest("td")!.textContent).toBe("no extension");
    await act(async () => {
      fireEvent.focus(chip);
    });
    expect(
      (
        await screen.findAllByText(
          /Uploads and pastes on this device are not inspected/,
        )
      ).length,
    ).toBeGreaterThan(0);
  });
});

describe("Quarantine notice (T-2)", () => {
  it("is a quiet card with an orange tile", async () => {
    renderPage();
    const title = await screen.findByText(
      "1 device has not checked in for 60 days.",
    );
    const card = title.closest("[data-slot=notice-card]")!;
    expect(card).toBeTruthy();
    expect(
      card.querySelector("[data-slot=icon-tile]")!.getAttribute("data-tone"),
    ).toBe("orange");
  });
});

describe("Row opens Device 360 (devices.html)", () => {
  it("opens /devices/:id from a click anywhere on the row, with no drawer", async () => {
    renderPage();
    const host = await screen.findByRole("link", { name: "ACME-BLR-002" });
    // A real link, so middle-click and ⌘-click open a new tab.
    expect(host.getAttribute("href")).toBe("/devices/d1");
    const row = host.closest("tr")!;
    fireEvent.click(within(row).getByText("Windows 11"));
    expect((await screen.findByTestId("where")).textContent).toBe(
      "/devices/d1",
    );
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByText("Open device page")).toBeNull();
  });

  it("leaves the checkbox and the row menu to their own job", async () => {
    renderPage();
    const host = await screen.findByRole("link", { name: "ACME-BLR-002" });
    const row = host.closest("tr")!;
    fireEvent.click(within(row).getByRole("checkbox"));
    fireEvent.click(within(row).getByRole("button", { name: /actions/i }));
    expect(screen.queryByTestId("where")).toBeNull();
  });

  it("redirects an old ?device=<id> link to the device's page", async () => {
    renderPage("/devices?device=d2");
    expect((await screen.findByTestId("where")).textContent).toBe(
      "/devices/d2",
    );
  });
});

describe("Person column (GB4)", () => {
  it("shows the reported user and an honest dash where the agent reports none", async () => {
    answers.devices = [
      device({}),
      device({ ID: "d2", Hostname: "mac-01", OS: "darwin" }),
    ];
    answers.quarantinedDevices = [];
    const facts = {
      facts: [
        {
          device_id: "d1",
          reported: true,
          primary_user: "sanjay.b",
          ip_address: "",
          disk_encryption: "",
          disk_encryption_method: "",
          disk_free_bytes: 0,
          disk_total_bytes: 0,
        },
      ],
    };
    const api = await import("../lib/api");
    vi.spyOn(api, "request").mockImplementation(((path: string) =>
      path === "/api/v1/devices/facts"
        ? Promise.resolve(facts)
        : new Promise(() => {})) as never);
    renderPage();
    const row = (
      await screen.findByRole("link", { name: "ACME-BLR-002" })
    ).closest("tr")!;
    await vi.waitFor(() =>
      expect(row.querySelector('td[data-label="Person"]')!.textContent).toBe(
        "sanjay.b",
      ),
    );
    const other = screen.getByRole("link", { name: "mac-01" }).closest("tr")!;
    expect(other.querySelector('td[data-label="Person"]')!.textContent).toBe(
      "—",
    );
  });
});

describe("Phone cards (QA5)", () => {
  it("opens the device when the card is tapped anywhere, not only on the hostname", async () => {
    vi.stubGlobal("matchMedia", (query: string) => ({
      matches: query.includes("899.98px"),
      media: query,
      addEventListener: () => {},
      removeEventListener: () => {},
    }));
    try {
      renderPage();
      const host = await screen.findByRole("link", { name: "ACME-BLR-002" });
      const row = host.closest("tr")!;
      // The card's meta line (system · person · ring · last seen), not a control.
      fireEvent.click(within(row).getByText(/Windows/));
      expect((await screen.findByTestId("where")).textContent).toBe(
        "/devices/d1",
      );
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("leaves inner buttons to their own job", async () => {
    vi.stubGlobal("matchMedia", (query: string) => ({
      matches: query.includes("899.98px"),
      media: query,
      addEventListener: () => {},
      removeEventListener: () => {},
    }));
    try {
      renderPage();
      const host = await screen.findByRole("link", { name: "ACME-BLR-002" });
      const row = host.closest("tr")!;
      const menu = within(row)
        .getAllByRole("button")
        .find((b) => b !== host)!;
      fireEvent.click(menu);
      expect(screen.queryByTestId("where")).toBeNull();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe("Uninstalled device rows (CL-1c)", () => {
  it("show — for web channel, detection and delivery, and the row is muted", async () => {
    answers.devices = [
      device({}),
      device({
        ID: "d3",
        Hostname: "gone-01",
        ExtensionOK: true,
        UninstalledAt: "2026-11-20T00:00:00Z",
      }),
    ];
    answers.quarantinedDevices = [];
    renderPage();
    const row = (await screen.findByRole("link", { name: "gone-01" })).closest(
      "tr",
    )!;
    expect(row.getAttribute("data-uninstalled")).toBe("true");
    expect(within(row).queryByText("watched")).toBeNull();
    expect(within(row).queryByText("delivered")).toBeNull();
    for (const label of ["Web channel", "Detection", "Delivery"]) {
      expect(row.querySelector(`td[data-label="${label}"]`)!.textContent).toBe(
        "—",
      );
    }
    // A device still in the fleet keeps its live status.
    const live = screen
      .getByRole("link", { name: "ACME-BLR-002" })
      .closest("tr")!;
    expect(live.getAttribute("data-uninstalled")).toBe("false");
    expect(within(live).getByText("delivered")).toBeTruthy();
  });
});

describe("Quarantine in the row (D-2)", () => {
  it("is a warning chip naming the 60 days, not red text", async () => {
    renderPage();
    const row = (await screen.findByRole("link", { name: "mac-01" })).closest(
      "tr",
    )!;
    const chip = within(row).getByText("Not seen in 60 d");
    expect(chip.closest("[data-slot=status-chip]")).toBeTruthy();
    expect(chip.getAttribute("data-tone") ?? chip.className).toMatch(/warning/);
    expect(row.querySelector(".tile-note.attention")).toBeNull();
    await act(async () => {
      fireEvent.focus(chip);
    });
    expect(
      (await screen.findAllByText(/has not checked in for 60 days/)).length,
    ).toBeGreaterThan(0);
  });
});

describe("Header stat band", () => {
  it("shows only figures this page loads: devices not seen in 60 days, no invented protected or patch counts", async () => {
    renderPage();
    const band = await screen.findByTestId("devices-stat-band");
    expect(band.textContent).toContain("not seen in 60 d");
    expect(band.textContent).not.toMatch(/protected/i);
    expect(band.textContent).not.toMatch(/patch/i);
    // The coverage read is still out in this test, so its cell is left out
    // rather than shown as 0.
    expect(band.textContent).not.toContain("coverage gaps");
  });
});

describe("Header stat band, once the server answers", () => {
  it("shows the server's protected count, never an estimate", async () => {
    answers.home = {
      devices: [],
      counts: {
        live: 2,
        protected: 1,
        enforcing: 0,
        monitoring: 2,
        offline: 1,
        quarantined: 1,
        no_policies: 0,
        os_cannot_block: 0,
        emergency_stop: 0,
        uninstalled: 0,
      },
    };
    renderPage();
    const band = await screen.findByTestId("devices-stat-band");
    await vi.waitFor(() => expect(band.textContent).toContain("1/3"));
    expect(band.textContent).toContain("protected");
    // Without Patcher on the plan there is no patch figure at all.
    expect(band.textContent).not.toMatch(/patch/i);
  });
});

describe("Round-5 lows: less row noise and a stat band that filters", () => {
  const old = new Date(Date.now() - 5 * 86_400_000).toISOString();
  async function withRequests(map: Record<string, unknown>) {
    const api = await import("../lib/api");
    vi.spyOn(api, "request").mockImplementation(((path: string) =>
      path in map
        ? Promise.resolve(map[path])
        : new Promise(() => {})) as never);
  }

  it("hides the Person column while no device has reported who is signed in", async () => {
    answers.quarantinedDevices = [];
    await withRequests({ "/api/v1/devices/facts": { facts: [] } });
    renderPage();
    const row = (
      await screen.findByRole("link", { name: "ACME-BLR-002" })
    ).closest("tr")!;
    await vi.waitFor(() =>
      expect(screen.queryByRole("columnheader", { name: /Person/ })).toBeNull(),
    );
    expect(row.querySelector('td[data-label="Person"]')).toBeNull();
  });

  it("does not repeat 'not checking in' in Coverage when Status already says offline", async () => {
    answers.devices = [
      device({ ID: "d1", LastSeenAt: old }),
      device({ ID: "d2", Hostname: "mac-01", OS: "darwin", LastSeenAt: old }),
    ];
    answers.quarantinedDevices = [];
    await withRequests({
      "/api/v1/devices/coverage": {
        silent_hours: 24,
        live: 2,
        with_gaps: 2,
        by_kind: { silent: 2, no_extension: 1 },
        devices: [
          {
            device_id: "d1",
            hostname: "ACME-BLR-002",
            os: "windows",
            gaps: [{ kind: "silent" }],
          },
          {
            device_id: "d2",
            hostname: "mac-01",
            os: "darwin",
            gaps: [{ kind: "silent" }, { kind: "no_extension" }],
          },
        ],
      },
    });
    renderPage();
    const a = (
      await screen.findByRole("link", { name: "ACME-BLR-002" })
    ).closest("tr")!;
    await vi.waitFor(() =>
      expect(within(a).getByLabelText("Not checking in")).toBeTruthy(),
    );
    expect(within(a).queryByText("Not checking in")).toBeNull();
    const b = screen.getByRole("link", { name: "mac-01" }).closest("tr")!;
    const cov = b.querySelector('td[data-label="Coverage"]')!;
    expect(cov.textContent).not.toMatch(/checking in/i);
    expect(cov.textContent).not.toMatch(/\+1/);
  });

  it("makes the coverage-gap and not-seen cells filter the list", async () => {
    await withRequests({
      "/api/v1/devices/coverage": {
        silent_hours: 24,
        live: 2,
        with_gaps: 1,
        by_kind: { no_extension: 1 },
        devices: [
          {
            device_id: "d1",
            hostname: "ACME-BLR-002",
            os: "windows",
            gaps: [{ kind: "no_extension" }],
          },
        ],
      },
    });
    renderPage();
    const band = await screen.findByTestId("devices-stat-band");
    await vi.waitFor(() =>
      expect(
        within(band)
          .getByText("coverage gaps")
          .closest("a")!
          .getAttribute("href"),
      ).toBe("/devices?protection=gap"),
    );
    expect(
      within(band)
        .getByText(/not seen in/)
        .closest("a")!
        .getAttribute("href"),
    ).toBe("/devices?status=not_seen");
  });
});
