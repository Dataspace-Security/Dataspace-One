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
import { MemoryRouter } from "react-router-dom";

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
    device({ ID: "d2", Hostname: "mac-01", OS: "darwin", OSVersion: "23.5.0", ExtensionOK: true }),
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

function renderPage() {
  return render(
    <MemoryRouter initialEntries={["/devices"]}>
      <Devices session={session as never} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );
}

describe("Devices table (L3)", () => {
  it("names the system, keeps hostnames on one line and drops the narrow-screen columns", async () => {
    renderPage();
    const host = await screen.findByRole("button", { name: "ACME-BLR-002" });
    expect(host.className).toContain("whitespace-nowrap");
    const row = host.closest("tr")!;
    expect(within(row).getByText("Windows 11")).toBeTruthy();
    expect(row.textContent).not.toContain("10.0.22631");
    expect(
      within(screen.getByRole("button", { name: "mac-01" }).closest("tr")!).getByText(
        "macOS 14",
      ),
    ).toBeTruthy();
    // In a narrow table Detection and the ring go; the drawer has both.
    for (const name of ["Detection", "Ring"]) {
      expect(screen.getByRole("columnheader", { name }).className).toContain(
        "@max-[52rem]:hidden",
      );
    }
  });

  it("scrolls sideways when every column is shown, so Agent, Bundle and Enrolled stay reachable", async () => {
    renderPage();
    const host = await screen.findByRole("button", { name: "ACME-BLR-002" });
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
      (await screen.findAllByText(/Uploads and pastes on this device are not inspected/))
        .length,
    ).toBeGreaterThan(0);
  });
});

describe("Quarantine notice (T-2)", () => {
  it("is a quiet card with an orange tile", async () => {
    renderPage();
    const title = await screen.findByText("1 device has not checked in for 60 days.");
    const card = title.closest("[data-slot=notice-card]")!;
    expect(card).toBeTruthy();
    expect(card.querySelector("[data-slot=icon-tile]")!.getAttribute("data-tone")).toBe(
      "orange",
    );
  });
});

describe("Device drawer (L7)", () => {
  it("opens as a fixed 480 px sheet over an overlay, and Escape closes it", async () => {
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "ACME-BLR-002" }));
    const sheet = await screen.findByRole("dialog", { name: "Device: ACME-BLR-002" });
    expect(sheet.className).toContain("fixed");
    expect(sheet.className).toContain("sm:w-[480px]");
    expect(sheet.getAttribute("aria-modal")).toBe("true");
    const overlay = sheet.previousElementSibling as HTMLElement;
    expect(overlay.className).toContain("fixed inset-0");
    expect(overlay.className).toContain("bg-overlay");
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "Device: ACME-BLR-002" })).toBeNull();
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
      const host = await screen.findByRole("button", { name: "ACME-BLR-002" });
      const row = host.closest("tr")!;
      // The card's meta line (system · ring · last seen), not a control.
      fireEvent.click(within(row).getByText(/Windows/));
      expect(
        await screen.findByRole("dialog", { name: "Device: ACME-BLR-002" }),
      ).toBeTruthy();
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
      const host = await screen.findByRole("button", { name: "ACME-BLR-002" });
      const row = host.closest("tr")!;
      const menu = within(row).getAllByRole("button").find((b) => b !== host)!;
      fireEvent.click(menu);
      expect(screen.queryByRole("dialog", { name: "Device: ACME-BLR-002" })).toBeNull();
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
    const row = (await screen.findByRole("button", { name: "gone-01" })).closest(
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
    const live = screen.getByRole("button", { name: "ACME-BLR-002" }).closest("tr")!;
    expect(live.getAttribute("data-uninstalled")).toBe("false");
    expect(within(live).getByText("delivered")).toBeTruthy();
  });
});

describe("Quarantine in the row (D-2)", () => {
  it("is a warning chip naming the 60 days, not red text", async () => {
    renderPage();
    const row = (await screen.findByRole("button", { name: "mac-01" })).closest(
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
