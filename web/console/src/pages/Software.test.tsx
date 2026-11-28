// @vitest-environment jsdom
// The pre-revamp Software behaviour the revamp must keep: the name search
// (named for what the server matches), each device's last seen, the devices
// for each app on a phone, and the server's message on a failed load.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: { ...actual.api, software: vi.fn(), devices: vi.fn() },
  };
});

import { api, type SoftwareRow } from "../lib/api";
import { Software, scannedToday } from "./Software";

const now = Date.now();
const rows: SoftwareRow[] = [
  {
    id: "1",
    device_id: "d1",
    hostname: "laptop-one",
    name: "Chrome",
    version: "120",
    publisher: "Google",
    first_seen: new Date(now - 10 * 86_400_000).toISOString(),
    last_seen: new Date(now - 2 * 86_400_000).toISOString(),
  },
  {
    id: "2",
    device_id: "d2",
    hostname: "laptop-two",
    name: "Chrome",
    version: "121",
    publisher: "Google",
    first_seen: new Date(now - 5 * 86_400_000).toISOString(),
    last_seen: new Date(now - 3 * 86_400_000).toISOString(),
  },
];

function viewport(phone: boolean) {
  vi.stubGlobal(
    "matchMedia",
    (query: string) =>
      ({
        matches: phone && query.includes("max-width"),
        media: query,
        addEventListener: () => {},
        removeEventListener: () => {},
      }) as unknown as MediaQueryList,
  );
}

function page() {
  return render(
    <TooltipProvider>
      <MemoryRouter>
        <Software onUnauthenticated={() => {}} />
      </MemoryRouter>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  vi.mocked(api.software).mockResolvedValue(rows);
  vi.mocked(api.devices).mockResolvedValue([
    { ID: "d1", OS: "windows" },
    { ID: "d2", OS: "linux" },
  ] as never);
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
  vi.clearAllMocks();
});

describe("Software", () => {
  it("searches by name only, and says so", async () => {
    viewport(false);
    page();
    const box = await screen.findByRole("searchbox", {
      name: "Search installed software by name",
    });
    expect(box.getAttribute("placeholder") ?? "").not.toMatch(/publisher/i);
  });

  it("lists every device with version, first and last seen on desktop, with no menu to open", async () => {
    viewport(false);
    page();
    const devices = await screen.findAllByTestId("software-device");
    expect(devices).toHaveLength(2);
    expect(devices[0]!.textContent).toMatch(/laptop-one/);
    expect(devices[0]!.textContent).toMatch(/120/);
    expect(devices[0]!.textContent).toMatch(/first seen 10d ago/);
    expect(devices[0]!.textContent).toMatch(/last seen 2d ago/);
    expect(screen.getByRole("columnheader", { name: /Installed on/ })).toBeTruthy();
  });

  it("lists every device with its last seen on a phone", async () => {
    viewport(true);
    page();
    const devices = await screen.findAllByTestId("software-device");
    expect(devices).toHaveLength(2);
    expect(devices[0]!.textContent).toMatch(/laptop-one/);
    expect(devices[0]!.textContent).toMatch(/last seen 2d ago/);
    expect(devices[1]!.textContent).toMatch(/laptop-two/);
  });

  it("shows the server's message when the inventory fails to load", async () => {
    viewport(false);
    vi.mocked(api.software).mockRejectedValue(new Error("inventory offline"));
    page();
    expect(await screen.findByText("inventory offline")).toBeTruthy();
    // The search stays usable while the error stands.
    expect(
      screen.getByRole("searchbox", { name: "Search installed software by name" }),
    ).toBeTruthy();
  });
});

describe("Software (software.html)", () => {
  it("links each device to its Device 360 and folds a long device list", async () => {
    viewport(false);
    const many: SoftwareRow[] = ["a", "b", "c", "d"].map((h, i) => ({
      ...rows[0]!,
      id: String(i),
      device_id: `x${i}`,
      hostname: h,
    }));
    vi.mocked(api.software).mockResolvedValue(many);
    page();
    const first = await screen.findAllByTestId("software-device");
    expect(first).toHaveLength(2);
    expect(within(first[0]!).getByRole("link").getAttribute("href")).toBe(
      "/devices/x0?tab=software",
    );
    fireEvent.click(screen.getByRole("button", { name: "Show all 4 devices" }));
    expect(screen.getAllByTestId("software-device")).toHaveLength(4);
  });

  it("filters apps by the OS of the devices they are on", async () => {
    viewport(false);
    vi.mocked(api.software).mockResolvedValue([
      rows[0]!,
      { ...rows[1]!, id: "3", name: "Zoom Workplace", publisher: "Zoom" },
    ]);
    page();
    await screen.findByText("Zoom Workplace");
    fireEvent.pointerDown(screen.getByRole("button", { name: /^OS/ }), { button: 0, ctrlKey: false });
    fireEvent.click(await screen.findByRole("menuitemcheckbox", { name: /Windows/ }));
    expect(screen.queryByText("Zoom Workplace")).toBeNull();
    expect(screen.getAllByText("Chrome").length).toBeGreaterThan(0);
  });

  it("counts the devices whose scan arrived today", () => {
    const now = new Date();
    expect(
      scannedToday(
        [
          { ...rows[0]!, last_seen: now.toISOString() },
          { ...rows[1]!, last_seen: new Date(now.getTime() - 3 * 86_400_000).toISOString() },
        ],
        now,
      ).size,
    ).toBe(1);
  });
});
