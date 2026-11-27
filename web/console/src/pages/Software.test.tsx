// @vitest-environment jsdom
// The pre-revamp Software behaviour the revamp must keep: the name search
// (named for what the server matches), each device's last seen, the devices
// for each app on a phone, and the server's message on a failed load.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return { ...actual, api: { ...actual.api, software: vi.fn() } };
});

import { api, type SoftwareRow } from "../lib/api";
import { Software } from "./Software";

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
