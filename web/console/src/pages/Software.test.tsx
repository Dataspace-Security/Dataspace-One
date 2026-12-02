// @vitest-environment jsdom
// The pre-revamp Software behaviour the revamp must keep (each device's
// first and last seen, the devices for each app on a phone, the server's
// message on a failed load), now from the server's per-app summary (GB5),
// with the search matching names and publishers (SW-4).
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";

vi.mock("../lib/api-p7", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p7")>("../lib/api-p7");
  return {
    ...actual,
    fleetApi: {
      ...actual.fleetApi,
      softwareSummary: vi.fn(),
      softwarePolicy: vi.fn(),
      putSoftwarePolicy: vi.fn(),
    },
  };
});

import type { SoftwareRow } from "../lib/api";
import {
  fleetApi,
  type SoftwareApp,
  type SoftwareSummary,
} from "../lib/api-p7";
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

/** The server's summary of per-device rows, as GET /software/summary. */
function summaryOf(
  list: SoftwareRow[],
  os: Record<string, string> = { d1: "windows", d2: "linux" },
): SoftwareSummary {
  const apps = new Map<string, SoftwareApp>();
  for (const r of list) {
    const k = `${r.name}|${r.publisher}`;
    let a = apps.get(k);
    if (!a) {
      a = {
        name: r.name,
        publisher: r.publisher ?? "",
        devices: 0,
        versions: [],
        newest: "",
        outdated: 0,
        oses: [],
        first_seen: r.first_seen,
        installs: [],
      };
      apps.set(k, a);
    }
    a.devices++;
    const v = a.versions.find((x) => x.version === r.version);
    if (v) v.devices++;
    else a.versions.push({ version: r.version ?? "", devices: 1 });
    const fam = os[r.device_id] ?? "windows";
    if (!a.oses.includes(fam)) a.oses.push(fam);
    a.installs.push({
      device_id: r.device_id,
      hostname: r.hostname ?? "",
      os: fam,
      version: r.version ?? "",
      first_seen: r.first_seen,
      last_seen: r.last_seen,
    });
  }
  return {
    apps: [...apps.values()],
    scan: { live: 2, reporting: 2, recent: 1 },
  };
}

function page(canEdit = false) {
  return render(
    <TooltipProvider>
      <MemoryRouter>
        <Software onUnauthenticated={() => {}} canEdit={canEdit} />
      </MemoryRouter>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  vi.mocked(fleetApi.softwareSummary).mockResolvedValue(summaryOf(rows));
  vi.mocked(fleetApi.softwarePolicy).mockResolvedValue([]);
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
  it("searches names and publishers on the server, and says so", async () => {
    viewport(false);
    page();
    const box = await screen.findByRole("searchbox", {
      name: "Search installed software by name or publisher",
    });
    expect(box.getAttribute("placeholder") ?? "").toMatch(/publisher/i);
    fireEvent.change(box, { target: { value: "google" } });
    await vi.waitFor(() =>
      expect(vi.mocked(fleetApi.softwareSummary)).toHaveBeenLastCalledWith(
        "google",
      ),
    );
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
    expect(
      screen.getByRole("columnheader", { name: /Installed on/ }),
    ).toBeTruthy();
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
    vi.mocked(fleetApi.softwareSummary).mockRejectedValue(
      new Error("inventory offline"),
    );
    page();
    expect(await screen.findByText("inventory offline")).toBeTruthy();
    // The search stays usable while the error stands.
    expect(
      screen.getByRole("searchbox", {
        name: "Search installed software by name or publisher",
      }),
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
    vi.mocked(fleetApi.softwareSummary).mockResolvedValue(summaryOf(many));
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
    vi.mocked(fleetApi.softwareSummary).mockResolvedValue(
      summaryOf([
        rows[0]!,
        { ...rows[1]!, id: "3", name: "Zoom Workplace", publisher: "Zoom" },
      ]),
    );
    page();
    await screen.findByText("Zoom Workplace");
    fireEvent.pointerDown(screen.getByRole("button", { name: /^OS/ }), {
      button: 0,
      ctrlKey: false,
    });
    fireEvent.click(
      await screen.findByRole("menuitemcheckbox", { name: /Windows/ }),
    );
    expect(screen.queryByText("Zoom Workplace")).toBeNull();
    expect(screen.getAllByText("Chrome").length).toBeGreaterThan(0);
  });

  it("counts the devices whose scan arrived today", () => {
    const now = new Date();
    expect(
      scannedToday(
        [
          { ...rows[0]!, last_seen: now.toISOString() },
          {
            ...rows[1]!,
            last_seen: new Date(now.getTime() - 3 * 86_400_000).toISOString(),
          },
        ],
        now,
      ).size,
    ).toBe(1);
  });
});

describe("Software catalogue policy (GB5)", () => {
  it("shows unapproved apps on the card and in Status, and an admin can approve one", async () => {
    viewport(false);
    const sum = summaryOf([
      rows[0]!,
      {
        ...rows[1]!,
        id: "9",
        name: "AnyDesk",
        publisher: "AnyDesk Software GmbH",
        version: "8.1.0",
      },
    ]);
    sum.apps[1]!.policy = {
      id: "p1",
      name: "AnyDesk",
      publisher: "AnyDesk Software GmbH",
      status: "blocked",
      category: "Remote access",
      risk: "high",
      note: "Remote-access tools can move files outside DSS ONE's channels.",
      updated_by_email: "admin@acme.in",
      updated_at: new Date().toISOString(),
    };
    vi.mocked(fleetApi.softwareSummary).mockResolvedValue(sum);
    vi.mocked(fleetApi.putSoftwarePolicy).mockResolvedValue({} as never);
    page(true);
    const card = await screen.findByRole("region", {
      name: "Unapproved software",
    });
    await within(card).findByText("AnyDesk 8.1.0");
    expect(within(card).getByText(/Remote-access tools/)).toBeTruthy();
    expect(within(card).getByText(/reported, not removed/)).toBeTruthy();
    expect(screen.getAllByText("Unapproved").length).toBeGreaterThan(0);
    fireEvent.click(within(card).getByRole("button", { name: /Approve/ }));
    await vi.waitFor(() =>
      expect(vi.mocked(fleetApi.putSoftwarePolicy)).toHaveBeenCalledWith(
        expect.objectContaining({ name: "AnyDesk", status: "approved" }),
      ),
    );
  });

  it("warns before re-adding an app already on the list, and replaces only when asked (FL-4)", async () => {
    viewport(false);
    const existing = {
      id: "p1",
      name: "AnyDesk",
      publisher: "AnyDesk Software GmbH",
      status: "blocked" as const,
      category: "Remote access",
      risk: "high" as const,
      note: "",
      updated_by_email: "admin@acme.in",
      updated_at: new Date().toISOString(),
    };
    vi.mocked(fleetApi.softwarePolicy).mockResolvedValue([existing]);
    vi.mocked(fleetApi.putSoftwarePolicy).mockResolvedValue({} as never);
    page(true);
    fireEvent.click(
      await screen.findByRole("button", { name: /Approved list/ }),
    );
    await screen.findByText("AnyDesk");
    fireEvent.change(screen.getByLabelText("App name"), {
      target: { value: "anydesk" },
    });
    fireEvent.change(screen.getByLabelText("Publisher"), {
      target: { value: "AnyDesk Software GmbH" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Add to the list/ }));
    const warn = await screen.findByTestId("policy-conflict");
    expect(warn.textContent).toContain(
      "already on the list as Unapproved · High risk",
    );
    expect(warn.textContent).toContain(
      "Replace it with Approved · no risk rating?",
    );
    // Nothing was sent: no silent overwrite.
    expect(vi.mocked(fleetApi.putSoftwarePolicy)).not.toHaveBeenCalled();
    // Edit it instead loads the existing setting.
    fireEvent.click(
      within(warn).getByRole("button", { name: "Edit it instead" }),
    );
    expect(screen.getByText("Edit AnyDesk")).toBeTruthy();
    expect((screen.getByLabelText("Status") as HTMLSelectElement).value).toBe(
      "blocked",
    );
    expect((screen.getByLabelText("Risk") as HTMLSelectElement).value).toBe(
      "high",
    );
    fireEvent.click(screen.getByRole("button", { name: "Cancel edit" }));
    // Replace sends the explicit flag.
    fireEvent.change(screen.getByLabelText("App name"), {
      target: { value: "AnyDesk" },
    });
    fireEvent.change(screen.getByLabelText("Publisher"), {
      target: { value: "AnyDesk Software GmbH" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Add to the list/ }));
    fireEvent.click(
      within(await screen.findByTestId("policy-conflict")).getByRole("button", {
        name: "Replace",
      }),
    );
    await vi.waitFor(() =>
      expect(vi.mocked(fleetApi.putSoftwarePolicy)).toHaveBeenCalledWith(
        expect.objectContaining({
          name: "AnyDesk",
          status: "approved",
          replace: true,
        }),
      ),
    );
  });

  it("offers no approve button to a role that cannot change the list", async () => {
    viewport(false);
    const sum = summaryOf([rows[0]!]);
    sum.apps[0]!.policy = {
      id: "p1",
      name: "Chrome",
      publisher: "Google",
      status: "blocked",
      category: "",
      risk: "",
      note: "",
      updated_by_email: "",
      updated_at: new Date().toISOString(),
    };
    vi.mocked(fleetApi.softwareSummary).mockResolvedValue(sum);
    page(false);
    const card = await screen.findByRole("region", {
      name: "Unapproved software",
    });
    await within(card).findByText(/Chrome/);
    expect(within(card).queryByRole("button", { name: /Approve/ })).toBeNull();
  });
});
