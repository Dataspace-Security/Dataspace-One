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
import { MemoryRouter, useLocation } from "react-router-dom";

// Every api call stays pending unless a test answers it; calls are recorded.
const answers: Record<string, unknown> = {};
const calls: { name: string; args: unknown[] }[] = [];
vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  const api = new Proxy(
    {},
    {
      get:
        (_t, name: string) =>
        (...args: unknown[]) => {
          calls.push({ name, args });
          return name in answers
            ? Promise.resolve(answers[name])
            : new Promise(() => {});
        },
    },
  );
  return { ...actual, api, request: () => new Promise(() => {}) };
});

import { Devices } from "./Devices";
import { PlanContext } from "../components/PlanNotice";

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
    ExtensionOK: true,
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

const old = new Date(Date.now() - 5 * 86_400_000).toISOString();

beforeEach(() => {
  for (const k of Object.keys(answers)) delete answers[k];
  calls.length = 0;
  answers.devices = [
    device({ ID: "d1", Hostname: "bravo", DeviceGroupID: "g1" }),
    device({ ID: "d2", Hostname: "alpha", OS: "linux", LastSeenAt: old }),
    device({ ID: "d3", Hostname: "charlie", OS: "darwin" }),
  ];
  answers.quarantinedDevices = [];
  answers.deviceGroups = [
    { ID: "g1", Name: "Branch", TenantID: "t", CreatedAt: "" },
  ];
  answers.pinDeviceRing = {};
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

// The address the page last wrote, for the view-in-the-URL tests.
let lastSearch = "";
function Where() {
  lastSearch = useLocation().search;
  return null;
}

function renderPage(role = "admin", patcher = false, at = "/devices") {
  return render(
    <PlanContext.Provider
      value={{
        account: (patcher
          ? { products: { patcher: { core: true } } }
          : undefined) as never,
        isOwner: role === "owner",
      }}
    >
      <MemoryRouter initialEntries={[at]}>
        <Where />
        <Devices
          session={
            { user_id: "u", tenant_id: "t", email: "a@acme.in", role } as never
          }
          onUnauthenticated={() => {}}
        />
      </MemoryRouter>
    </PlanContext.Provider>,
  );
}

const hostOrder = () =>
  screen.getAllByTitle("Open this device's page").map((b) => b.textContent);

describe("Devices: sorting, facets, selection and Patches", () => {
  it("sorts by Device and by Last seen from the headers", async () => {
    renderPage();
    await screen.findByRole("link", { name: "bravo" });
    expect(hostOrder()).toEqual(["bravo", "alpha", "charlie"]);
    fireEvent.click(screen.getByRole("button", { name: /^Device/ }));
    expect(hostOrder()).toEqual(["alpha", "bravo", "charlie"]);
    expect(
      screen
        .getByRole("columnheader", { name: /Device/ })
        .getAttribute("aria-sort"),
    ).toBe("ascending");
    fireEvent.click(screen.getByRole("button", { name: /^Last seen/ }));
    // Most recent first; alpha was seen 5 days ago.
    expect(hostOrder().at(-1)).toBe("alpha");
  });

  it("filters by the OS and Group facets", async () => {
    renderPage();
    await screen.findByRole("link", { name: "bravo" });
    fireEvent.pointerDown(screen.getByRole("button", { name: /^OS/ }), {
      button: 0,
      ctrlKey: false,
    });
    fireEvent.click(
      await screen.findByRole("menuitemcheckbox", { name: /Linux/ }),
    );
    expect(hostOrder()).toEqual(["alpha"]);
    fireEvent.keyDown(document.activeElement ?? document.body, {
      key: "Escape",
    });
    fireEvent.click(await screen.findByRole("button", { name: /Reset/ }));
    expect(hostOrder()).toHaveLength(3);
    fireEvent.pointerDown(screen.getByRole("button", { name: /^Group/ }), {
      button: 0,
      ctrlKey: false,
    });
    fireEvent.click(
      await screen.findByRole("menuitemcheckbox", { name: /Branch/ }),
    );
    expect(hostOrder()).toEqual(["bravo"]);
  });

  it("keeps the facets, search and sort in the address, and opens a view from it", async () => {
    renderPage();
    await screen.findByRole("link", { name: "bravo" });
    fireEvent.pointerDown(screen.getByRole("button", { name: /^OS/ }), {
      button: 0,
      ctrlKey: false,
    });
    fireEvent.click(
      await screen.findByRole("menuitemcheckbox", { name: /Linux/ }),
    );
    fireEvent.keyDown(document.activeElement ?? document.body, {
      key: "Escape",
    });
    expect(new URLSearchParams(lastSearch).get("os")).toBe("linux");
    fireEvent.click(screen.getByRole("button", { name: /^Device/ }));
    expect(new URLSearchParams(lastSearch).get("sort")).toBe("device");
    fireEvent.change(screen.getByLabelText(/Filter devices/), {
      target: { value: "alp" },
    });
    expect(new URLSearchParams(lastSearch).get("q")).toBe("alp");
    expect(new URLSearchParams(lastSearch).get("os")).toBe("linux");
    cleanup();

    // A reload or a shared link opens the same view.
    renderPage("admin", false, "/devices?group=g1");
    await screen.findByRole("link", { name: "bravo" });
    expect(hostOrder()).toEqual(["bravo"]);
    cleanup();
    renderPage("admin", false, "/devices?q=char&sort=device&dir=desc");
    await screen.findByRole("link", { name: "charlie" });
    expect(hostOrder()).toEqual(["charlie"]);
  });

  it("pins the selected devices to the pilot ring only after a confirmation", async () => {
    renderPage();
    await screen.findByRole("link", { name: "bravo" });
    fireEvent.click(screen.getByRole("checkbox", { name: "Select bravo" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Select alpha" }));
    expect(screen.getByText(/2 of 3 row\(s\) selected/)).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", { name: /Make pilot machines/ }),
    );
    expect(calls.some((c) => c.name === "pinDeviceRing")).toBe(false);
    const dialog = await screen.findByRole("alertdialog");
    expect(
      within(dialog).getByText(/Make 2 devices pilot machines\?/),
    ).toBeTruthy();
    await act(async () => {
      fireEvent.click(
        within(dialog).getByRole("button", { name: "Make pilot machines" }),
      );
    });
    const pins = calls
      .filter((c) => c.name === "pinDeviceRing")
      .map((c) => c.args[0]);
    expect(pins.sort()).toEqual(["d1", "d2"]);
    expect(
      await screen.findByText(/2 devices added to the pilot ring/),
    ).toBeTruthy();
  });

  it("offers no selection to a role that cannot pin", async () => {
    renderPage("analyst");
    await screen.findByRole("link", { name: "bravo" });
    expect(screen.queryByRole("checkbox", { name: "Select bravo" })).toBeNull();
  });

  it("fills the Patches column from the needed list", async () => {
    answers.compliance = undefined;
    answers.patchNeeded = {
      needed: [
        {
          endpoint_id: "d1",
          hostname: "bravo",
          inventory_at: "2026-11-27T00:00:00Z",
          packages: [
            { package_id: "p1", title: "KB1" },
            { package_id: "p2", title: "KB2" },
          ],
        },
        {
          endpoint_id: "d2",
          hostname: "alpha",
          inventory_at: "",
          packages: [{ package_id: "p1", title: "KB1" }],
        },
      ],
      approved_packages: [],
      total_endpoints: 3,
      total_needed: 2,
      total_approved: 2,
      inventory_unreported: 1,
    };
    renderPage("admin", true);
    const bravo = (await screen.findByRole("link", { name: "bravo" })).closest(
      "tr",
    )!;
    expect(await within(bravo).findByText("2 missing")).toBeTruthy();
    const alpha = screen.getByRole("link", { name: "alpha" }).closest("tr")!;
    expect(within(alpha).getByText("Unconfirmed")).toBeTruthy();
    const charlie = screen
      .getByRole("link", { name: "charlie" })
      .closest("tr")!;
    expect(within(charlie).getByText("Up to date")).toBeTruthy();
  });

  it("says No catalogue yet when no patch is approved", async () => {
    answers.patchNeeded = {
      needed: [],
      approved_packages: [],
      total_endpoints: 3,
      total_needed: 0,
      total_approved: 0,
      inventory_unreported: 0,
    };
    renderPage("admin", true);
    const bravo = (await screen.findByRole("link", { name: "bravo" })).closest(
      "tr",
    )!;
    // Said once by the stat band; each row has a dash with the words on hover.
    expect(
      await within(bravo).findByLabelText("No catalogue yet"),
    ).toBeTruthy();
    expect(within(bravo).queryByText("No catalogue yet")).toBeNull();
  });
});

describe("Round-5 lows: bulk actions", () => {
  const many = () =>
    Array.from({ length: 12 }, (_, i) =>
      device({ ID: `m${i}`, Hostname: `host-${String(i).padStart(2, "0")}` }),
    );

  it("offers Select all across pages once the whole page is ticked", async () => {
    answers.devices = many();
    renderPage();
    await screen.findByRole("link", { name: "host-00" });
    fireEvent.click(
      screen.getByRole("checkbox", {
        name: "Select every device on this page",
      }),
    );
    expect(screen.getByText("10 selected")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Select all 12" }));
    expect(screen.getByText("12 selected")).toBeTruthy();
  });

  it("retires the selected devices only after a reason, one call each", async () => {
    answers.retireDevice = { certificates_revoked: 1 };
    renderPage();
    await screen.findByRole("link", { name: "bravo" });
    fireEvent.click(screen.getByRole("checkbox", { name: "Select bravo" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Select alpha" }));
    fireEvent.click(screen.getByRole("button", { name: /Retire…/ }));
    const dialog = await screen.findByRole("alertdialog");
    expect(within(dialog).getByText("Retire 2 devices?")).toBeTruthy();
    const confirm = within(dialog).getByRole("button", { name: "Retire 2" });
    expect((confirm as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(within(dialog).getByLabelText("Reason"), {
      target: { value: "returned laptops" },
    });
    await act(async () => {
      fireEvent.click(confirm);
    });
    const retired = calls.filter((c) => c.name === "retireDevice");
    expect(retired.map((c) => c.args)).toEqual([
      ["d1", "returned laptops"],
      ["d2", "returned laptops"],
    ]);
    expect(
      await screen.findByText(/2 devices retired\. 2 certificates revoked\./),
    ).toBeTruthy();
  });

  it("queries the selected devices and reports queued answers as information", async () => {
    answers.queryDevice = { status: "pending" };
    renderPage();
    await screen.findByRole("link", { name: "bravo" });
    fireEvent.click(screen.getByRole("checkbox", { name: "Select bravo" }));
    await act(async () => {
      fireEvent.click(
        screen.getByRole("button", { name: /Query device info/ }),
      );
    });
    const note = await screen.findByText(/stays queued until it checks in/);
    expect(note.closest("div")!.className).not.toContain("success");
  });
});
