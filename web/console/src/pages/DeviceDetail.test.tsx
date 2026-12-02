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
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";

// Every api call the page and the drawer sections make stays pending unless
// a test answers it; calls are recorded so a test can check what was sent.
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
          if (!(name in answers)) return new Promise(() => {});
          const a = answers[name];
          return a instanceof Error ? Promise.reject(a) : Promise.resolve(a);
        },
    },
  );
  return { ...actual, api, request: () => new Promise(() => {}) };
});

// The protection and isolation reads go through their own modules.
function answer(name: string) {
  calls.push({ name, args: [] });
  if (!(name in answers)) return new Promise(() => {});
  const a = answers[name];
  return a instanceof Error ? Promise.reject(a) : Promise.resolve(a);
}
vi.mock("../lib/coverage", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/coverage")>("../lib/coverage");
  return {
    ...actual,
    coverageApi: {
      ...actual.coverageApi,
      deviceProtection: () => answer("deviceProtection"),
    },
  };
});
vi.mock("../lib/itOps", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/itOps")>("../lib/itOps");
  return {
    ...actual,
    itOpsApi: { ...actual.itOpsApi, isolation: () => answer("isolation") },
  };
});

vi.mock("../lib/scripts", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/scripts")>("../lib/scripts");
  return {
    ...actual,
    scriptsApi: {
      ...actual.scriptsApi,
      library: () => answer("scriptLibrary"),
    },
  };
});

import { ApiError } from "../lib/api";
import { DeviceDetail } from "./DeviceDetail";

function device(over: Record<string, unknown> = {}) {
  return {
    ID: "d1",
    TenantID: "t",
    MachineID: "machine-1",
    Hostname: "ACME-BLR-005",
    OS: "windows",
    OSVersion: "10.0.22631",
    AgentVersion: "1.4.0",
    Mode: "monitor",
    BundleVersion: 3,
    RolloutRing: 3,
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

function renderAt(path: string, role = "admin") {
  const session = {
    user_id: "u",
    tenant_id: "t",
    email: "a@acme.in",
    role,
    may_view_evidence: true,
  };
  return render(
    <TooltipProvider>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route
            path="/devices/:id"
            element={
              <DeviceDetail
                session={session as never}
                onUnauthenticated={() => {}}
              />
            }
          />
        </Routes>
      </MemoryRouter>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  for (const k of Object.keys(answers)) delete answers[k];
  calls.length = 0;
  answers.getDevice = { device: device(), live_certificates: 2 };
  answers.quarantinedDevices = [];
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

describe("Device 360", () => {
  it("shows the device in the detail header and every drawer field on the Agent tab", async () => {
    renderAt("/devices/d1?tab=agent");
    expect(
      await screen.findByRole("heading", { level: 1, name: "ACME-BLR-005" }),
    ).toBeTruthy();
    expect(screen.getByText("Monitor mode")).toBeTruthy();
    expect(screen.getByText(/Ring: broad/)).toBeTruthy();
    for (const label of [
      "Device ID",
      "Machine id",
      "OS",
      "Version",
      "Web channel",
      "Detection",
      "Delivery",
      "Policy bundle",
      "Update ring",
      "Isolation",
      "Live certificates",
      "Last seen",
      "Enrolled",
    ]) {
      expect(screen.getByText(label, { selector: "dt" })).toBeTruthy();
    }
    expect(screen.getByText("machine-1")).toBeTruthy();
    expect(screen.getByRole("tablist", { name: "Device" })).toBeTruthy();
  });

  it("shows the channels on this PC on Overview, from its protection", async () => {
    answers.deviceProtection = {
      device: {
        id: "d1",
        hostname: "ACME-BLR-005",
        os: "windows",
        retired: false,
        quarantined: false,
      },
      policy: {
        running: 3,
        due: 3,
        latest: 3,
        scope: "",
        ring: 3,
        ring_name: "broad",
        waiting_on_ring: false,
      },
      enforcement: {
        mode: "enforce",
        hook_attached: false,
        can_block: false,
        emergency_stop: false,
      },
      extension: {
        reporting: true,
        browsers: ["chrome"],
        inventory_reported: true,
      },
      content: { running: 0, distributing: 0, rejected: false },
      health: {
        reported: true,
        last_seen_at: null,
        enrolled_at: "",
        spool_depth: 0,
        spool_bytes: 0,
        events_dropped: 0,
        crashes: 0,
        verdict_timeouts: 0,
        user_mode: false,
        insecure_transport: false,
      },
      gaps: [],
      silent_hours: 0,
      applies: {
        bundle_version: 3,
        source: "running",
        contents_recorded: true,
        policies: [],
      },
    };
    renderAt("/devices/d1");
    const list = await screen.findByRole("list", {
      name: "Channels on this PC",
    });
    const rows = within(list)
      .getAllByRole("listitem")
      .map((li) => li.textContent);
    expect(rows).toEqual([
      "Browser uploads, pastes, AICan block",
      "Email: webmail and OutlookCan block",
      "Cloud sync foldersRecords only",
      "USB storageRecords only",
      "PrintRecords only",
    ]);
    // The Details card moved to the Agent tab.
    expect(screen.queryByText("Machine id", { selector: "dt" })).toBeNull();
  });

  it("gates the hero's Isolate… as the isolation section does", async () => {
    answers.isolation = {
      capability_enabled: false,
      can_isolate: true,
      can_release: true,
      max_hours: 24,
      current: null,
      history: [],
    };
    renderAt("/devices/d1");
    const btn = await screen.findByRole("button", { name: /Isolate/ });
    await act(async () => {});
    expect((btn as HTMLButtonElement).disabled).toBe(true);
    cleanup();
    answers.isolation = {
      ...(answers.isolation as object),
      capability_enabled: true,
    };
    renderAt("/devices/d1");
    const on = await screen.findByRole("button", { name: /Isolate/ });
    await act(async () => {});
    expect((on as HTMLButtonElement).disabled).toBe(false);
  });

  it("says when the device does not exist", async () => {
    answers.getDevice = new ApiError(404, "not found");
    renderAt("/devices/nope");
    expect(
      await screen.findByText("This device doesn't exist or was removed."),
    ).toBeTruthy();
    expect(screen.getByRole("link", { name: /Back to Devices/ })).toBeTruthy();
  });

  it("offers an admin the row menu's actions and an auditor only the reads", async () => {
    renderAt("/devices/d1?tab=agent");
    const card = (await screen.findByText("Device actions")).parentElement!;
    const labels = within(card)
      .getAllByRole("button")
      .map((b) => b.textContent);
    // device.html's order, with Change device group… (D3-5) second.
    expect(labels).toEqual([
      "Query device info now",
      "Change device group…",
      "Revoke certificates…",
      "Uninstall agent…",
      "Retire device…",
    ]);
    // Copy and the pilot pin sit on the Agent card beside it.
    expect(screen.getByRole("button", { name: "Copy device id" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "make pilot" })).toBeTruthy();
    cleanup();
    renderAt("/devices/d1?tab=agent", "auditor");
    const auditorCard = (await screen.findByText("Device actions"))
      .parentElement!;
    expect(within(auditorCard).queryAllByRole("button")).toEqual([]);
    expect(
      within(auditorCard).getByText("Your role has no actions on this device."),
    ).toBeTruthy();
    expect(screen.getByRole("button", { name: "Copy device id" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "make pilot" })).toBeNull();
  });

  it("retires with a reason after reading the live certificate count fresh", async () => {
    answers.retireDevice = { certificates_revoked: 2 };
    renderAt("/devices/d1?tab=agent");
    await screen.findByText("Device actions");
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Retire device…" }));
    });
    expect(
      await screen.findByText(/It currently holds 2 live certificates\./),
    ).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Reason"), {
      target: { value: "Stolen laptop" },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Retire" }));
    });
    const retire = calls.find((c) => c.name === "retireDevice");
    expect(retire?.args).toEqual(["d1", "Stolen laptop"]);
    expect(
      await screen.findByText("ACME-BLR-005 retired. 2 certificates revoked."),
    ).toBeTruthy();
  });

  it("lists a retired device's actions as the menu does: reinstate only", async () => {
    answers.getDevice = {
      device: device({
        RetiredAt: "2026-11-20T00:00:00Z",
        RetirementReason: "lost",
      }),
      live_certificates: 0,
    };
    renderAt("/devices/d1?tab=agent");
    const card = (await screen.findByText("Device actions")).parentElement!;
    expect(
      within(card)
        .getAllByRole("button")
        .map((b) => b.textContent),
    ).toEqual(["Reinstate"]);
    expect(
      within(screen.getByRole("region", { name: "Device" })).getByText(
        "Retired",
      ),
    ).toBeTruthy();
  });

  it("reads this device's events for the Events tab and its KPI", async () => {
    answers.events = {
      events: [
        {
          id: "e1",
          event_id: "e1",
          device_id: "d1",
          occurred_at: new Date().toISOString(),
          received_at: new Date().toISOString(),
          channel: "usb",
          operation: "copy",
          object_path: "C:\\Users\\s\\kyc-batch-07.xlsx",
          destination_kind: "removable",
          matches: { aadhaar: { count: 412, confidence: 0.9 } },
          verdict: "block",
          enforced: false,
          risk_score: 73,
        },
      ],
    };
    renderAt("/devices/d1?tab=events");
    expect(await screen.findByText("kyc-batch-07.xlsx")).toBeTruthy();
    const ev = calls.find((c) => c.name === "events");
    expect((ev?.args[0] as { device_id: string }).device_id).toBe("d1");
    expect(screen.getAllByText("Would block").length).toBeGreaterThan(0);
    expect(screen.getByText("1 would have been blocked")).toBeTruthy();
    // Events has no device filter: the link names what it opens.
    const all = screen.getByRole("link", { name: /All events/ });
    expect(all.getAttribute("href")).toBe("/events");
    expect(screen.queryByText(/Open Events/)).toBeNull();
  });

  it("keeps a warn and a block of the same file on separate lines, as Events does", async () => {
    const base = {
      device_id: "d1",
      channel: "usb",
      operation: "copy",
      object_path: "C:\\Users\\s\\kyc-batch-07.xlsx",
      destination_kind: "removable",
      matches: {},
      enforced: true,
      risk_score: 40,
    };
    const t = (m: number) => new Date(Date.now() - m * 60_000).toISOString();
    answers.events = {
      events: [
        {
          ...base,
          id: "e1",
          event_id: "e1",
          occurred_at: t(1),
          received_at: t(1),
          verdict: "block",
        },
        {
          ...base,
          id: "e2",
          event_id: "e2",
          occurred_at: t(2),
          received_at: t(2),
          verdict: "warn",
        },
        {
          ...base,
          id: "e3",
          event_id: "e3",
          occurred_at: t(3),
          received_at: t(3),
          verdict: "warn",
        },
      ],
    };
    renderAt("/devices/d1?tab=events");
    await screen.findAllByText("kyc-batch-07.xlsx");
    const table = screen.getByRole("table");
    expect(within(table).getAllByText("kyc-batch-07.xlsx")).toHaveLength(2);
    expect(within(table).getByText("×2")).toBeTruthy();
  });

  it("treats a malformed id as not found and asks nothing else about it", async () => {
    answers.getDevice = new ApiError(400, "malformed device id");
    renderAt("/devices/garbage");
    expect(
      await screen.findByText("This device doesn't exist or was removed."),
    ).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Retry/ })).toBeNull();
    const names = calls.map((c) => c.name);
    expect(names).not.toContain("deviceProtection");
    expect(names).not.toContain("isolation");
    expect(names).not.toContain("events");
    expect(names).not.toContain("software");
  });

  it("shows a retired device with one Retired chip, no mode chip and no protection score", async () => {
    answers.getDevice = {
      device: device({
        RetiredAt: new Date().toISOString(),
        RetirementReason: "stolen",
      }),
      live_certificates: 0,
    };
    answers.deviceProtection = {
      device: {
        id: "d1",
        hostname: "ACME-BLR-005",
        os: "windows",
        retired: true,
        quarantined: false,
      },
      policy: {
        running: 3,
        due: 3,
        latest: 3,
        scope: "",
        ring: 3,
        ring_name: "broad",
        waiting_on_ring: false,
      },
      enforcement: {
        mode: "monitor",
        hook_attached: false,
        can_block: false,
        emergency_stop: false,
      },
      extension: { reporting: true, browsers: [], inventory_reported: true },
      content: { running: 0, distributing: 0, rejected: false },
      health: {
        reported: true,
        last_seen_at: null,
        enrolled_at: "",
        spool_depth: 0,
        spool_bytes: 0,
        events_dropped: 0,
        crashes: 0,
        verdict_timeouts: 0,
        user_mode: false,
        insecure_transport: false,
      },
      gaps: [
        {
          kind: "silent",
          severity: "warning",
          detail: "",
          fix: "If it was decommissioned, retire it.",
        },
      ],
      silent_hours: 24,
      applies: {
        bundle_version: 3,
        source: "running",
        contents_recorded: true,
        policies: [],
      },
    };
    renderAt("/devices/d1");
    const hero = await screen.findByRole("region", { name: "Device" });
    await act(async () => {});
    expect(within(hero).getAllByText(/^retired$/i)).toHaveLength(1);
    expect(within(hero).queryByText(/Monitor mode/)).toBeNull();
    expect(within(hero).getByText(/Windows 11/)).toBeTruthy();
    expect(within(hero).queryByText(/windows 10\.0/)).toBeNull();
    const kpis = screen.getByRole("group", { name: "Key numbers" });
    expect(within(kpis).queryByText(/of \d+ checks/)).toBeNull();
    cleanup();
    renderAt("/devices/d1?tab=agent");
    await screen.findByText("Device actions");
    await act(async () => {});
    expect(screen.queryByText(/retire it/)).toBeNull();
  });

  it("disables Run script with the reason while running scripts is off", async () => {
    answers.scriptLibrary = {
      scripts: [],
      capability: { enabled: false },
      can_run: true,
      can_sign: true,
    };
    renderAt("/devices/d1");
    await screen.findByRole("region", { name: "Device" });
    await act(async () => {});
    const btn = screen.getByRole("button", { name: /Run script/ });
    expect((btn as HTMLButtonElement).disabled).toBe(true);
    expect(screen.queryByRole("link", { name: /Run script/ })).toBeNull();
  });

  it("shows a query that stays queued as information, not success", async () => {
    answers.queryDevice = { status: "pending" };
    renderAt("/devices/d1?tab=agent");
    await screen.findByText("Device actions");
    await act(async () => {
      fireEvent.click(
        screen.getByRole("button", { name: "Query device info now" }),
      );
    });
    const note = await screen.findByText(/stays queued/);
    expect(note.closest("div")!.className).not.toContain("success");
  });
});
