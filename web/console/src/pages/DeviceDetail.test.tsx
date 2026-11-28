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
  it("shows the device in the detail header and every drawer field on Overview", async () => {
    renderAt("/devices/d1");
    expect(
      await screen.findByRole("heading", { level: 1, name: "ACME-BLR-005" }),
    ).toBeTruthy();
    expect(screen.getByText("Monitor mode")).toBeTruthy();
    expect(screen.getByText(/Ring: broad/)).toBeTruthy();
    for (const label of [
      "Device id",
      "Machine id",
      "OS",
      "Agent",
      "Web channel",
      "Detection",
      "Delivery",
      "Bundle",
      "Rollout ring",
      "Live certificates",
      "Last seen",
      "Enrolled",
    ]) {
      expect(screen.getByText(label, { selector: "dt" })).toBeTruthy();
    }
    expect(screen.getByText("machine-1")).toBeTruthy();
    expect(screen.getByRole("tablist", { name: "Device" })).toBeTruthy();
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
    expect(labels).toEqual([
      "Copy device id",
      "Query device info",
      "Make a pilot machine",
      "Revoke certificates…",
      "Retire…",
    ]);
    cleanup();
    renderAt("/devices/d1?tab=agent", "auditor");
    const auditorCard = (await screen.findByText("Device actions"))
      .parentElement!;
    expect(
      within(auditorCard)
        .getAllByRole("button")
        .map((b) => b.textContent),
    ).toEqual(["Copy device id"]);
  });

  it("retires with a reason after reading the live certificate count fresh", async () => {
    answers.retireDevice = { certificates_revoked: 2 };
    renderAt("/devices/d1?tab=agent");
    await screen.findByText("Device actions");
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Retire…" }));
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
      device: device({ RetiredAt: "2026-11-20T00:00:00Z", RetirementReason: "lost" }),
      live_certificates: 0,
    };
    renderAt("/devices/d1?tab=agent");
    const card = (await screen.findByText("Device actions")).parentElement!;
    expect(
      within(card)
        .getAllByRole("button")
        .map((b) => b.textContent),
    ).toEqual(["Copy device id", "Reinstate"]);
    expect(screen.getByText("retired")).toBeTruthy();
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
});
