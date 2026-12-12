// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { ReleaseDetail } from "./ReleaseDetail";
import * as fr from "../lib/fleetReleases";
import * as p5 from "../lib/api-p5";
import { api } from "../lib/api";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Release detail", () => {
  it("offers Promote anyway, Promote to all rings and Stop this release for a held policy release", async () => {
    vi.spyOn(fr, "fleetRelease").mockResolvedValue({
      id: "9",
      type: "policy",
      title: "Policy bundle v9",
      version: "9",
      status: "held",
      ring: 1,
      ring_name: "Canary",
      scope: "All devices",
      preset: "standard",
      started_at: "2026-12-01T10:00:00Z",
      ring_since: "2026-12-01T10:00:00Z",
      chart_data: [
        { ring: 0, ring_name: "Pilot", devices: 2, devices_on_version: 2 },
        { ring: 1, ring_name: "Canary", devices: 10, devices_on_version: 4 },
      ],
    });
    vi.spyOn(fr, "releaseHistory").mockResolvedValue([]);
    vi.spyOn(api, "rolloutStatus").mockResolvedValue({
      rings: [],
      recent: null,
      enforcement: { disabled: false },
      can_promote: true,
      rolling: [
        {
          id: "9",
          status: "rolling",
          ring: 1,
          ring_name: "Canary",
          assessment: {
            ring: 1,
            promote: false,
            soaked: true,
            soak_remaining_seconds: 0,
            reason: "Held.",
            health: {
              ring: 1,
              devices: 10,
              reporting: 4,
              on_version: 4,
              total_crashes: 3,
              crashed_devices: 2,
              verdict_timeouts: 0,
              max_rss_bytes: 0,
              avg_cpu_percent: 0,
            },
          },
        },
      ],
    } as never);
    vi.spyOn(p5, "rolloutDevices").mockResolvedValue({
      rollout_id: "9",
      bundle_version: 9,
      rings: [],
      devices: [
        {
          id: "d1",
          hostname: "FIN-LT-0412",
          os: "windows",
          ring: 1,
          bundle_version: 8,
          on_version: false,
          policies_loaded: true,
          events_since_publish: 0,
        },
      ],
    });
    const halt = vi
      .spyOn(api, "haltRollout")
      .mockResolvedValue({ status: "halted", reason: "x" });
    render(
      <MemoryRouter initialEntries={["/releases/policy%3A9"]}>
        <Routes>
          <Route
            path="/releases/:id"
            element={<ReleaseDetail onUnauthenticated={() => {}} />}
          />
        </Routes>
      </MemoryRouter>,
    );
    await screen.findByRole("button", { name: "Promote anyway" });
    // A ring card lists the devices in it that are not on the release yet.
    fireEvent.click(await screen.findByRole("button", { name: "Canary" }));
    expect(
      (await screen.findByLabelText("Devices not on this release")).textContent,
    ).toContain("FIN-LT-0412");
    expect(
      screen.getByRole("button", { name: "Promote to all rings" }),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Stop this release" }));
    fireEvent.change(screen.getByRole("textbox"), {
      target: { value: "agents restarting" },
    });
    fireEvent.click(
      screen.getAllByRole("button", { name: "Stop this release" }).at(-1)!,
    );
    await waitFor(() =>
      expect(halt).toHaveBeenCalledWith("9", "agents restarting"),
    );
  });

  it("shows false positives by ring for a policy release", async () => {
    vi.spyOn(fr, "fleetRelease").mockResolvedValue({
      id: "9",
      type: "policy",
      title: "Policy bundle v9",
      version: "9",
      status: "rolling",
      ring: 1,
      ring_name: "Canary",
      scope: "All devices",
      preset: "standard",
      started_at: "2026-12-01T10:00:00Z",
      ring_since: "2026-12-01T10:00:00Z",
      chart_data: [
        {
          ring: 0,
          ring_name: "Pilot",
          devices: 2,
          devices_on_version: 2,
          false_positives: 1,
        },
        {
          ring: 1,
          ring_name: "Canary",
          devices: 10,
          devices_on_version: 4,
          false_positives: 3,
        },
      ],
    });
    vi.spyOn(fr, "releaseHistory").mockResolvedValue([]);
    vi.spyOn(api, "rolloutStatus").mockResolvedValue({
      rings: [],
      recent: null,
      enforcement: { disabled: false },
      rolling: [
        {
          id: "9",
          ring_name: "Canary",
          assessment: {
            ring: 1,
            promote: false,
            soaked: false,
            reason: "Soaking.",
            health: {
              ring: 1,
              devices: 10,
              reporting: 4,
              on_version: 4,
              total_crashes: 0,
              crashed_devices: 0,
              verdict_timeouts: 0,
              max_rss_bytes: 0,
              avg_cpu_percent: 0,
            },
            impact: {
              checked: true,
              hours: 1,
              baseline_hours: 1,
              metrics: [
                {
                  name: "Blocks",
                  count: 9,
                  baseline_count: 2,
                  rate: 1,
                  baseline_rate: 1,
                  floor: 1,
                  tripped: true,
                },
              ],
            },
          },
        },
      ],
    } as never);
    render(
      <MemoryRouter initialEntries={["/releases/policy%3A9"]}>
        <Routes>
          <Route
            path="/releases/:id"
            element={<ReleaseDetail onUnauthenticated={() => {}} />}
          />
        </Routes>
      </MemoryRouter>,
    );
    const chart = await screen.findByLabelText("False positives by ring");
    expect(chart.textContent).toContain("Canary");
    expect(chart.textContent).toContain("3");
    expect(screen.getByLabelText("Rings").textContent).toContain(
      "3 false positives",
    );
    const health = await screen.findByLabelText("Health checks");
    expect(health.textContent).toContain("Health checks at Canary");
    expect(health.textContent).toContain("Blocks");
    expect(health.textContent).toContain("Held");
  });

  it("shows the ring chart, checks, and what was done, in order", async () => {
    vi.spyOn(fr, "fleetRelease").mockResolvedValue({
      id: "7",
      type: "agent",
      title: "Agent 1.2.0",
      status: "paused",
      ring: 1,
      ring_name: "Canary",
      scope: "All devices",
      preset: "standard",
      started_at: "2026-12-01T10:00:00Z",
      ring_since: "2026-12-01T10:00:00Z",
      checks: [{ name: "Crash rate", passed: false, detail: "3 crashes" }],
      chart_data: [
        { ring: 0, ring_name: "Pilot", devices: 2, devices_on_version: 2 },
        {
          ring: 1,
          ring_name: "Canary",
          devices: 10,
          devices_on_version: 4,
          failed: 2,
          not_back: 4,
        },
      ],
    });
    vi.spyOn(fr, "releaseHistory").mockResolvedValue([
      {
        at: "2026-12-01T10:00:00Z",
        action: "agentupdate.start",
        label: "Started",
        by: "a@x",
      },
      {
        at: "2026-12-01T11:00:00Z",
        action: "agentupdate.pause",
        label: "Paused",
        reason: "disk alerts",
      },
    ]);
    render(
      <MemoryRouter initialEntries={["/releases/agent%3A7"]}>
        <Routes>
          <Route
            path="/releases/:id"
            element={<ReleaseDetail onUnauthenticated={() => {}} />}
          />
        </Routes>
      </MemoryRouter>,
    );
    await screen.findByText("Agent 1.2.0");
    expect(screen.getByLabelText("Health checks").textContent).toContain(
      "Failed: 2",
    );
    const rings = screen.getByLabelText("Rings");
    expect(rings.textContent).toContain("Canary");
    expect(rings.textContent).toContain("4/ 10");
    expect(rings.querySelector('[data-state="paused"]')?.textContent).toContain(
      "Paused here",
    );
    expect(rings.querySelector('[data-state="passed"]')?.textContent).toContain(
      "Passed",
    );
    expect(screen.getByLabelText("Checks").textContent).toContain(
      "Failed · Crash rate — 3 crashes",
    );
    const items = screen.getByLabelText("History").querySelectorAll("li");
    expect(items[0]!.textContent).toContain("Started by a@x");
    expect(items[1]!.textContent).toContain("Paused — disk alerts");
    expect(fr.fleetRelease).toHaveBeenCalledWith("agent:7");
  });

  it("shows Published versions for a policy release", async () => {
    vi.spyOn(fr, "fleetRelease").mockResolvedValue({
      id: "8",
      type: "policy",
      title: "Policy bundle v8",
      status: "complete",
      ring: 4,
      ring_name: "General",
      scope: "All devices",
      preset: "standard",
      started_at: "2026-12-01T10:00:00Z",
      ring_since: "2026-12-01T10:00:00Z",
    });
    vi.spyOn(fr, "releaseHistory").mockResolvedValue([]);
    vi.spyOn(api, "bundles").mockResolvedValue([]);
    vi.spyOn(api, "deviceGroups").mockResolvedValue([]);
    vi.spyOn(api, "bundlePending").mockResolvedValue({
      scopes: [],
      scope: { device_group_id: undefined, pending: 0, changes: [] },
    } as never);
    vi.spyOn(api, "session").mockResolvedValue({ role: "admin" } as never);
    render(
      <MemoryRouter initialEntries={["/releases/policy%3A8"]}>
        <Routes>
          <Route
            path="/releases/:id"
            element={<ReleaseDetail onUnauthenticated={() => {}} />}
          />
        </Routes>
      </MemoryRouter>,
    );
    await screen.findByText("Policy bundle v8");
    expect(await screen.findByText("Published versions")).toBeTruthy();
  });

  it("offers an agent update Promote to all rings and Stop, through the release API", async () => {
    vi.spyOn(fr, "fleetRelease").mockResolvedValue({
      id: "7",
      type: "agent",
      title: "Agent 1.2.0",
      status: "rolling",
      ring: 1,
      ring_name: "Canary",
      scope: "All devices",
      preset: "standard",
      started_at: "2026-12-01T10:00:00Z",
      ring_since: "2026-12-01T10:00:00Z",
      actions: ["promote", "pause", "rollback"],
      chart_data: [
        { ring: 0, ring_name: "Pilot", devices: 2, devices_on_version: 2 },
        { ring: 1, ring_name: "Canary", devices: 10, devices_on_version: 4 },
      ],
    });
    vi.spyOn(fr, "releaseHistory").mockResolvedValue([]);
    const act = vi.spyOn(fr, "releaseAction").mockResolvedValue({});
    render(
      <MemoryRouter initialEntries={["/releases/agent%3A7"]}>
        <Routes>
          <Route
            path="/releases/:id"
            element={<ReleaseDetail onUnauthenticated={() => {}} />}
          />
        </Routes>
      </MemoryRouter>,
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "Promote to all rings" }),
    );
    fireEvent.change(screen.getByRole("textbox"), {
      target: { value: "all clear" },
    });
    fireEvent.click(
      screen.getAllByRole("button", { name: "Promote to all rings" }).at(-1)!,
    );
    await waitFor(() =>
      expect(act).toHaveBeenCalledWith(
        expect.objectContaining({ id: "7", type: "agent" }),
        "promote-all",
        "all clear",
      ),
    );
    expect(
      screen.getByRole("button", { name: "Stop this release" }),
    ).toBeTruthy();
  });
});
