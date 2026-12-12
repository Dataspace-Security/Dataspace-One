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
import { Releases } from "./Releases";
import { ReleaseDetail } from "./ReleaseDetail";
import * as fr from "../lib/fleetReleases";
import { api } from "../lib/api";

/*
 * Parity with the Publish & rollout page it replaces under v2 (plan item 29):
 * what Rollout.page.test.tsx pins on /rollout, pinned on Releases. Each test
 * names the ability the old page had.
 */

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  localStorage.clear();
});

const base = {
  scope: "All devices",
  ring_since: "2026-12-01T10:00:00Z",
  started_at: "2026-12-01T10:00:00Z",
  preset: "standard" as const,
};

const list = (releases: fr.FleetRelease[]): fr.FleetReleases => ({
  rings: ["Pilot", "Canary", "Early", "Broad", "General"],
  presets: [],
  releases,
});

const showList = () =>
  render(
    <MemoryRouter>
      <Releases onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

const gateRow = (soaked: boolean, promote: boolean) =>
  ({
    id: "9",
    status: "rolling",
    ring: 1,
    ring_name: "Canary",
    assessment: {
      ring: 1,
      promote,
      soaked,
      reason: "held",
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
  }) as never;

const policyRelease = (status: fr.ReleaseStatus): fr.FleetRelease => ({
  ...base,
  id: "9",
  type: "policy",
  title: "Policy bundle v9",
  version: "9",
  status,
  ring: 1,
  ring_name: "Canary",
  actions: ["promote", "pause", "rollback"],
});

const showDetail = (
  canPromote: boolean,
  row: unknown,
  rel: fr.FleetRelease,
) => {
  vi.spyOn(fr, "fleetRelease").mockResolvedValue(rel);
  vi.spyOn(fr, "releaseHistory").mockResolvedValue([]);
  vi.spyOn(api, "rolloutStatus").mockResolvedValue({
    rings: [],
    recent: null,
    enforcement: { disabled: false },
    can_promote: canPromote,
    rolling: [row],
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
};

describe("Releases keeps what Publish & rollout could do", () => {
  it("promotes only after a reason is given", async () => {
    const withActions = list([
      { ...policyRelease("rolling"), actions: ["promote", "pause"] },
    ]);
    vi.spyOn(fr, "fleetReleases").mockResolvedValue(withActions);
    const act = vi.spyOn(fr, "releaseAction").mockResolvedValue({});
    showList();
    fireEvent.click(await screen.findByRole("button", { name: "Promote" }));
    expect(act).not.toHaveBeenCalled();
    fireEvent.change(screen.getByRole("textbox"), {
      target: { value: "pilot is healthy" },
    });
    fireEvent.click(screen.getAllByRole("button", { name: "Promote" }).at(0)!);
    await waitFor(() =>
      expect(act).toHaveBeenCalledWith(
        expect.objectContaining({ id: "9" }),
        "promote",
        "pilot is healthy",
      ),
    );
  });

  it("shows a paused release with Resume first, not Promote", async () => {
    vi.spyOn(fr, "fleetReleases").mockResolvedValue(
      list([
        {
          ...policyRelease("paused"),
          reason: "disk alerts",
          actions: ["resume", "rollback"],
        },
      ]),
    );
    showList();
    await screen.findByRole("button", { name: "Resume" });
    expect(screen.queryByRole("button", { name: "Promote" })).toBeNull();
    expect(screen.getByText("disk alerts")).toBeTruthy();
  });

  it("is read-only for a reader: no actions are offered", async () => {
    vi.spyOn(fr, "fleetReleases").mockResolvedValue(
      list([{ ...policyRelease("rolling"), actions: [] }]),
    );
    showList();
    await screen.findByText("Policy bundle v9", { selector: "a" });
    expect(screen.queryByRole("button", { name: "Promote" })).toBeNull();
    expect(screen.queryByRole("button", { name: "More" })).toBeNull();
  });

  it("says why when the releases cannot load, with Retry", async () => {
    vi.spyOn(fr, "fleetReleases").mockRejectedValue(new Error("boom"));
    showList();
    expect(await screen.findByRole("button", { name: /retry/i })).toBeTruthy();
  });

  it("offers Promote anyway only when a gate failed after the soak", async () => {
    showDetail(true, gateRow(true, false), policyRelease("held"));
    expect(
      await screen.findByRole("button", { name: "Promote anyway" }),
    ).toBeTruthy();
    cleanup();
    vi.restoreAllMocks();
    showDetail(true, gateRow(false, true), policyRelease("rolling"));
    await screen.findByRole("button", { name: "Promote to all rings" });
    expect(screen.queryByRole("button", { name: "Promote anyway" })).toBeNull();
  });

  it("stops one release only with a reason, and says it cannot be resumed", async () => {
    const halt = vi
      .spyOn(api, "haltRollout")
      .mockResolvedValue({ status: "halted", reason: "x" });
    showDetail(true, gateRow(false, true), policyRelease("rolling"));
    fireEvent.click(
      await screen.findByRole("button", { name: "Stop this release" }),
    );
    expect(screen.getByText(/cannot be resumed/)).toBeTruthy();
    fireEvent.click(
      screen.getAllByRole("button", { name: "Stop this release" }).at(-1)!,
    );
    expect(halt).not.toHaveBeenCalled();
  });

  it("offers no promote-through, anyway or stop to a reader without rollout.manage", async () => {
    showDetail(false, gateRow(true, false), policyRelease("held"));
    await screen.findByText("Policy bundle v9", { selector: "h1" });
    expect(
      screen.queryByRole("button", { name: "Stop this release" }),
    ).toBeNull();
    expect(screen.queryByRole("button", { name: "Promote anyway" })).toBeNull();
  });
});
