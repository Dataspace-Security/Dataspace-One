// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api-p5", () => ({
  rolloutHistory: () =>
    Promise.resolve({
      total: 2,
      limit: 6,
      offset: 0,
      moves: [
        {
          id: "m2",
          rollout_id: "r",
          bundle_version: 4,
          kind: "promote",
          from_ring: 0,
          to_ring: 1,
          to_ring_name: "canary",
          devices: 3,
          actor_email: "",
          automatic: true,
          note: "",
          at: "2026-11-28T10:00:00Z",
          rollout_status: "rolling",
          latest: true,
        },
        {
          id: "m1",
          rollout_id: "r",
          bundle_version: 4,
          kind: "publish",
          to_ring: 0,
          to_ring_name: "pilot",
          devices: 2,
          actor_email: "samiran@acme.in",
          automatic: false,
          note: "Descriptions on every policy",
          at: "2026-11-28T09:00:00Z",
          rollout_status: "rolling",
          latest: false,
        },
      ],
    }),
  setRingGate: vi.fn(),
}));

import { MoveHistory, RingDevices, RingGatesCard } from "./rolloutGaps";

afterEach(cleanup);

describe("the move history (GA28)", () => {
  it("names who moved it, or the gate, with devices and result", async () => {
    render(
      <MemoryRouter>
        <MoveHistory refreshKey={1} narrow={false} fallback={<p>old list</p>} />
      </MemoryRouter>,
    );
    expect(
      await screen.findByText("Promote and rollback history"),
    ).toBeTruthy();
    expect(screen.getByText("Gate 1")).toBeTruthy();
    expect(screen.getByText("samiran")).toBeTruthy();
    expect(screen.getByText("Descriptions on every policy")).toBeTruthy();
    expect(screen.getByText("Checking")).toBeTruthy();
    expect(screen.getByText("Done")).toBeTruthy();
    expect(screen.getByText("2 of 2 moves")).toBeTruthy();
    // The per-rollout list stays under the moves (live L8: after the first
    // recorded move, rollouts from before it vanished).
    const moves = screen.getByText("Promote and rollback history");
    const old = screen.getByText("old list");
    expect(
      moves.compareDocumentPosition(old) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
  });
});

describe("a ring's devices (GA27)", () => {
  it("links every device to its Device 360 page", () => {
    render(
      <MemoryRouter>
        <RingDevices
          version={4}
          devices={[
            {
              id: "d1",
              hostname: "ACME-MAC-002",
              os: "darwin",
              ring: 0,
              bundle_version: 4,
              on_version: true,
              since: new Date(Date.now() - 18 * 3600e3).toISOString(),
              last_seen_at: new Date().toISOString(),
              policies_loaded: true,
              events_since_publish: 3,
            },
            {
              id: "d2",
              hostname: "ACME-HYD-002",
              os: "windows",
              ring: 0,
              bundle_version: 3,
              on_version: false,
              policies_loaded: false,
              events_since_publish: 0,
            },
          ]}
        />
      </MemoryRouter>,
    );
    expect(
      screen.getByRole("link", { name: "ACME-MAC-002" }).getAttribute("href"),
    ).toBe("/devices/d1");
    expect(screen.getByText("v4 · 18 h")).toBeTruthy();
    expect(screen.getByText("v3")).toBeTruthy();
  });
});

describe("the ring gates card (GA29)", () => {
  it("says how each gate moves, and offers Edit only to who may change it", () => {
    const gates = {
      default_soak_seconds: 1800,
      can_edit: false,
      gates: [
        {
          ring: 0,
          name: "pilot",
          next_name: "canary",
          mode: "auto" as const,
          set: false,
        },
        {
          ring: 1,
          name: "canary",
          next_name: "early",
          mode: "manual" as const,
          soak_seconds: 86400,
          set: true,
        },
      ],
    };
    render(
      <RingGatesCard
        gates={gates}
        onChanged={() => {}}
        ringDevices={
          new Map([
            [0, 2],
            [1, 3],
            [2, 1],
          ])
        }
      />,
    );
    expect(screen.getByText(/Gate 1 · Automatic/i)).toBeTruthy();
    expect(screen.getByText(/Gate 2 · By hand/i)).toBeTruthy();
    expect(screen.getByText(/after 24 h in canary/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Edit gate/ })).toBeNull();
    expect(screen.getByText(/needs an owner or admin role/)).toBeTruthy();
  });
});
