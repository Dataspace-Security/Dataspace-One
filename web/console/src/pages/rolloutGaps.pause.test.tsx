// @vitest-environment jsdom
// Round 6: pause and resume rows in the move history, with who and why.
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api-p5", () => ({
  rolloutHistory: () =>
    Promise.resolve({
      total: 3,
      limit: 6,
      offset: 0,
      moves: [
        {
          id: "m3",
          rollout_id: "r",
          bundle_version: 4,
          kind: "pause",
          from_ring: 1,
          to_ring: 1,
          to_ring_name: "canary",
          devices: 3,
          actor_email: "samiran@acme.in",
          automatic: false,
          note: "finance laptops slow",
          at: "2026-11-28T11:00:00Z",
          rollout_status: "paused",
          latest: true,
        },
        {
          id: "m2",
          rollout_id: "r",
          bundle_version: 4,
          kind: "resume",
          from_ring: 1,
          to_ring: 1,
          to_ring_name: "canary",
          devices: 3,
          actor_email: "samiran@acme.in",
          automatic: false,
          note: "vendor patch landed",
          at: "2026-11-28T10:30:00Z",
          rollout_status: "paused",
          latest: false,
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
          note: "",
          at: "2026-11-28T09:00:00Z",
          rollout_status: "paused",
          latest: false,
        },
      ],
    }),
  setRingGate: vi.fn(),
}));

import { MoveHistory } from "./rolloutGaps";

afterEach(cleanup);

describe("pause and resume in the move history", () => {
  it("names the move, the person and the reason, and shows the latest as Paused", async () => {
    render(
      <MemoryRouter>
        <MoveHistory refreshKey={1} narrow={false} fallback={<p>old list</p>} />
      </MemoryRouter>,
    );
    expect(await screen.findByText("Paused v4")).toBeTruthy();
    expect(screen.getByText("Resumed v4")).toBeTruthy();
    expect(screen.getByText("finance laptops slow")).toBeTruthy();
    expect(screen.getByText("vendor patch landed")).toBeTruthy();
    const chip = screen.getByText("Paused");
    expect(chip.getAttribute("title")).toMatch(/until someone resumes it/);
  });
});
