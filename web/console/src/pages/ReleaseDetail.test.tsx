// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { ReleaseDetail } from "./ReleaseDetail";
import * as fr from "../lib/fleetReleases";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Release detail", () => {
  it("shows the checks and what was done, in order", async () => {
    vi.spyOn(fr, "fleetRelease").mockResolvedValue({
      id: "7", type: "agent", title: "Agent 1.2.0", status: "paused", ring: 1,
      ring_name: "Canary", scope: "All devices", preset: "standard",
      started_at: "2026-12-01T10:00:00Z", ring_since: "2026-12-01T10:00:00Z",
      checks: [{ name: "Crash rate", passed: false, detail: "3 crashes" }],
    });
    vi.spyOn(fr, "releaseHistory").mockResolvedValue([
      { at: "2026-12-01T10:00:00Z", action: "agentupdate.start", label: "Started", by: "a@x" },
      { at: "2026-12-01T11:00:00Z", action: "agentupdate.pause", label: "Paused", reason: "disk alerts" },
    ]);
    render(
      <MemoryRouter initialEntries={["/releases/agent%3A7"]}>
        <Routes>
          <Route path="/releases/:id" element={<ReleaseDetail onUnauthenticated={() => {}} />} />
        </Routes>
      </MemoryRouter>,
    );
    await screen.findByText("Agent 1.2.0");
    expect(screen.getByLabelText("Checks").textContent).toContain("Failed · Crash rate — 3 crashes");
    const items = screen.getByLabelText("History").querySelectorAll("li");
    expect(items[0]!.textContent).toContain("Started by a@x");
    expect(items[1]!.textContent).toContain("Paused — disk alerts");
    expect(fr.fleetRelease).toHaveBeenCalledWith("agent:7");
  });
});
