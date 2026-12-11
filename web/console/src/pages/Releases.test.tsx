// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { Releases } from "./Releases";
import * as fr from "../lib/fleetReleases";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const base = {
  scope: "All devices",
  ring_since: "2026-12-01T10:00:00Z",
  started_at: "2026-12-01T10:00:00Z",
  preset: "standard" as const,
};
const sample: fr.FleetReleases = {
  rings: ["Pilot", "Canary", "Early", "Broad", "General"],
  presets: [],
  releases: [
    {
      ...base,
      id: "1",
      type: "policy",
      title: "Policy bundle v14",
      status: "held",
      ring: 1,
      ring_name: "Canary",
      reason: "blocks jumped",
    },
    {
      ...base,
      id: "2",
      type: "agent",
      title: "Agent 2.4.1",
      status: "rolling",
      ring: 0,
      ring_name: "Pilot",
    },
    {
      ...base,
      id: "3",
      type: "patch",
      title: "KB5034441",
      status: "complete",
      ring: 4,
      ring_name: "General",
    },
  ],
};

const show = () =>
  render(
    <MemoryRouter>
      <Releases onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

describe("Releases page", () => {
  it("shows five ring lanes, the active releases in theirs, and what needs a person", async () => {
    vi.spyOn(fr, "fleetReleases").mockResolvedValue(sample);
    const { container } = show();
    await screen.findByText("Policy bundle v14", { selector: "a" });
    expect(container.querySelectorAll("[data-lane]")).toHaveLength(5);
    expect(
      container.querySelector('[data-lane="Canary"]')!.textContent,
    ).toContain("Policy bundle v14");
    expect(
      container.querySelector('[data-lane="General"]')!.textContent,
    ).not.toContain("KB5034441");
    expect(screen.getByRole("status").textContent).toContain(
      "1 release needs a person",
    );
    expect(screen.getByText("blocks jumped")).toBeTruthy();
  });

  it("filters by type and status", async () => {
    vi.spyOn(fr, "fleetReleases").mockResolvedValue(sample);
    show();
    await screen.findByText("KB5034441", { selector: "a" });
    fireEvent.click(screen.getByRole("button", { name: "Patch" }));
    expect(screen.queryByText("Agent 2.4.1", { selector: "a" })).toBeNull();
    expect(screen.getByText("KB5034441", { selector: "a" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Patch" }));
    fireEvent.click(screen.getByRole("button", { name: "Held" }));
    expect(screen.queryByText("KB5034441", { selector: "a" })).toBeNull();
  });

  it("acts on a release through its engine after a reason is given", async () => {
    const withActions: fr.FleetReleases = {
      ...sample,
      releases: [{ ...sample.releases[1]!, actions: ["promote", "pause"] }],
    };
    vi.spyOn(fr, "fleetReleases").mockResolvedValue(withActions);
    const act = vi.spyOn(fr, "releaseAction").mockResolvedValue({});
    show();
    await screen.findByText("Agent 2.4.1", { selector: "a" });
    fireEvent.click(screen.getByRole("button", { name: "Pause" }));
    fireEvent.change(screen.getByRole("textbox"), {
      target: { value: "disk alerts" },
    });
    fireEvent.click(screen.getAllByRole("button", { name: "Pause" }).at(0)!);
    await waitFor(() =>
      expect(act).toHaveBeenCalledWith(
        expect.objectContaining({ id: "2", type: "agent" }),
        "pause",
        "disk alerts",
      ),
    );
  });

  it("says so when there are none", async () => {
    vi.spyOn(fr, "fleetReleases").mockResolvedValue({
      ...sample,
      releases: [],
    });
    show();
    await waitFor(() => expect(screen.getByText("No releases")).toBeTruthy());
  });
});
