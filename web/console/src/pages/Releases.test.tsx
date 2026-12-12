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
import { api } from "../lib/api";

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
  it("shows a bar across the five rings for each release, and what needs a person", async () => {
    vi.spyOn(fr, "fleetReleases").mockResolvedValue(sample);
    const { container } = show();
    await screen.findByText("Policy bundle v14", { selector: "a" });
    const row = (title: string) =>
      screen.getByText(title, { selector: "a" }).closest("tr")!;
    const states = (title: string) =>
      [...row(title).querySelectorAll("[data-ring]")].map((el) =>
        el.getAttribute("data-state"),
      );
    expect(container.querySelector("thead")!.textContent).toContain(
      "Rings · Pilot → General",
    );
    expect(states("Policy bundle v14")).toEqual([
      "done",
      "here",
      "todo",
      "todo",
      "todo",
    ]);
    expect(states("KB5034441")).toEqual(Array(5).fill("done"));
    expect(row("Policy bundle v14").textContent).toContain("Needs you");
    expect(row("Agent 2.4.1").textContent).toContain("Healthy");
    expect(screen.getByRole("status").textContent).toContain(
      "1 release needs a person",
    );
    expect(screen.getByText("blocks jumped")).toBeTruthy();
  });

  it("filters by type and by what needs a person", async () => {
    vi.spyOn(fr, "fleetReleases").mockResolvedValue(sample);
    show();
    await screen.findByText("KB5034441", { selector: "a" });
    fireEvent.click(screen.getByRole("tab", { name: "Patch" }));
    expect(screen.queryByText("Agent 2.4.1", { selector: "a" })).toBeNull();
    expect(screen.getByText("KB5034441", { selector: "a" })).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: "All" }));
    fireEvent.click(screen.getByRole("tab", { name: /Needs you/ }));
    expect(screen.queryByText("KB5034441", { selector: "a" })).toBeNull();
    expect(
      screen.getByText("Policy bundle v14", { selector: "a" }),
    ).toBeTruthy();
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

  it("views releases as Security (policy) or IT (agent, patch)", async () => {
    vi.spyOn(fr, "fleetReleases").mockResolvedValue(sample);
    show();
    await screen.findByText("Policy bundle v14", { selector: "a" });
    fireEvent.click(screen.getByRole("tab", { name: "IT" }));
    expect(
      screen.queryByText("Policy bundle v14", { selector: "a" }),
    ).toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: "Security" }));
    expect(
      screen.getByText("Policy bundle v14", { selector: "a" }),
    ).toBeTruthy();
  });

  it("opens the promotion window and an agent update from the header", async () => {
    vi.spyOn(fr, "fleetReleases").mockResolvedValue(sample);
    vi.spyOn(api, "session").mockResolvedValue({ role: "admin" } as never);
    vi.spyOn(api, "rolloutWindow").mockResolvedValue({
      enabled: true,
      start_minute: 540,
      end_minute: 1020,
      days: 15,
      timezone: "Asia/Kolkata",
      open_now: true,
    });
    show();
    fireEvent.click(
      await screen.findByRole("button", { name: "Window open · no freeze" }),
    );
    expect(
      await screen.findByText("Promotion window and freezes"),
    ).toBeTruthy();
    fireEvent.keyDown(document.activeElement ?? document.body, {
      key: "Escape",
    });
    expect(
      screen.getByRole("button", { name: "New agent update" }),
    ).toBeTruthy();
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
