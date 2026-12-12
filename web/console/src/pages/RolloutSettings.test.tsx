// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { RolloutSettings } from "./RolloutSettings";
import { api } from "../lib/api";
import * as p5 from "../lib/api-p5";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Settings › Rollout", () => {
  it("holds the window, and points to Releases and Ring sizes", async () => {
    vi.spyOn(p5, "ringGates").mockResolvedValue({
      gates: [],
      default_soak_seconds: 1800,
    } as never);
    vi.spyOn(api, "rolloutStatus").mockResolvedValue({
      rings: [],
      recent: null,
      enforcement: { disabled: false },
    } as never);
    vi.spyOn(api, "rolloutWindow").mockResolvedValue({
      enabled: true,
      start_minute: 540,
      end_minute: 1020,
      days: 15,
      timezone: "Asia/Kolkata",
      open_now: true,
    });
    render(
      <MemoryRouter>
        <RolloutSettings canEdit={false} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    const win = await screen.findByLabelText("Promotion window and freezes");
    expect(win.textContent).toContain("09:00");
    expect(
      screen.getByRole("link", { name: "Releases" }).getAttribute("href"),
    ).toBe("/releases");
    expect(
      screen.getByRole("link", { name: "Ring sizes" }).getAttribute("href"),
    ).toBe("/settings/ring-sizes");
  });
});
