// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { patchLiveApi, type WindowsChannels } from "../../lib/patchLive";
import { WindowsChannelsCard } from "./WindowsChannels";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const rings = [
  { quality_days: 0, feature_days: 0 },
  { quality_days: 2, feature_days: 30 },
  { quality_days: 4, feature_days: 60 },
  { quality_days: 7, feature_days: 90 },
  { quality_days: 10, feature_days: 120 },
];

describe("WindowsChannelsCard", () => {
  it("turns WUfB on, edits a ring's deferral and saves", async () => {
    const off: WindowsChannels = {
      wufb_enabled: false,
      rings,
      configmgr_defer_os: false,
    };
    vi.spyOn(patchLiveApi, "windowsChannels").mockResolvedValue({
      settings: off,
      ring_names: [],
    });
    const save = vi
      .spyOn(patchLiveApi, "setWindowsChannels")
      .mockImplementation(async (s) => ({ settings: s, ring_names: [] }));
    render(<WindowsChannelsCard />);
    fireEvent.click(
      await screen.findByRole("checkbox", {
        name: "Turn on Windows Update for Business deferrals",
      }),
    );
    fireEvent.change(screen.getByLabelText("broad quality deferral"), {
      target: { value: "5" },
    });
    fireEvent.click(
      screen.getByRole("checkbox", { name: "Leave OS patches to ConfigMgr" }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(save).toHaveBeenCalled());
    const sent = save.mock.calls[0]![0];
    expect(sent.wufb_enabled).toBe(true);
    expect(sent.configmgr_defer_os).toBe(true);
    expect(sent.rings[3]).toEqual({ quality_days: 5, feature_days: 90 });
    expect(await screen.findByText(/Saved/)).toBeTruthy();
  });
});
