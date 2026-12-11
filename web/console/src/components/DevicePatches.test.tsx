// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/patchLive", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/patchLive")>(
      "../lib/patchLive",
    );
  return {
    ...actual,
    patchLiveApi: {
      ...actual.patchLiveApi,
      device: vi.fn(),
      deviceHistory: vi.fn(),
      requestDeviceRestart: vi.fn(),
    },
  };
});

import { patchLiveApi } from "../lib/patchLive";
import { DevicePatches } from "./DevicePatches";

const api = vi.mocked(patchLiveApi);

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("the device's patch card", () => {
  it("says the whole computer restarts, and asks before asking the device", async () => {
    api.device.mockResolvedValue({
      endpoint_id: "d-1",
      hostname: "laptop",
      groups: [],
      state: "compliant",
      reason: "",
      missing: [],
      excepted: [],
      reboot_pending: false,
      reboot_deferrals: 0,
      missing_patches: [],
      excepted_patches: [],
    });
    api.deviceHistory.mockResolvedValue([]);
    api.requestDeviceRestart.mockResolvedValue({ requested_at: "now" });
    render(
      <MemoryRouter>
        <DevicePatches deviceId="d-1" />
      </MemoryRouter>,
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "Restart computer…" }),
    );
    expect(await screen.findByText("Restart this computer?")).toBeTruthy();
    expect(
      screen.getByText(/The whole computer restarts, not just the agent/),
    ).toBeTruthy();
    expect(api.requestDeviceRestart).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Restart computer" }));
    await waitFor(() =>
      expect(api.requestDeviceRestart).toHaveBeenCalledWith(
        "d-1",
        "Requested from device details",
      ),
    );
    expect(await screen.findByText(/^Computer restart requested/)).toBeTruthy();
  });
});
