// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as apiModule from "../../lib/api";
import { patchLiveApi } from "../../lib/patchLive";
import { PeerSharingCard, RelaysCard } from "./Relays";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

Element.prototype.scrollIntoView = vi.fn();

describe("RelaysCard", () => {
  it("lists relays and makes a device one", async () => {
    vi.spyOn(patchLiveApi, "relays").mockResolvedValue({
      relays: [
        {
          device_id: "r1",
          hostname: "BLR-RELAY",
          site: "bangalore",
          port: 8743,
          gateway: true,
          cache_mb: 20480,
          url: "https://10.0.0.5:8743",
        },
        {
          device_id: "r2",
          hostname: "PUNE-01",
          site: "pune",
          port: 8743,
          gateway: false,
          cache_mb: 20480,
        },
      ],
    });
    vi.spyOn(apiModule.api, "devices").mockResolvedValue([
      { ID: "r1", Hostname: "BLR-RELAY" },
      { ID: "d3", Hostname: "DEL-07" },
    ] as unknown as apiModule.Device[]);
    const set = vi.spyOn(patchLiveApi, "setRelay").mockResolvedValue({
      device_id: "d3",
      hostname: "DEL-07",
      site: "delhi",
      port: 8743,
      gateway: false,
      cache_mb: 20480,
    });
    render(<RelaysCard isAdmin onUnauthenticated={() => {}} />);
    expect(
      await screen.findByText("BLR-RELAY", { selector: "td" }),
    ).toBeTruthy();
    expect(screen.getByText("https://10.0.0.5:8743")).toBeTruthy();
    expect(screen.getByText(/waiting for the device to report/)).toBeTruthy();
    await waitFor(() => {
      fireEvent.keyDown(screen.getByLabelText("Device"), {
        key: "ArrowDown",
      });
      expect(screen.getByRole("option", { name: "DEL-07" })).toBeTruthy();
    });
    expect(screen.queryByRole("option", { name: "BLR-RELAY" })).toBeNull();
    fireEvent.click(screen.getByRole("option", { name: "DEL-07" }));
    fireEvent.click(screen.getByRole("button", { name: "Make relay" }));
    await waitFor(() =>
      expect(set).toHaveBeenCalledWith("d3", { port: 8743, gateway: false }),
    );
    expect(
      await screen.findByText(/DEL-07 will serve packages to site delhi/),
    ).toBeTruthy();
  });

  it("offers no changes to a reader", async () => {
    vi.spyOn(patchLiveApi, "relays").mockResolvedValue({ relays: [] });
    render(<RelaysCard isAdmin={false} onUnauthenticated={() => {}} />);
    expect(await screen.findByText(/No patch relays/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Make relay" })).toBeNull();
  });
});

describe("PeerSharingCard", () => {
  it("lists sites and turns sharing on and off", async () => {
    vi.spyOn(patchLiveApi, "peerSharing").mockResolvedValue({
      sites: [{ site: "bangalore", port: 8743, cache_mb: 4096, devices: 42 }],
    });
    const on = vi
      .spyOn(patchLiveApi, "setPeerSharing")
      .mockResolvedValue({ site: "pune" });
    const off = vi
      .spyOn(patchLiveApi, "removePeerSharing")
      .mockResolvedValue(undefined);
    render(<PeerSharingCard isAdmin onUnauthenticated={() => {}} />);
    expect(await screen.findByText("bangalore")).toBeTruthy();
    expect(screen.getByText("42")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Site name"), {
      target: { value: " pune " },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Turn on for this site" }),
    );
    await waitFor(() => expect(on).toHaveBeenCalledWith("pune", {}));
    fireEvent.click(screen.getByRole("button", { name: "Turn off" }));
    await waitFor(() => expect(off).toHaveBeenCalledWith("bangalore"));
  });
});
