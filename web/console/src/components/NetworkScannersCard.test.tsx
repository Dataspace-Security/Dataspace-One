// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

Element.prototype.scrollIntoView ??= () => {};
import { api, type NetworkScanners } from "../lib/api";
import { NetworkScannersCard, sourceLabel } from "./NetworkScannersCard";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const base: NetworkScanners = {
  enabled: true,
  interval_hours: 24,
  rate_per_second: 10,
  ports: [22, 135, 445, 548, 3389, 5985],
  max_prefix: 22,
  can_designate: true,
  scanners: [],
};

describe("NetworkScannersCard", () => {
  it("chooses a scanner device and shows its last scan", async () => {
    const list = vi
      .spyOn(api, "networkScanners")
      .mockResolvedValueOnce(base)
      .mockResolvedValue({
        ...base,
        scanners: [
          {
            device_id: "d1",
            hostname: "lab-01",
            os: "linux",
            last_scan: {
              id: "s1",
              device_id: "d1",
              started_at: "2026-12-09T10:00:00Z",
              finished_at: "2026-12-09T10:12:00Z",
              received_at: "2026-12-09T10:12:01Z",
              subnets: ["10.0.0.0/24"],
              probed: 253,
              found: 9,
              new_without_agent: 3,
              icmp: true,
            },
          },
        ],
      });
    vi.spyOn(api, "devices").mockResolvedValue([
      { ID: "d1", Hostname: "lab-01" } as never,
    ]);
    const set = vi
      .spyOn(api, "setNetworkScanner")
      .mockResolvedValue({ network_scanner: true });
    render(<NetworkScannersCard onUnauthenticated={() => {}} />);
    const scanTrigger = await screen.findByLabelText("Device to scan from");
    await waitFor(() => {
      fireEvent.keyDown(scanTrigger, { key: "ArrowDown" });
      expect(screen.getByRole("option", { name: "lab-01" })).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("option", { name: "lab-01" }));
    fireEvent.click(
      screen.getByRole("button", { name: "Scan from this device" }),
    );
    await waitFor(() => expect(set).toHaveBeenCalledWith("d1", true));
    expect(
      await screen.findByText(
        /10\.0\.0\.0\/24: 253 addresses tried, 9 machines found, 3 new without the agent/,
      ),
    ).toBeTruthy();
    expect(list).toHaveBeenCalledTimes(2);
  });

  it("says when the workspace switch is off and hides designation without the permission", async () => {
    vi.spyOn(api, "networkScanners").mockResolvedValue({
      ...base,
      enabled: false,
      can_designate: false,
    });
    vi.spyOn(api, "devices").mockResolvedValue([]);
    render(<NetworkScannersCard onUnauthenticated={() => {}} />);
    expect(
      await screen.findByText(/Scanning is off for this workspace/),
    ).toBeTruthy();
    expect(screen.queryByLabelText("Device to scan from")).toBeNull();
    expect(screen.getByText(/network_scan\.manage/)).toBeTruthy();
  });

  it("names the network scan source for the coverage table", () => {
    expect(sourceLabel("network_scan")).toBe("Found on the network, no agent");
    expect(sourceLabel("dhcp")).toBe("DHCP leases");
    expect(sourceLabel("unknown-source")).toBe("unknown-source");
  });
});
