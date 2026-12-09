// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";

/*
 * Settings › Not monitored (PRD 38): an administrator lists folders, sites
 * and break times; saving sends them as written and publishes; everyone
 * else reads them.
 */

vi.mock("../lib/privacy", () => ({
  privacyApi: {
    monitoringExclusions: vi.fn(),
    setMonitoringExclusions: vi.fn(),
  },
}));

import { privacyApi } from "../lib/privacy";
import { MonitoringExclusions } from "./MonitoringExclusions";

const m = vi.mocked(privacyApi);

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Not monitored", () => {
  it("saves folders, sites and a lunch break, and says it was published", async () => {
    m.monitoringExclusions.mockResolvedValue({ paths: ["Personal"] });
    m.setMonitoringExclusions.mockImplementation(async (s) => ({
      ...s,
      bundle_published: true,
    }));
    render(<MonitoringExclusions canEdit />);

    const folders = (await screen.findByRole("textbox", {
      name: "Folders not monitored",
    })) as HTMLTextAreaElement;
    expect(folders.value).toBe("Personal");
    fireEvent.change(folders, {
      target: { value: "Personal\n/home/hr-private" },
    });
    fireEvent.change(
      screen.getByRole("textbox", { name: "Sites not monitored" }),
      {
        target: { value: "netbanking.bank.example, *.health.example" },
      },
    );
    fireEvent.click(screen.getByRole("button", { name: "Add a time" }));
    fireEvent.click(screen.getByRole("button", { name: "Save and publish" }));

    await screen.findByText(/Saved and published/);
    expect(m.setMonitoringExclusions).toHaveBeenCalledWith({
      paths: ["Personal", "/home/hr-private"],
      hosts: ["netbanking.bank.example", "*.health.example"],
      windows: [
        {
          days: ["mon", "tue", "wed", "thu", "fri"],
          start: "13:00",
          end: "14:00",
        },
      ],
    });
  });

  it("is read-only to someone who may not change it", async () => {
    m.monitoringExclusions.mockResolvedValue({
      hosts: ["netbanking.bank.example"],
      windows: [{ start: "13:00", end: "14:00" }],
    });
    render(<MonitoringExclusions canEdit={false} />);
    const sites = (await screen.findByRole("textbox", {
      name: "Sites not monitored",
    })) as HTMLTextAreaElement;
    expect(sites.disabled).toBe(true);
    expect(
      screen.queryByRole("button", { name: "Save and publish" }),
    ).toBeNull();
    expect(screen.getByText(/Only an owner or administrator/)).toBeTruthy();
  });
});
