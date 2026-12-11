// @vitest-environment jsdom
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

const records = vi.fn();
const deviceDaily = vi.fn();
vi.mock("../lib/activity", async (orig) => {
  const real = await orig<typeof import("../lib/activity")>();
  return {
    ...real,
    activityApi: {
      deviceDaily: (...a: unknown[]) => deviceDaily(...a),
      daily: vi.fn(),
      records: (...a: unknown[]) => records(...a),
    },
  };
});

import { ActivityLog } from "./ActivityLog";
import { dayTotals } from "../lib/activity";

afterEach(() => {
  cleanup();
  records.mockReset();
  deviceDaily.mockReset();
});

const daily = {
  since: "2026-11-28",
  archive: true,
  days: [
    {
      day: "2026-12-11",
      channel: "clipboard",
      evaluated: 40,
      reported: 2,
      not_inspected: 1,
      excluded: 0,
    },
    {
      day: "2026-12-11",
      channel: "usb",
      evaluated: 3,
      reported: 1,
      not_inspected: 0,
      excluded: 0,
    },
    {
      day: "2026-12-10",
      channel: "clipboard",
      evaluated: 7,
      reported: 0,
      not_inspected: 0,
      excluded: 0,
    },
  ],
};

describe("activity log", () => {
  it("sums each day over its channels, newest first", () => {
    const t = dayTotals(daily.days);
    expect(t.map((d) => [d.day, d.evaluated, d.reported])).toEqual([
      ["2026-12-11", 43, 3],
      ["2026-12-10", 7, 0],
    ]);
    expect(t[0]!.channels[0]!.channel).toBe("clipboard");
  });

  it("lists a device's records, flagged ones linking to their event", async () => {
    deviceDaily.mockResolvedValue(daily);
    records.mockResolvedValue({
      enabled: true,
      total: 2,
      records: [
        {
          activity_id: "a2",
          device_id: "d1",
          occurred_at: "2026-12-11T10:05:00Z",
          channel: "usb",
          operation: "file_copy",
          actor: { user: "asha" },
          object: { path: "/home/asha/cards.csv", size: 10 },
          inspected: true,
          detectors: [{ detector: "pan", count: 3, confidence: 0.9 }],
          verdict: "block",
          applied: true,
          bundle_version: 8,
          event_id: "e2",
        },
        {
          activity_id: "a1",
          device_id: "d1",
          occurred_at: "2026-12-11T10:01:00Z",
          channel: "clipboard",
          operation: "clipboard_copy",
          actor: { user: "asha" },
          object: { path: "", size: 5 },
          inspected: true,
          verdict: "allow",
          bundle_version: 8,
        },
      ],
    });
    render(
      <MemoryRouter>
        <ActivityLog deviceId="d1" />
      </MemoryRouter>,
    );
    await waitFor(() => expect(screen.getByText("pan ×3")).toBeTruthy());
    expect(records.mock.calls[0]![0]).toMatchObject({ deviceId: "d1" });
    expect(screen.getByText("Nothing")).toBeTruthy();
    expect(screen.getByText("Open event").getAttribute("href")).toBe(
      "/events?open=e2",
    );
    expect(screen.getByText("43")).toBeTruthy();
  });

  it("explains where the records are while the archive is off", async () => {
    deviceDaily.mockResolvedValue({ ...daily, archive: false });
    records.mockResolvedValue({ enabled: false, records: [] });
    render(
      <MemoryRouter>
        <ActivityLog deviceId="d1" />
      </MemoryRouter>,
    );
    await waitFor(() =>
      expect(
        screen.getByText(/The records stay on each device for now/),
      ).toBeTruthy(),
    );
  });
});
