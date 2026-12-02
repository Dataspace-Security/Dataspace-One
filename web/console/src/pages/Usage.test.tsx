// @vitest-environment jsdom
// The pre-revamp Usage & quotas behaviour the restyle must keep: the 30-day
// default, the range tabs that refetch and clear the download message, the
// report link and its message, the meters, quotas with their server notes
// and state, the spool note, and the server's message on a failed load.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      usage: vi.fn(),
      usageExportURL: actual.api.usageExportURL,
    },
  };
});

import { api, type UsageReport } from "../lib/api";
import { Usage } from "./Usage";

const m = api as unknown as { usage: ReturnType<typeof vi.fn> };

const report: UsageReport = {
  days: 30,
  since: "2026-10-28T00:00:00Z",
  generated_at: "2026-11-27T00:00:00Z",
  seats: { used: 14, max: 25, left: 11, source: "tenant" },
  retention: { event_days: 90, is_default: true, oldest_event_days: null },
  edm: {
    datasets: 1,
    dataset_records: 1000,
    fingerprints: 2,
    fingerprint_shingles: 500,
    limit: null,
    max_rows_per_dataset: 100000,
  },
  events_per_day: [
    { day: "2026-11-26", total: 12, would_block: 3 },
    { day: "2026-11-27", total: 4, would_block: 0 },
  ],
  by_channel: [{ channel: "usb", events: 16 }],
  api: { limit_per_minute: 600, window_seconds: 60, peak_per_minute: null },
  quotas: [
    {
      id: "ingest",
      name: "Ingest batches",
      unit: "count",
      limit: 100,
      peak: 96,
      state: "near",
      note: "per minute per workspace",
    },
  ],
  ingest: { throttle_drops_events: false, retry_after_seconds: 5 },
  metering: { lines: [], total_paise: 0 },
} as unknown as UsageReport;

function page() {
  return render(
    <TooltipProvider>
      <MemoryRouter>
        <Usage
          session={{
            user_id: "u",
            tenant_id: "t",
            email: "a@acme.in",
            role: "admin",
            may_view_evidence: false,
          }}
          onUnauthenticated={() => {}}
        />
      </MemoryRouter>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  vi.stubGlobal(
    "matchMedia",
    (query: string) =>
      ({
        matches: false,
        media: query,
        addEventListener: () => {},
        removeEventListener: () => {},
      }) as unknown as MediaQueryList,
  );
  m.usage.mockResolvedValue(report);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe("Usage & quotas", () => {
  it("loads 30 days by default and shows the meters, chart, quotas and spool note", async () => {
    page();
    expect(await screen.findByText("Device seats")).toBeTruthy();
    expect(m.usage).toHaveBeenCalledWith(30);
    expect(screen.getByText("11 left")).toBeTruthy();
    expect(screen.getByText(/peak not recorded over 30 days/)).toBeTruthy();
    expect(
      screen.getByRole("img", {
        name: "16 events over 30 days, 3 would block",
      }),
    ).toBeTruthy();
    expect(screen.getByText("USB")).toBeTruthy();
    const row = screen.getByText("Ingest batches").closest("tr")!;
    expect(row.getAttribute("title")).toBe("per minute per workspace");
    expect(screen.getByText("Near")).toBeTruthy();
    expect(
      screen.getByText(/Hitting a quota never drops an event on the server/),
    ).toBeTruthy();
    expect(
      screen.getByText(/No metered features on this workspace/),
    ).toBeTruthy();
  });

  it("the report link downloads the chosen range and a range change clears its message", async () => {
    page();
    const link = await screen.findByRole("link", { name: /Usage report/ });
    expect(link.getAttribute("href")).toBe("/api/v1/usage/export?days=30");
    expect(link.getAttribute("download")).toBe("usage-30d.csv");
    fireEvent.click(link);
    expect(
      screen.getByText(
        "usage-30d.csv is downloading: one row per day, detector counts only.",
      ),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: "7 d" }));
    await waitFor(() => expect(m.usage).toHaveBeenCalledWith(7));
    expect(screen.queryByText(/is downloading/)).toBeNull();
  });

  it("shows the server's message when the load fails", async () => {
    m.usage.mockRejectedValue(new Error("usage offline"));
    page();
    expect(await screen.findByText("usage offline")).toBeTruthy();
  });
});
