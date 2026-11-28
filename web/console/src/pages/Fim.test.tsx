// @vitest-environment jsdom
// The pre-revamp File integrity behaviour the revamp must keep: every change
// of a day on screen, a failed refresh that keeps the last good load with
// Try again, and the server's message on a failed first load.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";

vi.mock("../lib/itOps", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/itOps")>("../lib/itOps");
  return {
    ...actual,
    itOpsApi: {
      ...actual.itOpsApi,
      fimSummary: vi.fn(),
      capabilities: vi.fn(),
    },
  };
});

import { itOpsApi, type FimLoad } from "../lib/itOps";
import { Fim } from "./Fim";

const summary: FimLoad = {
  forbidden: false,
  capability_enabled: true,
  days: [
    {
      day: "2026-11-26",
      devices: 1,
      changes: 14,
      suppressed: 0,
      groups: Array.from({ length: 14 }, (_, i) => ({
        device_id: "d1",
        hostname: "laptop-one",
        path: `/etc/watched-${i}`,
        kind: "modified",
        category: "system",
        count: 1,
        suppressed_count: 0,
        first_at: "2026-11-26T10:00:00Z",
        last_at: "2026-11-26T10:00:00Z",
      })),
    },
  ],
};

function page() {
  return render(
    <TooltipProvider>
      <MemoryRouter>
        <Fim
          session={{
            user_id: "u",
            tenant_id: "t",
            email: "o@example.com",
            role: "owner",
            may_view_evidence: true,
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
  vi.mocked(itOpsApi.fimSummary).mockResolvedValue(summary);
  vi.mocked(itOpsApi.capabilities).mockResolvedValue({ can_change: false, capabilities: [] });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe("File integrity", () => {
  it("shows every change of a day with no pager", async () => {
    page();
    expect(await screen.findByText("/etc/watched-13")).toBeTruthy();
    expect(screen.getByText("/etc/watched-0")).toBeTruthy();
    expect(screen.queryByText(/Rows per page/)).toBeNull();
  });

  it("keeps the last good load and offers Try again when a refresh fails", async () => {
    page();
    await screen.findByText("/etc/watched-0");
    vi.mocked(itOpsApi.fimSummary).mockRejectedValue(
      new Error("summary timed out"),
    );
    fireEvent.click(screen.getByRole("button", { name: "30 days" }));
    expect(await screen.findByText(/summary timed out/)).toBeTruthy();
    expect(
      screen.getByText(/What is shown below is from the last successful load/),
    ).toBeTruthy();
    expect(screen.getByText("/etc/watched-0")).toBeTruthy();
    vi.mocked(itOpsApi.fimSummary).mockResolvedValue(summary);
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    await vi.waitFor(() =>
      expect(screen.queryByText(/summary timed out/)).toBeNull(),
    );
  });

  it("shows the server's message when the first load fails", async () => {
    vi.mocked(itOpsApi.fimSummary).mockRejectedValue(new Error("fim offline"));
    page();
    expect(await screen.findByText("fim offline")).toBeTruthy();
  });
});

describe("File integrity as fim.html draws it", () => {
  it("links each device to its Device 360 Files tab and labels the change", async () => {
    page();
    const links = await screen.findAllByRole("link", { name: "laptop-one" });
    expect(links[0]!.getAttribute("href")).toBe("/devices/d1?tab=files");
    expect(screen.getAllByText("Modified").length).toBe(14);
  });

  it("filters the changes by path and says when nothing matches", async () => {
    page();
    const box = await screen.findByRole("textbox", { name: "Filter changes by path or device" });
    fireEvent.change(box, { target: { value: "watched-13" } });
    expect(screen.getAllByText(/\/etc\/watched-/).map((n) => n.textContent)).toEqual([
      "/etc/watched-13",
    ]);
    fireEvent.change(box, { target: { value: "nothing-like-this" } });
    expect(screen.getByText("No change matches these filters.")).toBeTruthy();
  });

  it("counts the watched paths in the band", async () => {
    vi.mocked(itOpsApi.capabilities).mockResolvedValue({
      capabilities: [{ name: "fim", enabled: true, options: { extra_paths: ["/opt/a", "/opt/b"] } }],
    } as never);
    page();
    const label = await screen.findByText("watched paths");
    await within(label.parentElement!).findByText("2");
  });
});

import { fimCsv, whenWords } from "../lib/fimTable";
describe("fim table helpers", () => {
  it("writes the CSV of what is shown, guarded against formulas", () => {
    const csv = fimCsv(
      [{ ...summary.days[0]!, groups: [{ ...summary.days[0]!.groups[0]!, path: "=cmd" }] }],
      { q: "", kinds: [], devices: [] },
      false,
    );
    expect(csv.split("\n")[1]).toContain("'=cmd");
  });

  it("words the time as Today or a date", () => {
    const now = new Date("2026-11-28T12:00:00");
    expect(whenWords("2026-11-28T10:42:00", now)).toBe("Today, 10:42");
    expect(whenWords("2026-11-25T16:31:00", now)).toBe("25 Nov, 16:31");
  });
});
