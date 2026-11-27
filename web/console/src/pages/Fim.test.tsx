// @vitest-environment jsdom
// The pre-revamp File integrity behaviour the revamp must keep: every change
// of a day on screen, a failed refresh that keeps the last good load with
// Try again, and the server's message on a failed first load.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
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
