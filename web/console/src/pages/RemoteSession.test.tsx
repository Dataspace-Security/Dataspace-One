// @vitest-environment jsdom
// The pre-revamp remote session behaviour the revamp must keep: Control is
// offered only on a session that asked for it and only while control is off
// (mayAskControl), the ticket stays in the header, and the recording tooltip
// does not promise a fixed retention.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";

const requestControl = vi.fn();
vi.mock("../lib/remoteViewer", () => ({
  RemoteViewer: class {
    start() {
      return Promise.resolve();
    }
    close() {}
    send() {}
    requestControl() {
      requestControl();
    }
  },
}));
vi.mock("../lib/remote", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/remote")>("../lib/remote");
  return {
    ...actual,
    tokenFor: () => "token",
    remoteApi: { ...actual.remoteApi, get: vi.fn() },
  };
});

import { remoteApi, type RemoteSession } from "../lib/remote";
import { ApiError } from "../lib/api";
import { RemoteSessionPage } from "./RemoteSession";

function sess(over: Partial<RemoteSession> = {}): RemoteSession {
  return {
    id: "rs-1",
    device_id: "d1",
    hostname: "laptop-one",
    technician_id: "u",
    technician_email: "tech@example.com",
    technician_name: "Tech",
    reason: "Printer setup",
    ticket: "HD-42",
    capabilities_requested: ["view"],
    capabilities_granted: ["view"],
    capabilities_used: [],
    unattended: false,
    state: "active",
    consent: "accepted",
    local_user: "asha",
    recorded: false,
    requested_at: new Date().toISOString(),
    started_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 3_600_000).toISOString(),
    end_reason: "",
    ended_by: "",
    ...over,
  } as RemoteSession;
}

function page() {
  return render(
    <TooltipProvider>
      <MemoryRouter initialEntries={["/remote/rs-1"]}>
        <Routes>
          <Route
            path="/remote/:id"
            element={
              <RemoteSessionPage
                session={{
                  user_id: "u",
                  tenant_id: "t",
                  email: "tech@example.com",
                  role: "admin",
                  may_view_evidence: true,
                }}
                onUnauthenticated={() => {}}
              />
            }
          />
        </Routes>
      </MemoryRouter>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  requestControl.mockClear();
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Remote session", () => {
  it("offers no Control on a view-only session", async () => {
    vi.mocked(remoteApi.get).mockResolvedValue(sess());
    page();
    await screen.findByRole("toolbar", { name: "Session controls" });
    expect(screen.queryByRole("button", { name: /Control/ })).toBeNull();
  });

  it("asks for control once, then not again while the request is out", async () => {
    vi.mocked(remoteApi.get).mockResolvedValue(
      sess({ capabilities_requested: ["view", "control"] }),
    );
    page();
    const btn = await screen.findByRole("button", { name: /Control/ });
    fireEvent.click(btn);
    expect(requestControl).toHaveBeenCalledTimes(1);
    const again = screen.getByRole("button", { name: /Control/ });
    expect((again as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(again);
    expect(requestControl).toHaveBeenCalledTimes(1);
  });

  it("keeps the ticket beside the reason in the header", async () => {
    vi.mocked(remoteApi.get).mockResolvedValue(sess());
    page();
    expect(await screen.findByText(/Printer setup · HD-42/)).toBeTruthy();
  });
});

describe("Remote session: unknown or unreachable", () => {
  it("shows a not-found state for a removed session and stops asking", async () => {
    vi.mocked(remoteApi.get).mockRejectedValue(new ApiError(404, "not found"));
    page();
    expect(
      await screen.findByText("This session doesn't exist or was removed."),
    ).toBeTruthy();
    expect(
      screen.getByRole("link", { name: /Back to Remote sessions/ }).getAttribute("href"),
    ).toBe("/remote");
    expect(screen.queryByText("not found")).toBeNull();
    expect(screen.queryByRole("button", { name: /Try again/ })).toBeNull();
    // No polling loop: still one read well after the 1 s poll would fire.
    await new Promise((r) => setTimeout(r, 1300));
    expect(remoteApi.get).toHaveBeenCalledTimes(1);
  });

  it("keeps retrying a server error, backing off", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      vi.mocked(remoteApi.get).mockRejectedValue(new ApiError(503, "unavailable"));
      page();
      await vi.waitFor(() => expect(remoteApi.get).toHaveBeenCalledTimes(1));
      // The first retry waits 2 s, not the old 1 s.
      await vi.advanceTimersByTimeAsync(1500);
      expect(remoteApi.get).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(700);
      expect(remoteApi.get).toHaveBeenCalledTimes(2);
      // The next waits 4 s.
      await vi.advanceTimersByTimeAsync(3000);
      expect(remoteApi.get).toHaveBeenCalledTimes(2);
      await vi.advanceTimersByTimeAsync(1200);
      expect(remoteApi.get).toHaveBeenCalledTimes(3);
    } finally {
      vi.useRealTimers();
    }
  });

  it("keeps polling through a rate limit and a refusal, backing off", async () => {
    for (const status of [429, 403]) {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      try {
        vi.mocked(remoteApi.get).mockReset();
        vi.mocked(remoteApi.get).mockRejectedValue(new ApiError(status, "not now"));
        page();
        await vi.waitFor(() => expect(remoteApi.get).toHaveBeenCalledTimes(1));
        await vi.advanceTimersByTimeAsync(2200);
        expect(remoteApi.get, String(status)).toHaveBeenCalledTimes(2);
        await vi.advanceTimersByTimeAsync(4200);
        expect(remoteApi.get, String(status)).toHaveBeenCalledTimes(3);
      } finally {
        vi.useRealTimers();
        cleanup();
      }
    }
  });
});
