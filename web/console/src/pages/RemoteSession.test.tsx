// @vitest-environment jsdom
// The pre-revamp remote session behaviour the revamp must keep: Control is
// offered only on a session that asked for it and only while control is off
// (mayAskControl), the ticket stays in the header, and the recording tooltip
// does not promise a fixed retention.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";

const requestControl = vi.fn();
const viewerSpy = vi.hoisted(() => ({
  on: undefined as undefined | Record<string, (...a: never[]) => void>,
  sas: vi.fn(),
  paste: vi.fn(),
}));
vi.mock("../lib/remoteViewer", () => ({
  RemoteViewer: class {
    constructor(
      _id: string,
      _token: string,
      on: Record<string, (...a: never[]) => void>,
    ) {
      viewerSpy.on = on;
    }
    start() {
      return Promise.resolve();
    }
    close() {}
    send() {}
    requestControl() {
      requestControl();
    }
    secureAttention() {
      viewerSpy.sas();
    }
    paste(text: string) {
      viewerSpy.paste(text);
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

vi.mock("../lib/api-p8", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p8")>("../lib/api-p8");
  return {
    ...actual,
    remoteNotesApi: {
      list: vi.fn().mockResolvedValue([
        {
          id: "n1",
          session_id: "rs-1",
          author_email: "tech@example.com",
          body: "Reinstalled the add-in.",
          created_at: "2026-11-28T10:50:00Z",
        },
      ]),
      add: vi.fn().mockResolvedValue({
        id: "n2",
        session_id: "rs-1",
        author_email: "me@example.com",
        body: "x",
        created_at: "2026-11-28T10:55:00Z",
      }),
    },
  };
});

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      ...actual.api,
      getDevice: vi.fn().mockRejectedValue(new Error("no")),
      auditLog: vi
        .fn()
        .mockResolvedValue({ entries: [], nextBefore: undefined }),
    },
  };
});

import { remoteApi, type RemoteSession } from "../lib/remote";
import { ApiError, api } from "../lib/api";
import { RemoteSessionPage } from "./RemoteSession";
import { remoteNotesApi } from "../lib/api-p8";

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

describe("Remote session: Activity, Session card and toolbar", () => {
  it("lists the session's audit entries in the Activity card", async () => {
    vi.mocked(remoteApi.get).mockResolvedValue(sess());
    vi.mocked(api.auditLog).mockResolvedValue({
      entries: [
        {
          seq: 3,
          occurred_at: "2026-11-28T10:42:15Z",
          action: "remote.session.consent",
          detail: { outcome: "accepted", local_user: "asha" },
          target_type: "remote_session",
          target_id: "rs-1",
          row_hash: "h",
        },
        {
          seq: 2,
          occurred_at: "2026-11-28T10:41:08Z",
          actor: "tech@example.com",
          action: "remote.session.request",
          target_type: "remote_session",
          target_id: "rs-1",
          row_hash: "h",
        },
      ],
      nextBefore: undefined,
    });
    page();
    const card = await screen.findByRole("region", { name: "Activity" });
    expect(api.auditLog).toHaveBeenCalledWith({
      target_type: "remote_session",
      target_id: "rs-1",
      limit: 100,
    });
    await vi.waitFor(
      () =>
        expect(card.textContent).toMatch(/Request sent by tech@example\.com/),
      { timeout: 4000 },
    );
    await vi.waitFor(() => expect(card.textContent).toMatch(/accepted/), {
      timeout: 4000,
    });
    // Oldest first.
    expect(card.textContent!.indexOf("Request sent")).toBeLessThan(
      card.textContent!.indexOf("accepted"),
    );
    expect(card.textContent).toMatch(/Also in the audit log/);
  });

  it("falls back to the session's times when the log has nothing", async () => {
    vi.mocked(remoteApi.get).mockResolvedValue(sess());
    vi.mocked(api.auditLog).mockResolvedValue({
      entries: [],
      nextBefore: undefined,
    });
    page();
    const card = await screen.findByRole("region", { name: "Activity" });
    await vi.waitFor(
      () => expect(card.textContent).toMatch(/From the session.s own times/),
      { timeout: 4000 },
    );
    expect(card.textContent).toMatch(/Connected/);
  });

  it("links the device to Device 360 and offers File transfer only as off", async () => {
    vi.mocked(remoteApi.get).mockResolvedValue(sess());
    page();
    await screen.findByRole("toolbar", { name: "Session controls" });
    expect(
      screen.getByRole("link", { name: "laptop-one" }).getAttribute("href"),
    ).toBe("/devices/d1");
    const files = screen.getByRole("button", {
      name: /File transfer/,
    }) as HTMLButtonElement;
    expect(files.disabled).toBe(true);
    expect(screen.getByText("Encrypted")).toBeTruthy();
  });
});

describe("Remote session: Ctrl+Alt+Del, clipboard and notes (GB8)", () => {
  it("offers Ctrl+Alt+Del and Clipboard only when the device can, and only under control", async () => {
    vi.mocked(remoteApi.get).mockResolvedValue(
      sess({ capabilities_requested: ["view", "control"] }),
    );
    page();
    await screen.findByRole("toolbar", { name: "Session controls" });
    expect(screen.queryByRole("button", { name: /Ctrl\+Alt\+Del/ })).toBeNull();
    await act(async () => {
      (viewerSpy.on!.features as unknown as (f: string[]) => void)([
        "paste",
        "sas",
      ]);
    });
    const sas = screen.getByRole("button", {
      name: /Ctrl\+Alt\+Del/,
    }) as HTMLButtonElement;
    const clip = screen.getByRole("button", {
      name: /Clipboard/,
    }) as HTMLButtonElement;
    expect(sas.disabled).toBe(true);
    expect(clip.disabled).toBe(true);
    await act(async () => {
      (viewerSpy.on!.control as unknown as (g: boolean) => void)(true);
    });
    expect(sas.disabled).toBe(false);
    fireEvent.click(sas);
    expect(viewerSpy.sas).toHaveBeenCalledTimes(1);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { readText: async () => "hello world", writeText: async () => {} },
    });
    fireEvent.click(clip);
    await vi.waitFor(() =>
      expect(viewerSpy.paste).toHaveBeenCalledWith("hello world"),
    );
  });

  it("lists saved notes and saves a new one", async () => {
    vi.mocked(remoteApi.get).mockResolvedValue(sess());
    page();
    const card = await screen.findByRole("region", { name: "Notes" });
    await vi.waitFor(() =>
      expect(card.textContent).toMatch(/Reinstalled the add-in\./),
    );
    fireEvent.change(screen.getByRole("textbox", { name: "Note" }), {
      target: { value: "Save works now." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save note" }));
    await vi.waitFor(() =>
      expect(vi.mocked(remoteNotesApi.add)).toHaveBeenCalledWith(
        "rs-1",
        "Save works now.",
      ),
    );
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
      screen
        .getByRole("link", { name: /Back to Remote sessions/ })
        .getAttribute("href"),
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
      vi.mocked(remoteApi.get).mockRejectedValue(
        new ApiError(503, "unavailable"),
      );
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
        vi.mocked(remoteApi.get).mockRejectedValue(
          new ApiError(status, "not now"),
        );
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
