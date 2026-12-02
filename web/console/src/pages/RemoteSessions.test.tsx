// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/remote", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/remote")>("../lib/remote");
  return {
    ...actual,
    remoteApi: { ...actual.remoteApi, list: vi.fn(), settings: vi.fn() },
  };
});
vi.mock("../lib/itOps", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/itOps")>("../lib/itOps");
  return {
    ...actual,
    itOpsApi: { ...actual.itOpsApi, capabilities: vi.fn() },
  };
});

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      ...actual.api,
      devices: vi.fn().mockResolvedValue([]),
      auditLog: vi.fn().mockResolvedValue({ entries: [] }),
    },
  };
});

import { ApiError, api } from "../lib/api";
import { remoteApi, type RemoteSession } from "../lib/remote";
import { itOpsApi } from "../lib/itOps";
import {
  RemoteSessions,
  consentChipLabel,
  filterSessions,
} from "./RemoteSessions";

// Radix measures an open tooltip; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

function session(role: string) {
  return {
    user_id: "u",
    tenant_id: "t",
    email: "x@example.com",
    role,
    may_view_evidence: true,
  };
}

function renderAs(role: string) {
  render(
    <MemoryRouter initialEntries={["/remote"]}>
      <RemoteSessions session={session(role)} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );
}

const capabilityOff = new ApiError(
  409,
  "Remote connect is switched off for this workspace.",
  "capability_off",
);

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Remote sessions with the capability off", () => {
  it("shows the empty state and a link to Security controls on 409 capability_off", async () => {
    vi.mocked(remoteApi.list).mockRejectedValue(capabilityOff);
    vi.mocked(remoteApi.settings).mockRejectedValue(capabilityOff);
    vi.mocked(itOpsApi.capabilities).mockRejectedValue(new Error("no"));
    renderAs("owner");
    expect(
      await screen.findByText(
        "Remote connect is switched off for this workspace",
      ),
    ).toBeTruthy();
    const link = screen.getByRole("link", {
      name: "Settings › Security controls",
    });
    expect(link.getAttribute("href")).toBe("/settings/security");
    expect(
      screen.getByText(/you switch on the Remote connect capability/),
    ).toBeTruthy();
    // The refusal is the empty state, not an error box.
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByText(/No remote sessions yet/)).toBeNull();
  });

  it("tells everyone else that only the owner can switch it on", async () => {
    vi.mocked(remoteApi.list).mockRejectedValue(capabilityOff);
    vi.mocked(remoteApi.settings).mockRejectedValue(capabilityOff);
    vi.mocked(itOpsApi.capabilities).mockRejectedValue(new Error("no"));
    renderAs("analyst");
    expect(await screen.findByText(/Only the owner can\./)).toBeTruthy();
    expect(screen.queryByText(/you switch on/)).toBeNull();
  });

  it("shows the same state when the capability reads off, with the history still listed", async () => {
    vi.mocked(remoteApi.list).mockResolvedValue([]);
    vi.mocked(remoteApi.settings).mockResolvedValue({
      enabled: true,
      unattended_enabled: false,
      recording_enabled: false,
      recording_retention_days: 30,
      available: true,
      turn: true,
      can: [],
      owner: true,
    });
    vi.mocked(itOpsApi.capabilities).mockResolvedValue({
      can_change: true,
      capabilities: [
        {
          name: "remote_connect",
          label: "Remote connect",
          description: "",
          enabled: false,
          options: {},
          permissions: [],
          held: [],
        },
      ],
    });
    renderAs("owner");
    expect(
      await screen.findByText(
        "Remote connect is switched off for this workspace",
      ),
    ).toBeTruthy();
    // The history was read, so its figures are known: 0, not a dash.
    const band = screen.getByRole("group", { name: "Page summary" });
    await waitFor(() =>
      expect(
        within(band).getByText("sessions this week").parentElement!.textContent,
      ).toMatch(/0/),
    );
  });

  it("lists sessions as before when both switches are on", async () => {
    vi.mocked(remoteApi.list).mockResolvedValue([]);
    vi.mocked(remoteApi.settings).mockRejectedValue(new Error("x"));
    vi.mocked(itOpsApi.capabilities).mockRejectedValue(new Error("x"));
    renderAs("owner");
    expect(await screen.findByText("No remote sessions yet.")).toBeTruthy();
    expect(
      screen.queryByText("Remote connect is switched off for this workspace"),
    ).toBeNull();
  });
});

function remoteRow(i: number): RemoteSession {
  return {
    id: `rs-${i}`,
    device_id: "d1",
    hostname: `host-${i}`,
    technician_email: "tech@example.com",
    technician_name: "Tech",
    reason: "Printer setup",
    ticket: "",
    capabilities_requested: [],
    capabilities_granted: [],
    capabilities_used: [],
    unattended: false,
    state: "ended",
    consent: "accepted",
    local_user: "asha",
    recorded: false,
    requested_at: new Date(Date.now() - i * 60_000).toISOString(),
    expires_at: new Date().toISOString(),
    end_reason: "",
    ended_by: "",
  } as RemoteSession;
}

describe("Remote sessions list parity", () => {
  function wide() {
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
  }

  it("links each row to its session and shows every row", async () => {
    wide();
    vi.mocked(remoteApi.list).mockResolvedValue(
      Array.from({ length: 14 }, (_, i) => remoteRow(i)),
    );
    vi.mocked(remoteApi.settings).mockRejectedValue(new Error("x"));
    vi.mocked(itOpsApi.capabilities).mockRejectedValue(new Error("x"));
    renderAs("owner");
    await screen.findByText("host-13");
    const links = screen
      .getAllByRole("link")
      .map((a) => a.getAttribute("href"));
    expect(links).toContain("/remote/rs-0");
    expect(links).toContain("/remote/rs-13");
    expect(screen.queryByText(/Rows per page/)).toBeNull();
    vi.unstubAllGlobals();
  });

  it("keeps the rows on screen with the error above them when a refresh fails", async () => {
    wide();
    vi.mocked(remoteApi.list).mockResolvedValueOnce([remoteRow(0)]);
    vi.mocked(remoteApi.list).mockRejectedValue(new Error("relay down"));
    vi.mocked(remoteApi.settings).mockRejectedValue(new Error("x"));
    vi.mocked(itOpsApi.capabilities).mockRejectedValue(new Error("x"));
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      renderAs("owner");
      await screen.findByText("host-0");
      await vi.advanceTimersByTimeAsync(15_000);
      expect(await screen.findByText(/relay down/)).toBeTruthy();
      expect(screen.getByText("host-0")).toBeTruthy();
      expect(screen.getByRole("button", { name: "Try again" })).toBeTruthy();
    } finally {
      vi.useRealTimers();
      vi.unstubAllGlobals();
    }
  });

  it("shows the server's message when the first load fails", async () => {
    vi.mocked(remoteApi.list).mockRejectedValue(new Error("relay down"));
    vi.mocked(remoteApi.settings).mockRejectedValue(new Error("x"));
    vi.mocked(itOpsApi.capabilities).mockRejectedValue(new Error("x"));
    renderAs("owner");
    expect(await screen.findByText("relay down")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Retry/ }));
  });
});

describe("Remote sessions Export with nothing listed", () => {
  it("is off, and says why on keyboard focus", async () => {
    vi.mocked(remoteApi.list).mockResolvedValue([]);
    vi.mocked(remoteApi.settings).mockRejectedValue(new Error("x"));
    vi.mocked(itOpsApi.capabilities).mockRejectedValue(new Error("x"));
    renderAs("owner");
    const exportButton = (await screen.findByRole("button", {
      name: /Export/,
    })) as HTMLButtonElement;
    expect(exportButton.disabled).toBe(true);
    // The focusable wrapper carries the reason the disabled button can't.
    const wrapper = exportButton.closest(
      '[data-slot="export-disabled"]',
    ) as HTMLElement;
    expect(wrapper.tabIndex).toBe(0);
    await act(async () => {
      fireEvent.focus(wrapper);
    });
    expect(
      (
        await screen.findAllByText(
          "Nothing to export: no sessions are listed below.",
        )
      ).length,
    ).toBeGreaterThan(0);
  });
});

describe("Remote sessions filters (client-side, over the loaded list)", () => {
  const now = Date.parse("2026-11-28T12:00:00Z");
  const rows: RemoteSession[] = [
    {
      ...remoteRow(0),
      id: "a",
      state: "active",
      ended_at: undefined,
      requested_at: "2026-11-28T11:00:00Z",
      technician_email: "sam@x.in",
    },
    {
      ...remoteRow(1),
      id: "b",
      state: "denied",
      consent: "denied",
      ended_at: "2026-11-25T10:00:00Z",
      requested_at: "2026-11-25T10:00:00Z",
    },
    {
      ...remoteRow(2),
      id: "c",
      state: "timed_out",
      consent: "timed_out",
      ended_at: "2026-11-01T10:00:00Z",
      requested_at: "2026-11-01T10:00:00Z",
    },
    {
      ...remoteRow(3),
      id: "d",
      state: "ended",
      ended_at: "2026-09-01T10:00:00Z",
      requested_at: "2026-09-01T10:00:00Z",
      reason: "VPN broken",
    },
  ];
  const none = { q: "", hours: 0, status: [], consent: [], starter: [] };
  const ids = (r: RemoteSession[]) => r.map((x) => x.id);

  it("keeps everything with no filter", () => {
    expect(ids(filterSessions(rows, none, now))).toEqual(["a", "b", "c", "d"]);
  });
  it("filters by status, telling declined and timed out apart", () => {
    expect(
      ids(filterSessions(rows, { ...none, status: ["declined"] }, now)),
    ).toEqual(["b"]);
    expect(
      ids(filterSessions(rows, { ...none, status: ["timed_out"] }, now)),
    ).toEqual(["c"]);
    expect(
      ids(filterSessions(rows, { ...none, status: ["live", "ended"] }, now)),
    ).toEqual(["a", "d"]);
  });
  it("filters by consent and by who started it", () => {
    expect(
      ids(filterSessions(rows, { ...none, consent: ["accepted"] }, now)),
    ).toEqual(["a", "d"]);
    expect(
      ids(filterSessions(rows, { ...none, starter: ["sam@x.in"] }, now)),
    ).toEqual(["a"]);
  });
  it("narrows to the range and the search", () => {
    expect(ids(filterSessions(rows, { ...none, hours: 24 * 7 }, now))).toEqual([
      "a",
      "b",
    ]);
    expect(ids(filterSessions(rows, { ...none, hours: 24 * 30 }, now))).toEqual(
      ["a", "b", "c"],
    );
    expect(ids(filterSessions(rows, { ...none, q: "vpn" }, now))).toEqual([
      "d",
    ]);
  });
  it("puts the decision time on a live session's consent chip only", () => {
    const live = { ...rows[0]!, decided_at: "2026-11-28T05:12:00Z" };
    expect(consentChipLabel(live)).toMatch(/^Accepted \d\d:\d\d$/);
    expect(consentChipLabel({ ...live, state: "ended" })).toBe("Accepted");
    expect(consentChipLabel(rows[1]!)).toBe("Declined");
  });
});

describe("Remote sessions rows", () => {
  function wide() {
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
  }

  it("shows Declined for a refused request, a dash for its recording, and the filters", async () => {
    wide();
    vi.mocked(remoteApi.list).mockResolvedValue([
      {
        ...remoteRow(0),
        state: "denied",
        consent: "denied",
        ended_at: new Date().toISOString(),
      },
    ]);
    vi.mocked(remoteApi.settings).mockRejectedValue(new Error("x"));
    vi.mocked(itOpsApi.capabilities).mockRejectedValue(new Error("x"));
    renderAs("owner");
    await screen.findByText("host-0");
    expect(screen.getAllByText("Declined").length).toBeGreaterThan(0);
    expect(screen.queryByText("Ended")).toBeNull();
    for (const f of ["status", "consent", "starter"])
      expect(document.querySelector(`[data-facet="${f}"]`)).toBeTruthy();
    expect(screen.getByRole("combobox", { name: "When" })).toBeTruthy();
    expect(
      screen.getByRole("link", { name: /host-0/ }).getAttribute("href"),
    ).toBe("/devices/d1");
    vi.unstubAllGlobals();
  });

  it("opens View log with the session's audit entries", async () => {
    wide();
    vi.mocked(remoteApi.list).mockResolvedValue([remoteRow(0)]);
    vi.mocked(remoteApi.settings).mockRejectedValue(new Error("x"));
    vi.mocked(itOpsApi.capabilities).mockRejectedValue(new Error("x"));
    vi.mocked(api.auditLog).mockResolvedValue({
      entries: [
        {
          seq: 7,
          occurred_at: "2026-11-28T10:41:08Z",
          actor: "tech@example.com",
          action: "remote.session.request",
          target_type: "remote_session",
          target_id: "rs-0",
          row_hash: "h",
        },
        {
          seq: 8,
          occurred_at: "2026-11-28T10:42:15Z",
          action: "remote.session.consent",
          target_type: "remote_session",
          target_id: "rs-0",
          detail: { outcome: "accepted", local_user: "asha" },
          row_hash: "h",
        },
      ],
      nextBefore: undefined,
    });
    renderAs("owner");
    await screen.findByText("host-0");
    fireEvent.click(screen.getByRole("button", { name: "View log" }));
    expect(await screen.findByText("Session log")).toBeTruthy();
    expect(await screen.findByText(/Request sent by/)).toBeTruthy();
    expect(screen.getByText(/accepted/)).toBeTruthy();
    expect(api.auditLog).toHaveBeenCalledWith({
      target_type: "remote_session",
      target_id: "rs-0",
      limit: 100,
    });
    expect(
      screen
        .getByRole("link", { name: /Open these entries in the Audit log/ })
        .getAttribute("href"),
    ).toBe("/audit?target_type=remote_session&target_id=rs-0");
    vi.unstubAllGlobals();
  });
});
