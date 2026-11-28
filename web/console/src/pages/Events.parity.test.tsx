// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";

const { pending, known } = vi.hoisted(() => ({
  pending: () => new Promise(() => {}),
  known: {
    events: vi.fn(),
    removableEstate: vi.fn(),
  } as Record<string, unknown>,
}));
vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: new Proxy(known, {
      get: (t, p: string) => (p in t ? t[p] : () => pending()),
    }),
  };
});

import { api, type EventRow } from "../lib/api";
import { Events, eventsCsv, eventsUrl, filtersFromUrl } from "./Events";

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const at = new Date(Date.now() - 2 * 3_600_000).toISOString();
function row(over: Partial<EventRow>): EventRow {
  return {
    id: "e-1",
    event_id: "e-1",
    device_id: "0d0e0f10-0000-4000-8000-000000000001",
    occurred_at: at,
    received_at: at,
    channel: "usb",
    operation: "file_copy",
    object_path: "C:\\Users\\ravi\\Desktop\\kyc-batch-07.xlsx",
    label: "RESTRICTED",
    matches: { aadhaar: { count: 412, confidence: 0.9 } },
    verdict: "block",
    enforced: false,
    risk_score: 73,
    risk_factors: [
      { name: "label", reason: "Data classified RESTRICTED", points: 35 },
      { name: "usb", reason: "moved over usb", points: 38 },
    ],
    ...over,
  } as EventRow;
}

const session = {
  user_id: "u-1",
  tenant_id: "t-1",
  email: "admin@acme.example",
  role: "admin",
  may_view_evidence: false,
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
} as any;

function renderEvents() {
  return render(
    <MemoryRouter>
      <Events session={session} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.mocked(api.removableEstate).mockResolvedValue({
    vendors: [
      {
        vid: "0781",
        events: 12,
        endpoints: 2,
        products: 1,
        last_seen: at,
      },
    ],
    unidentified: undefined,
  } as never);
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("the events page", () => {
  it("says what a monitoring device only would have done, with the raw verdict kept", async () => {
    vi.mocked(api.events).mockResolvedValue({
      events: [
        row({}),
        row({ id: "e-2", verdict: "warn", enforced: true, risk_score: 0 }),
      ],
    } as never);
    renderEvents();
    const would = await screen.findByText("Would block");
    expect(would.getAttribute("title")).toBe("block (monitored)");
    expect(screen.getByText("Warned").getAttribute("title")).toBe("warn");
    // The derivation is in the row's detail, one click away (the mockup's
    // expandable rows); every row starts closed.
    expect(screen.queryByText(/Why 73/)).toBeNull();
    fireEvent.click(
      screen.getAllByRole("button", { name: "Show this event's detail" })[0]!,
    );
    expect(screen.getByText(/Why 73/)).toBeTruthy();
    expect(screen.getByText(/Data classified RESTRICTED/)).toBeTruthy();
    // The page opens on the last 7 days, sent as `since`, 100 a page.
    const q = vi.mocked(api.events).mock.calls[0]![0]!;
    expect(q.limit).toBe(100);
    expect(q.since).toBeTruthy();
  });

  it("opens on the window a link names (?range=), and on 7 days without one", async () => {
    vi.mocked(api.events).mockResolvedValue({ events: [] } as never);
    const sinceHoursAgo = () => {
      const q = vi.mocked(api.events).mock.calls[0]![0]!;
      return Math.round((Date.now() - Date.parse(q.since!)) / 3_600_000);
    };
    for (const [range, hours] of [
      ["24h", 24],
      ["7d", 24 * 7],
      ["30d", 24 * 30],
      [undefined, 24 * 7],
      ["bogus", 24 * 7],
    ] as const) {
      render(
        <MemoryRouter
          initialEntries={[range ? `/events?range=${range}` : "/events"]}
        >
          <Events session={session} onUnauthenticated={() => {}} />
        </MemoryRouter>,
      );
      await waitFor(() => expect(api.events).toHaveBeenCalled());
      expect(sinceHoursAgo()).toBe(hours);
      cleanup();
      vi.mocked(api.events).mockClear();
    }
  });

  it("fits the card: long cells are cut on one line with the full value in a title", async () => {
    vi.mocked(api.events).mockResolvedValue({
      events: [
        row({
          matches: {
            pan: { count: 210, confidence: 0.9 },
            bank_account: { count: 210, confidence: 0.9 },
          },
          label: "RESTRICTED-FINANCE-TIER-ONE",
        }),
      ],
    } as never);
    const { container } = renderEvents();
    await screen.findByText("Would block");
    // What gives way on a desktop table: a share of the row, then truncation.
    const what = container.querySelector('td[data-label="What"]')!;
    expect(what.className).toContain("min-[900px]:max-w-0");
    expect(what.querySelector("[title]")!.getAttribute("title")).toBe(
      "C:\\Users\\ravi\\Desktop\\kyc-batch-07.xlsx",
    );
    // Found and Label keep every value, in the title when cut.
    const found = container.querySelector('td[data-label="Found"] [title]')!;
    expect(found.getAttribute("title")).toMatch(/pan ×210 · bank.account ×210|bank.account ×210 · pan ×210/i);
    expect(found.querySelector(".truncate")).not.toBeNull();
    const label = container.querySelector('td[data-label="Label"] [title]')!;
    expect(label.getAttribute("title")).toBe("RESTRICTED-FINANCE-TIER-ONE");
    expect(label.className).toContain("truncate");
    // Where to no longer holds a 150 px floor.
    const whereTo = screen.getByRole("columnheader", { name: "Where to" });
    expect(whereTo.className).not.toContain("min-w-[150px]");
  });

  it("filters by facet and resets back to the page's own window", async () => {
    vi.mocked(api.events).mockResolvedValue({ events: [row({})] } as never);
    renderEvents();
    await screen.findByText("Would block");
    fireEvent.change(screen.getByLabelText("Channel"), {
      target: { value: "email" },
    });
    await waitFor(() =>
      expect(
        vi.mocked(api.events).mock.calls.some((c) => c[0]?.channel === "email"),
      ).toBe(true),
    );
    // "All time" is a wider window, not a filter: still one filter active.
    fireEvent.change(screen.getByLabelText("When"), {
      target: { value: "0" },
    });
    await waitFor(() =>
      expect(
        vi
          .mocked(api.events)
          .mock.calls.some((c) => c[0]?.channel === "email" && !c[0]?.since),
      ).toBe(true),
    );
    expect(await screen.findByText(/1 filter active/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText("When"), {
      target: { value: "24" },
    });
    expect(await screen.findByText(/2 filters active/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Reset/ }));
    await waitFor(() => {
      const last = vi.mocked(api.events).mock.calls.at(-1)![0]!;
      expect(last.channel).toBeUndefined();
      expect(last.since).toBeTruthy();
    });
  });

  it("keeps the removable estate, collapsed, with the vendor filter", async () => {
    vi.mocked(api.events).mockResolvedValue({ events: [row({})] } as never);
    renderEvents();
    const toggle = await screen.findByRole("button", {
      name: /Removable media in this fleet/,
    });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(toggle);
    fireEvent.click(await screen.findByRole("button", { name: "0781" }));
    await waitFor(() =>
      expect(
        vi
          .mocked(api.events)
          .mock.calls.some((c) => c[0]?.destination_vid === "0781"),
      ).toBe(true),
    );
    // The device filter has no control of its own, so it is named.
    expect(await screen.findByText("vendor 0781")).toBeTruthy();
  });

  it("pages by timestamp with Load more", async () => {
    const page = Array.from({ length: 100 }, (_, i) =>
      row({ id: `e-${i}`, risk_score: 0 }),
    );
    vi.mocked(api.events)
      .mockResolvedValueOnce({ events: page, nextBefore: at } as never)
      .mockResolvedValue({ events: [] } as never);
    renderEvents();
    const more = await screen.findByRole("button", { name: "Load 100 more" });
    expect(screen.getByText(/Showing 100 events so far/)).toBeTruthy();
    fireEvent.click(more);
    await waitFor(() =>
      expect(
        vi.mocked(api.events).mock.calls.some((c) => c[0]?.before === at),
      ).toBe(true),
    );
    await waitFor(() =>
      expect(screen.queryByRole("button", { name: /Load 100 more/ })).toBeNull(),
    );
  });

  it("keeps the loaded pages when the minute rolls over, until Refresh", async () => {
    const t0 = Date.UTC(2026, 10, 28, 9, 0, 30);
    const clock = vi.spyOn(Date, "now").mockReturnValue(t0);
    const page = Array.from({ length: 100 }, (_, i) =>
      row({ id: `e-${i}`, risk_score: 0 }),
    );
    const second = Array.from({ length: 100 }, (_, i) =>
      row({ id: `f-${i}`, risk_score: 0 }),
    );
    vi.mocked(api.events).mockImplementation((async (q: { before?: string }) =>
      q?.before
        ? { events: second, nextBefore: at }
        : { events: page, nextBefore: at }) as never);
    renderEvents();
    fireEvent.click(await screen.findByRole("button", { name: "Load 100 more" }));
    await screen.findByText(/Showing 200 events so far/);
    const sinceOf = (c: unknown[]) => (c[0] as { since?: string }).since;
    const firstSince = sinceOf(vi.mocked(api.events).mock.calls[0]!);

    // Two minutes later something re-renders the page (a row opens): the
    // window keeps its anchor, so nothing refetches and both pages stay.
    clock.mockReturnValue(t0 + 2 * 60_000);
    const calls = vi.mocked(api.events).mock.calls.length;
    fireEvent.click(
      screen.getAllByRole("button", { name: "Show this event's detail" })[0]!,
    );
    await new Promise((r) => setTimeout(r, 20));
    expect(vi.mocked(api.events).mock.calls.length).toBe(calls);
    expect(screen.getByText(/Showing 200 events so far/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Load 100 more" })).toBeTruthy();

    // Refresh re-anchors to now and starts again from the newest page.
    fireEvent.click(screen.getByRole("button", { name: /^Refresh/ }));
    await waitFor(() =>
      expect(vi.mocked(api.events).mock.calls.length).toBeGreaterThan(calls),
    );
    const refreshed = sinceOf(vi.mocked(api.events).mock.calls.at(-1)!);
    expect(new Date(refreshed!).getTime() - new Date(firstSince!).getTime()).toBe(
      2 * 60_000,
    );
    await screen.findByText(/Showing 100 events so far/);
    clock.mockRestore();
  });

  it("shows the server's message when the first load fails", async () => {
    vi.mocked(api.events).mockRejectedValue(new Error("database is down"));
    renderEvents();
    const alert = await screen.findByRole("alert", {
      name: "Couldn't load events",
    });
    expect(within(alert).getByText("database is down")).toBeTruthy();
  });

  it("opens a row's detail with its policy, person and incident", async () => {
    vi.mocked(api.events).mockResolvedValue({
      events: [
        row({
          incident_id: "inc-9",
          policy_id: "pol-1",
          actor_user: "ravi@acme.example",
        }),
      ],
    } as never);
    renderEvents();
    await screen.findByText("Would block");
    // Clicking the row itself opens it; clicking again closes it.
    fireEvent.click(screen.getByText("kyc-batch-07.xlsx"));
    expect(
      screen.getByRole("link", { name: /Open incident/ }).getAttribute("href"),
    ).toBe("/incidents/inc-9");
    expect(
      screen.getByRole("link", { name: "Open the policy that decided this" }),
    ).toBeTruthy();
    expect(screen.getByText("ravi@acme.example")).toBeTruthy();
    fireEvent.click(screen.getByText("kyc-batch-07.xlsx"));
    expect(screen.queryByRole("link", { name: /Open incident/ })).toBeNull();
  });
});

function Where() {
  const loc = useLocation();
  return <output data-testid="where">{loc.search}</output>;
}

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Where />
      <Events session={session} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );
}

describe("the events page: the mockup's functions", () => {
  it("writes the filters to the URL, reads them back, and Reset clears them", async () => {
    vi.mocked(api.events).mockResolvedValue({ events: [row({})] } as never);
    renderAt("/events?range=30d&outcome=block");
    await screen.findByText("Would block");
    expect(vi.mocked(api.events).mock.calls[0]![0]!.verdict).toBe("block");
    fireEvent.change(screen.getByLabelText("Channel"), {
      target: { value: "usb" },
    });
    await waitFor(() =>
      expect(screen.getByTestId("where").textContent).toBe(
        "?range=30d&outcome=block&channel=usb",
      ),
    );
    fireEvent.click(screen.getByRole("button", { name: /Reset/ }));
    await waitFor(() =>
      expect(screen.getByTestId("where").textContent).toBe(""),
    );
  });

  it("folds repeats into one line with ×N, and lists each when asked", async () => {
    vi.mocked(api.events).mockResolvedValue({
      events: [row({ id: "a" }), row({ id: "b" }), row({ id: "c" })],
    } as never);
    renderAt("/events");
    expect(await screen.findByText("×3")).toBeTruthy();
    expect(screen.getAllByText("kyc-batch-07.xlsx")).toHaveLength(1);
    expect(screen.getByText(/Showing 3 events · 1 line with repeats folded/)).toBeTruthy();
    fireEvent.click(screen.getByText("kyc-batch-07.xlsx"));
    expect(screen.getByText(/3 occurrences between/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "show each" }));
    // Off: every event is its own line, and the address says so.
    fireEvent.click(screen.getByLabelText("Group repeats"));
    expect(screen.getAllByText("kyc-batch-07.xlsx")).toHaveLength(3);
    expect(screen.getByTestId("where").textContent).toBe("?repeats=each");
  });

  it("hides a column from the View menu", async () => {
    localStorage.clear();
    vi.mocked(api.events).mockResolvedValue({ events: [row({})] } as never);
    renderAt("/events");
    await screen.findByText("Would block");
    expect(screen.getByRole("columnheader", { name: "Label" })).toBeTruthy();
    fireEvent.pointerDown(screen.getByRole("button", { name: /View/ }), {
      button: 0,
      ctrlKey: false,
    });
    fireEvent.click(await screen.findByRole("menuitemcheckbox", { name: "Label" }));
    expect(screen.queryByRole("columnheader", { name: "Label" })).toBeNull();
    expect(localStorage.getItem("dlp-events-hidden-columns")).toContain("label");
  });

  it("offers Evidence in an opened row", async () => {
    vi.mocked(api.events).mockResolvedValue({ events: [row({})] } as never);
    renderAt("/events");
    await screen.findByText("Would block");
    fireEvent.click(screen.getByText("kyc-batch-07.xlsx"));
    // Without the grant the page says the grant exists.
    expect(screen.getByText("Evidence requires a separate grant")).toBeTruthy();
  });
});

describe("events export and URL helpers", () => {
  it("exports the loaded rows with the formula guard on every cell", () => {
    const csv = eventsCsv(
      [row({ actor_user: "=HYPERLINK(1)", device_id: "d1", policy_id: "p1" })],
      () => "ACME-1",
      () => "USB policy",
    );
    const [head, line] = csv.split("\n");
    expect(head).toContain("Occurred at,Channel,Operation,File");
    expect(line).toContain("'=HYPERLINK(1)");
    expect(line).toContain("ACME-1");
    expect(line).toContain("USB policy");
    expect(line).toContain("Would block");
  });

  it("round-trips the filters through the address", () => {
    const f = { channel: "usb", min_risk: 60, actor: "ravi", device_id: "d1" };
    const p = eventsUrl(new URLSearchParams("x=1"), f, 24, false);
    expect(p.get("x")).toBe("1");
    expect(p.get("range")).toBe("24h");
    expect(p.get("repeats")).toBe("each");
    expect(filtersFromUrl(p)).toEqual(f);
  });
});
