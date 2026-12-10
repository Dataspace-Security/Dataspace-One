// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";

const { pending, known, p2Known } = vi.hoisted(() => ({
  pending: () => new Promise(() => {}),
  known: {
    removableEstate: vi.fn(),
    devices: vi.fn(async () => [
      { ID: "0d0e0f10-0000-4000-8000-000000000001", Hostname: "ACME-BLR-008" },
    ]),
    policies: vi.fn(async () => [
      { ID: "p-1", Name: "Aadhaar to removable media", CurrentVersion: 2 },
    ]),
  } as Record<string, unknown>,
  p2Known: {
    eventGroups: vi.fn(),
    reportNotSensitive: vi.fn(async () => ({ id: "f-1", detector: "aadhaar" })),
    withdrawNotSensitive: vi.fn(async () => ({ withdrawn: true })),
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
vi.mock("../lib/api-p2", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p2")>("../lib/api-p2");
  return {
    ...actual,
    p2Api: new Proxy(p2Known, {
      get: (t, p: string) =>
        p in t
          ? t[p]
          : ((actual.p2Api as Record<string, unknown>)[p] ?? (() => pending())),
    }),
  };
});

import { api, type EventRow } from "../lib/api";
import { p2Api, type EventGroup, type EventGroupPage } from "../lib/api-p2";
import { Events, eventsUrl, filtersFromUrl } from "./Events";
import { PHONE_QUERY } from "../lib/responsive";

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
    policy_id: "p-1",
    policy_version: 1,
    actor_user: "ravi.k@acme.example",
    incident_id: "i-1",
    ...over,
  } as EventRow;
}

function group(event: EventRow, count = 1): EventGroup {
  const t0 = new Date(event.occurred_at).getTime();
  return {
    event,
    count,
    first: new Date(t0 - (count - 1) * 60_000).toISOString(),
    last: event.occurred_at,
    occurrences: Array.from({ length: count }, (_, i) => ({
      id: `${event.id}-o${i}`,
      occurred_at: new Date(t0 - i * 60_000).toISOString(),
      operation: "file_copy",
      verdict: event.verdict,
      enforced: event.enforced,
    })),
  };
}

function page(
  groups: EventGroup[],
  over: Partial<EventGroupPage> = {},
): EventGroupPage {
  return {
    groups,
    total_groups: groups.length,
    total_events: groups.reduce((n, g) => n + g.count, 0),
    offset: 0,
    limit: 25,
    grouped: true,
    counts: {
      events: groups.reduce((n, g) => n + g.count, 0),
      blocked: 7,
      blocked_enforced: 0,
      warned: 2,
      justified: 1,
      by_channel: { usb: 6, ai_prompt: 3 },
    },
    ...over,
  };
}

const session = {
  user_id: "u-1",
  tenant_id: "t-1",
  email: "admin@acme.example",
  role: "admin",
  may_view_evidence: false,
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
} as any;

function Where() {
  const loc = useLocation();
  return <output data-testid="where">{loc.pathname + loc.search}</output>;
}

function renderEvents(path = "/events") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Where />
      <Events session={session} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );
}

const lastQuery = () => vi.mocked(p2Api.eventGroups).mock.calls.at(-1)![0]!;

beforeEach(() => {
  localStorage.clear();
  vi.mocked(api.removableEstate).mockResolvedValue({
    vendors: [
      { vid: "0781", events: 12, endpoints: 2, products: 1, last_seen: at },
    ],
    unidentified: undefined,
  } as never);
  vi.mocked(p2Api.eventGroups).mockResolvedValue(page([group(row({}), 6)]));
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("the events page", () => {
  it("says what a monitoring device only would have done, with the raw verdict kept", async () => {
    vi.mocked(p2Api.eventGroups).mockResolvedValue(
      page([
        group(row({})),
        group(
          row({ id: "e-2", verdict: "warn", enforced: true, risk_score: 0 }),
        ),
      ]),
    );
    renderEvents();
    const would = await screen.findByText("Would block");
    expect(would.getAttribute("title")).toBe("block (monitored)");
    expect(screen.getByText("Warned").getAttribute("title")).toBe("warn");
    expect(screen.queryByText("Why · 73")).toBeNull();
    fireEvent.click(
      screen.getAllByRole("button", { name: "Show this event's detail" })[0]!,
    );
    expect(screen.getByText("Why · 73")).toBeTruthy();
    // The page opens on the last 7 days, folded, 25 a page.
    const q = lastQuery();
    expect(q.limit).toBe(25);
    expect(q.group).toBe(true);
    expect(q.since).toBeTruthy();
  });

  it("shows the server's totals in the band and the footer, with a pager", async () => {
    vi.mocked(p2Api.eventGroups).mockResolvedValue(
      page([group(row({}), 6)], { total_groups: 61, total_events: 218 }),
    );
    renderEvents();
    expect(
      await screen.findByText("Showing 1–1 of 61 groups · 218 events"),
    ).toBeTruthy();
    expect(screen.getByText("Page 1 of 3")).toBeTruthy();
    const band = screen.getByRole("group", { name: "Page summary" });
    expect(within(band).getByText("events · 7 days")).toBeTruthy();
    expect(within(band).getByText("would have been blocked")).toBeTruthy();
    expect(within(band).getByText("warned · 1 gave a reason")).toBeTruthy();
    expect(within(band).getByText("by channel")).toBeTruthy();
    expect(
      (
        screen.getByRole("button", {
          name: "Previous page",
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    await waitFor(() => expect(lastQuery().offset).toBe(25));
    expect(screen.getByTestId("where").textContent).toContain("page=2");
    fireEvent.keyDown(screen.getByRole("combobox", { name: /Rows per page/ }), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "50" }));
    await waitFor(() =>
      expect(lastQuery()).toMatchObject({ limit: 50, offset: 0 }),
    );
  });

  it("clamps a ?page= past the end to the last page", async () => {
    vi.mocked(p2Api.eventGroups).mockImplementation(async (q) =>
      (q.offset ?? 0) >= 25
        ? page([], { total_groups: 25, total_events: 30 })
        : page([group(row({}), 6)], { total_groups: 25, total_events: 30 }),
    );
    renderEvents("/events?page=10");
    // The clamp is two reads (the empty page past the end, then the last
    // page), so wait for the settled state with room for a loaded machine
    // instead of racing the first render.
    const settled = { timeout: 5000 };
    expect(await screen.findByText("Page 1 of 1", {}, settled)).toBeTruthy();
    await waitFor(() => expect(lastQuery().offset).toBe(0), settled);
    expect(
      await screen.findByText(
        "Showing 1–1 of 25 groups · 30 events",
        {},
        settled,
      ),
    ).toBeTruthy();
    await waitFor(
      () =>
        expect(screen.getByTestId("where").textContent).not.toContain("page="),
      settled,
    );
  });

  it("keeps the first row in view when the layout flips the page size", async () => {
    let phone = false;
    const listeners = new Set<() => void>();
    const real = window.matchMedia;
    window.matchMedia = ((query: string) => ({
      matches: query === PHONE_QUERY ? phone : false,
      media: query,
      addEventListener: (_: string, fn: () => void) => listeners.add(fn),
      removeEventListener: (_: string, fn: () => void) => listeners.delete(fn),
    })) as unknown as typeof window.matchMedia;
    try {
      vi.mocked(p2Api.eventGroups).mockResolvedValue(
        page([group(row({}), 6)], { total_groups: 200, total_events: 400 }),
      );
      renderEvents("/events?page=3");
      await waitFor(() =>
        expect(lastQuery()).toMatchObject({ offset: 50, limit: 25 }),
      );
      phone = true;
      act(() => listeners.forEach((fn) => fn()));
      // Row 51 was first on screen; on 5-row pages that is page 11.
      await waitFor(() =>
        expect(lastQuery()).toMatchObject({ offset: 50, limit: 5 }),
      );
    } finally {
      window.matchMedia = real;
    }
  });

  it("opens on the window a link names (?range=)", async () => {
    renderEvents("/events?range=24h");
    await screen.findByText("events · 24 hours");
    const hoursAgo =
      (Date.now() - new Date(lastQuery().since!).getTime()) / 3_600_000;
    expect(Math.round(hoursAgo)).toBe(24);
  });

  it("filters by several outcomes at once and resets back to the page's own window", async () => {
    renderEvents();
    await screen.findByText("Would block");
    fireEvent.pointerDown(screen.getByRole("button", { name: "Outcome" }), {
      button: 0,
      ctrlKey: false,
    });
    fireEvent.click(
      await screen.findByRole("menuitemcheckbox", {
        name: "Block / would block",
      }),
    );
    fireEvent.click(screen.getByRole("menuitemcheckbox", { name: "Warned" }));
    await waitFor(() => expect(lastQuery().verdict).toEqual(["block", "warn"]));
    expect(screen.getByTestId("where").textContent).toContain(
      "outcome=block%2Cwarn",
    );
    fireEvent.keyDown(document.activeElement ?? document.body, {
      key: "Escape",
    });
    fireEvent.click(await screen.findByRole("button", { name: /Reset/ }));
    await waitFor(() => expect(lastQuery().verdict).toBeUndefined());
    expect(screen.getByTestId("where").textContent).toBe("/events");
  });

  it("folds repeats into one line with ×N and lists each when asked", async () => {
    renderEvents();
    expect(await screen.findByText("×6")).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", { name: "Show this event's detail" }),
    );
    expect(screen.getByText(/6 occurrences between/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "show each" }));
    expect(screen.getAllByText(/Copied · Would block/)).toHaveLength(6);
    // Unticking Group repeats asks the server for every event.
    fireEvent.click(screen.getByRole("checkbox", { name: "Group repeats" }));
    await waitFor(() => expect(lastQuery().group).toBe(false));
  });

  it("opens a row with the policy and version, the person and the mockup's actions", async () => {
    renderEvents();
    fireEvent.click(
      await screen.findByRole("button", { name: "Show this event's detail" }),
    );
    expect(
      await screen.findByRole("link", {
        name: "Aadhaar to removable media · v1",
      }),
    ).toBeTruthy();
    expect(screen.getByText("ravi.k@acme.example")).toBeTruthy();
    expect(
      screen.getByRole("link", { name: /Open incident/ }).getAttribute("href"),
    ).toBe("/incidents/i-1");
    fireEvent.click(screen.getByRole("button", { name: "Not sensitive?" }));
    await waitFor(() =>
      expect(p2Api.reportNotSensitive).toHaveBeenCalledWith("e-1", "aadhaar"),
    );
    expect(
      await screen.findByRole("button", {
        name: "Reported: Aadhaar not sensitive",
      }),
    ).toBeTruthy();
  });

  it("opens a rich event in the three sections: each factor with its points, every detail, the actions", async () => {
    vi.mocked(p2Api.eventGroups).mockResolvedValue(
      page([
        group(
          row({
            object_size: 2_100_000,
            destination_kind: "removable",
            destination_vid: "0781",
            destination_pid: "5581",
            destination_detail: "SanDisk Ultra 64 GB",
          }),
        ),
      ]),
    );
    renderEvents();
    fireEvent.click(
      await screen.findByRole("button", { name: "Show this event's detail" }),
    );
    const why = await screen.findByRole("region", { name: "Why" });
    expect(within(why).getByRole("heading", { name: "Why · 73" })).toBeTruthy();
    const factors = within(why)
      .getAllByRole("listitem")
      .map((li) => li.textContent);
    expect(factors).toEqual([
      "Data classified RESTRICTED+35",
      "moved over USB+38",
    ]);

    const details = screen.getByRole("region", { name: "Details" });
    const labels = [...details.querySelectorAll("dt")].map(
      (d) => d.textContent,
    );
    expect(labels).toEqual([
      "Policy",
      "Person",
      "Label",
      "File size",
      "Full path",
      "Destination",
      "Device",
    ]);
    const values = [...details.querySelectorAll("dd")].map(
      (d) => d.textContent,
    );
    expect(values).toEqual([
      "Aadhaar to removable media · v1",
      "ravi.k@acme.example",
      "RESTRICTED",
      "2.1 MB",
      "C:\\Users\\ravi\\Desktop\\kyc-batch-07.xlsx",
      "Removable · 0781:5581 · SanDisk Ultra 64 GB",
      "ACME-BLR-008",
    ]);
    expect(
      within(details)
        .getByRole("link", { name: "ACME-BLR-008" })
        .getAttribute("href"),
    ).toBe("/devices?device=0d0e0f10-0000-4000-8000-000000000001");

    const actions = screen.getByRole("region", { name: "Actions" });
    expect(
      within(actions).getByRole("heading", { name: "Actions" }),
    ).toBeTruthy();
    expect(
      within(actions).getByRole("link", { name: /Open incident/ }),
    ).toBeTruthy();
    expect(
      within(actions).getByRole("button", { name: "Not sensitive?" }),
    ).toBeTruthy();
  });

  it("opens a logged, unmatched event in the same three sections, saying why it is not scored", async () => {
    vi.mocked(p2Api.eventGroups).mockResolvedValue(
      page([
        group(
          row({
            channel: "file_write",
            operation: "file_write",
            object_path: "/root/Documents/notes.txt",
            label: undefined,
            matches: {},
            verdict: "log",
            risk_score: 0,
            risk_factors: [],
            policy_id: undefined,
            policy_version: undefined,
            actor_user: undefined,
            incident_id: undefined,
          }),
        ),
      ]),
    );
    renderEvents();
    fireEvent.click(
      await screen.findByRole("button", { name: "Show this event's detail" }),
    );
    const why = await screen.findByRole("region", { name: "Why" });
    expect(within(why).getByRole("heading", { name: "Why" })).toBeTruthy();
    expect(within(why).getByText("Not scored")).toBeTruthy();
    expect(
      within(why).getByText(
        "No policy matched, so this event opened no incident and is recorded only. Risk points are counted only for events that open an incident.",
      ),
    ).toBeTruthy();

    // Every row is still there, with "—" where there is nothing to say.
    const details = screen.getByRole("region", { name: "Details" });
    const labels = [...details.querySelectorAll("dt")].map(
      (d) => d.textContent,
    );
    expect(labels).toEqual([
      "Policy",
      "Person",
      "Label",
      "File size",
      "Full path",
      "Destination",
      "Device",
    ]);
    const values = [...details.querySelectorAll("dd")].map(
      (d) => d.textContent,
    );
    expect(values).toEqual([
      "No policy matched",
      "—",
      "—",
      "—",
      "/root/Documents/notes.txt",
      "—",
      "ACME-BLR-008",
    ]);

    // No incident and no match: Evidence is the only action, and still in
    // its section.
    const actions = screen.getByRole("region", { name: "Actions" });
    expect(
      within(actions).queryByRole("link", { name: /Open incident/ }),
    ).toBeNull();
    expect(
      within(actions).queryByRole("button", { name: "Not sensitive?" }),
    ).toBeNull();
    expect(within(actions).getByText(/Evidence/)).toBeTruthy();
  });

  it("puts the no-evidence answer under the Evidence button, inside Actions (I-7)", async () => {
    known.eventEvidence = vi.fn(async () => {
      throw new Error("no evidence was captured for that event");
    });
    render(
      <MemoryRouter initialEntries={["/events"]}>
        <Events
          session={{ ...session, may_view_evidence: true }}
          onUnauthenticated={() => {}}
        />
      </MemoryRouter>,
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "Show this event's detail" }),
    );
    const actions = await screen.findByRole("region", { name: "Actions" });
    fireEvent.click(within(actions).getByRole("button", { name: /Evidence/ }));
    const note = await within(actions).findByText(
      "No evidence was captured for that event",
    );
    // A block on its own line, allowed to wrap: never an inline run to the
    // button's right that the table clips.
    expect(note.className).toMatch(/\bblock\b/);
    expect(note.className).toMatch(/whitespace-normal/);
    expect(note.closest(".inline-flex")).toBeNull();
    delete known.eventEvidence;
  });

  it("names the reported detector after a reload, from the stored report (Detect N4)", async () => {
    vi.mocked(p2Api.eventGroups).mockResolvedValue(
      page([
        {
          ...group(
            row({
              matches: {
                aadhaar: { count: 412, confidence: 0.9 },
                pan: { count: 3, confidence: 0.9 },
              },
            }),
            1,
          ),
          not_sensitive: { count: 1, mine: true, my_detector: "pan" },
        },
      ]),
    );
    renderEvents();
    fireEvent.click(
      await screen.findByRole("button", { name: "Show this event's detail" }),
    );
    expect(
      await screen.findByRole("button", {
        name: "Reported: PAN not sensitive",
      }),
    ).toBeTruthy();
  });

  it("shows the eight mockup columns, Label in the View menu and hidden", async () => {
    renderEvents();
    await screen.findByText("Would block");
    const heads = [...document.querySelectorAll("thead th")]
      .map((t) => t.textContent)
      .filter(Boolean);
    expect(heads).toEqual([
      "Details",
      "When",
      "Channel",
      "What",
      "Where to",
      "Found",
      "Outcome",
      "Risk",
      "Device",
    ]);
    expect(screen.getByRole("link", { name: "ACME-BLR-008" })).toBeTruthy();
  });

  it("exports through the server with the same filters", async () => {
    renderEvents("/events?channel=usb,email");
    const link = await screen.findByRole("link", { name: /Export/ });
    expect(link.getAttribute("href")).toMatch(
      /^\/api\/v1\/events\/export\.csv\?/,
    );
    expect(link.getAttribute("href")).toContain("channel=usb%2Cemail");
    expect(link.getAttribute("href")).not.toContain("offset");
  });

  it("keeps the removable estate, collapsed, with the vendor filter", async () => {
    renderEvents();
    const toggle = await screen.findByRole("button", {
      name: /Removable media in this fleet/,
    });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(toggle);
    fireEvent.click(await screen.findByRole("button", { name: "0781" }));
    await waitFor(() => expect(lastQuery().destination_vid).toBe("0781"));
    expect(await screen.findByText("vendor 0781")).toBeTruthy();
  });

  it("shows the server's message when the first load fails", async () => {
    vi.mocked(p2Api.eventGroups).mockRejectedValue(
      new Error("database is down"),
    );
    renderEvents();
    expect(await screen.findByText(/database is down/)).toBeTruthy();
  });

  it("says so when the filters exclude everything", async () => {
    vi.mocked(p2Api.eventGroups).mockResolvedValue(
      page([], { total_groups: 0, total_events: 0 }),
    );
    renderEvents("/events?channel=print");
    expect(
      await screen.findByText("No events match these filters."),
    ).toBeTruthy();
  });
});

describe("events URL helpers", () => {
  it("round-trips the filters, lists included, through the address", () => {
    const f = {
      channel: ["usb", "email"],
      verdict: ["block"],
      min_risk: 60,
      actor: "ravi.k",
      device_id: "d-1",
    };
    const url = eventsUrl(new URLSearchParams("x=1"), f, 24, false, 2, 50);
    expect(url.get("x")).toBe("1");
    expect(url.get("channel")).toBe("usb,email");
    expect(url.get("page")).toBe("3");
    expect(url.get("rows")).toBe("50");
    expect(url.get("repeats")).toBe("each");
    expect(filtersFromUrl(url)).toEqual(f);
  });
});

describe("round 5: links, keys, labels and evidence (E2, E3, E5)", () => {
  it("keeps the opened event in the address and opens it from a link", async () => {
    renderEvents();
    fireEvent.click(
      await screen.findByRole("button", { name: "Show this event's detail" }),
    );
    await waitFor(() =>
      expect(screen.getByTestId("where").textContent).toContain("open=e-1"),
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Hide this event's detail" }),
    );
    await waitFor(() =>
      expect(screen.getByTestId("where").textContent).not.toContain("open="),
    );
    cleanup();

    renderEvents("/events?open=e-1");
    expect(await screen.findByRole("region", { name: "Why" })).toBeTruthy();
    expect(screen.queryByTestId("events-linked-missing")).toBeNull();
  });

  it("says when a linked event is not in the list", async () => {
    renderEvents("/events?open=gone");
    await screen.findByText("Would block");
    expect(screen.getByTestId("events-linked-missing").textContent).toMatch(
      /linked event isn.t in this list/,
    );
  });

  it("focuses search on / and moves between rows with the arrow keys", async () => {
    vi.mocked(p2Api.eventGroups).mockResolvedValue(
      page([group(row({})), group(row({ id: "e-2" }))]),
    );
    renderEvents();
    const toggles = await screen.findAllByRole("button", {
      name: "Show this event's detail",
    });
    fireEvent.keyDown(window, { key: "/" });
    expect(document.activeElement?.getAttribute("type")).toBe("search");
    toggles[0]!.focus();
    fireEvent.keyDown(toggles[0]!, { key: "ArrowDown" });
    expect(document.activeElement).toBe(toggles[1]);
    fireEvent.keyDown(toggles[1]!, { key: "ArrowUp" });
    expect(document.activeElement).toBe(toggles[0]);
  });

  it("explains why a labelled file with no policy match is not scored", async () => {
    vi.mocked(p2Api.eventGroups).mockResolvedValue(
      page([
        group(
          row({
            risk_score: 0,
            risk_factors: [],
            policy_id: undefined,
            incident_id: undefined,
          }),
        ),
      ]),
    );
    renderEvents();
    fireEvent.click(
      await screen.findByRole("button", { name: "Show this event's detail" }),
    );
    const why = await screen.findByRole("region", { name: "Why" });
    expect(why.textContent).toMatch(
      /such as those for a RESTRICTED label, are counted only for events that open an incident/,
    );
  });

  it("offers Evidence only when something was detected", async () => {
    vi.mocked(p2Api.eventGroups).mockResolvedValue(
      page([group(row({ matches: {} }))]),
    );
    renderEvents();
    fireEvent.click(
      await screen.findByRole("button", { name: "Show this event's detail" }),
    );
    const actions = await screen.findByRole("region", { name: "Actions" });
    expect(
      (
        within(actions).getByRole("button", {
          name: /Evidence/,
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
  });
});

describe("the channel filter's USB choice (E3)", () => {
  it("offers one USB / removable media choice that asks for both", async () => {
    const {
      CHANNEL_CHOICES,
      askedChannels,
      shownChannels,
      channelChoiceLabel,
    } = await import("./Events");
    expect(CHANNEL_CHOICES).not.toContain("removable");
    expect(channelChoiceLabel("usb")).toBe("USB / removable media");
    expect(askedChannels(["usb", "email"])).toEqual([
      "usb",
      "removable",
      "email",
    ]);
    expect(askedChannels([])).toBeUndefined();
    expect(shownChannels(["usb", "removable", "email"])).toEqual([
      "usb",
      "email",
    ]);
    expect(shownChannels(["removable"])).toEqual(["usb"]);
  });
});
