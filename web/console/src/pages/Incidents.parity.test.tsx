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
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";

// Anything the page reads that a test does not set stays loading.
const { pending, known, itOpsKnown } = vi.hoisted(() => ({
  pending: () => new Promise(() => {}),
  itOpsKnown: { retrievals: vi.fn() } as Record<string, unknown>,
  known: {
    ticketing: vi.fn(),
    events: vi.fn(),
    createTicket: vi.fn(),
    legalHold: vi.fn(async () => null),
    approvals: vi.fn(async () => []),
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
vi.mock("../lib/inbox", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/inbox")>("../lib/inbox");
  return {
    ...actual,
    inboxApi: new Proxy(
      { incidents: vi.fn(), resolve: vi.fn() } as Record<string, unknown>,
      {
        get: (t, p: string) => (p in t ? t[p] : () => pending()),
      },
    ),
  };
});
const { p2Known } = vi.hoisted(() => ({
  p2Known: { incident: vi.fn() } as Record<string, unknown>,
}));
vi.mock("../lib/api-p2", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p2")>("../lib/api-p2");
  return {
    ...actual,
    p2Api: new Proxy(p2Known, {
      get: (t, p: string) => (p in t ? t[p] : () => new Promise(() => {})),
    }),
  };
});
vi.mock("../lib/itOps", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/itOps")>("../lib/itOps");
  return {
    ...actual,
    itOpsApi: new Proxy(itOpsKnown, {
      get: (t, p: string) => (p in t ? t[p] : () => pending()),
    }),
  };
});

import {
  api,
  ApiError,
  INCIDENT_CHANGED_EVENT,
  type Incident,
} from "../lib/api";
import { inboxApi } from "../lib/inbox";
import { itOpsApi } from "../lib/itOps";
import { p2Api, type IncidentDetailResponse } from "../lib/api-p2";
import { Incidents } from "./Incidents";
import { IncidentDetail } from "./IncidentDetail";

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const past = new Date(Date.now() - 4 * 3_600_000).toISOString();
const later = new Date(Date.now() + 30 * 3_600_000).toISOString();

const overdue: Incident = {
  id: "11111111-aaaa-4bbb-8ccc-000000000001",
  status: "new",
  severity: "high",
  risk_score: 73,
  channel: "usb",
  device_id: "dev-1",
  hostname: "ACME-BLR-008",
  user_ref: "ravi.k",
  policy_id: "p-1",
  policy_name: "Aadhaar to removable media",
  policy_version: 1,
  first_seen: past,
  last_seen: past,
  event_count: 6,
  sla_due_at: past,
  number: 43,
  summary: {
    operation: "file_copy",
    object_path: "C:\\Users\\ravi\\kyc-batch-07.xlsx",
    object_size: 2_400_000,
    label: "RESTRICTED",
    matches: { aadhaar: { count: 412, confidence: 0.9 } },
    destination_kind: "removable",
    destination_detail: "SanDisk Ultra",
    verdict: "block",
    enforced: false,
  },
};
const investigating: Incident = {
  ...overdue,
  id: "22222222-aaaa-4bbb-8ccc-000000000002",
  status: "investigating",
  risk_score: 51,
  channel: "ai_prompt",
  hostname: "ACME-DEL-006",
  user_ref: "anita.m",
  sla_due_at: later,
  event_count: 1,
  number: 44,
  summary: {
    operation: "prompt",
    matches: { pan: { count: 3, confidence: 1 } },
    destination_detail: "chatgpt.com",
    verdict: "warn",
    enforced: false,
  },
};

const event = {
  id: "e-1",
  event_id: "e-1",
  device_id: "dev-1",
  incident_id: overdue.id,
  occurred_at: past,
  received_at: past,
  channel: "usb",
  operation: "file_copy",
  object_path: "C:\\Users\\ravi\\kyc-batch-07.xlsx",
  label: "RESTRICTED",
  matches: { aadhaar: { count: 412, confidence: 0.9 } },
  verdict: "block",
  enforced: false,
  risk_score: 73,
};

function detail(): IncidentDetailResponse {
  const at = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString();
  return {
    incident: overdue,
    timeline: [
      {
        kind: "events",
        at: at(5),
        until: at(4.9),
        count: 6,
        event: event as never,
        occurrences: [0, 1, 2, 3, 4, 5].map((i) => ({
          id: `o-${i}`,
          occurred_at: at(5 - i / 60),
          operation: "file_copy",
          verdict: "block",
          enforced: false,
          object_size: 2_400_000,
        })),
      },
      { kind: "opened", at: at(5), policy_version: 1 },
      {
        kind: "assigned",
        at: at(4.5),
        actor: "samiran@acme.example",
        assignee: "anita.m@acme.example",
      },
      {
        kind: "note",
        at: at(4.4),
        actor: "anita.m@acme.example",
        note: {
          id: "n-1",
          incident_id: overdue.id,
          author_email: "anita.m@acme.example",
          body: "Called the branch.",
          created_at: at(4.4),
        },
      },
      { kind: "sla_passed", at: at(1), sla_hours: 4 },
    ],
    event_groups: 1,
    events_total: 6,
    related: [investigating],
    same_person_others: 2,
    why: [
      { name: "label", reason: "Data classified RESTRICTED", points: 35 },
      { name: "usb", reason: "moved over usb", points: 38 },
    ],
  };
}

function session(role: string) {
  return {
    user_id: "u-1",
    tenant_id: "t-1",
    email: `${role}@acme.example`,
    role,
    may_view_evidence: false,
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
  } as any;
}

function Where() {
  const loc = useLocation();
  return <output data-testid="where">{loc.pathname + loc.search}</output>;
}

function renderAt(path: string, role = "admin") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Where />
      <Routes>
        <Route
          path="/incidents"
          element={
            <Incidents session={session(role)} onUnauthenticated={() => {}} />
          }
        />
        <Route
          path="/incidents/:id"
          element={
            <IncidentDetail
              session={session(role)}
              onUnauthenticated={() => {}}
            />
          }
        />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.mocked(itOpsApi.retrievals).mockImplementation(() => pending() as never);
  vi.mocked(inboxApi.incidents).mockResolvedValue({
    incidents: [overdue, investigating],
    counts: { new: 1, investigating: 1, waiting: 0, resolved: 4 },
    queue: { matching: 2, overdue: 1, unassigned: 2 },
  });
  vi.mocked(api.ticketing).mockResolvedValue({ destinations: [] } as never);
  vi.mocked(p2Api.incident).mockImplementation(async (id: string) => {
    if (id !== overdue.id) throw new Error("not found");
    return detail();
  });
  vi.mocked(api.events).mockResolvedValue({
    events: [
      {
        id: "e-1",
        event_id: "e-1",
        device_id: "dev-1",
        incident_id: overdue.id,
        occurred_at: past,
        received_at: past,
        channel: "usb",
        operation: "file_copy",
        object_path: "C:\\Users\\ravi\\kyc-batch-07.xlsx",
        label: "RESTRICTED",
        matches: { aadhaar: { count: 412, confidence: 0.9 } },
        verdict: "block",
        enforced: false,
        risk_score: 73,
        risk_factors: [
          { name: "label", reason: "Data classified RESTRICTED", points: 35 },
          { name: "usb", reason: "moved over usb", points: 38 },
        ],
      },
    ],
  } as never);
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("the incidents queue", () => {
  it("opens on Open with every open row, the plain sentence and the overdue SLA", async () => {
    renderAt("/incidents");
    expect(
      await screen.findByText(
        "Copied a file with 412 Aadhaar numbers to a USB drive, 6 times",
      ),
    ).toBeTruthy();
    expect(screen.getByText("Pasted 3 PANs into ChatGPT")).toBeTruthy();
    // The meta line: channel, policy name, when.
    expect(
      screen.getAllByText("Aadhaar to removable media").length,
    ).toBeGreaterThan(0);
    const band = screen.getByRole("group", { name: "Page summary" });
    expect(within(band).getByText("open")).toBeTruthy();
    expect(within(band).getByText("past SLA")).toBeTruthy();
    expect(screen.getAllByText(/^Overdue \d+ h$/).length).toBeGreaterThan(0);
    expect(screen.getByTestId("queue-footer-counts").textContent).toMatch(
      /^2 in this view · 1 overdue/,
    );
  });

  it("puts overdue first, then risk, by default", async () => {
    renderAt("/incidents");

    await screen.findByText("Pasted 3 PANs into ChatGPT");
    const rows = [...document.querySelectorAll("tr[data-incident-row]")].map(
      (r) => r.getAttribute("data-incident-row"),
    );
    expect(rows).toEqual([overdue.id, investigating.id]);
  });

  it("makes each row a link to the incident's own page; there is no side drawer", async () => {
    renderAt("/incidents?channel=usb");
    const link = await screen.findByRole("link", {
      name: "Copied a file with 412 Aadhaar numbers to a USB drive, 6 times",
    });
    expect(link.getAttribute("href")).toBe(`/incidents/${overdue.id}`);
    const row = document.querySelector(
      `tr[data-incident-row="${overdue.id}"]`,
    )!;
    fireEvent.click(row.querySelector('td[data-label="Status"]')!);
    expect(screen.getByTestId("where").textContent).toBe(
      `/incidents/${overdue.id}`,
    );
    expect(screen.queryByRole("dialog")).toBeNull();
    // The way back keeps the queue's filters.
    expect(sessionStorage.getItem("dlp-incidents-back")).toBe("?channel=usb");
  });

  it("redirects the old ?id= link to the incident page, keeping the filters as the way back", async () => {
    renderAt(`/incidents?status=all&id=${overdue.id}`);
    expect(screen.getByTestId("where").textContent).toBe(
      `/incidents/${overdue.id}`,
    );
    expect(sessionStorage.getItem("dlp-incidents-back")).toBe("?status=all");
    expect(
      await screen.findByRole("heading", {
        name: "ravi.k copied a file with 412 Aadhaar numbers to a USB drive, 6 times",
      }),
    ).toBeTruthy();
  });

  it("keeps ?overdue=1 landing on All with Overdue only on", async () => {
    renderAt("/incidents?overdue=1");
    await screen.findByText(/412 Aadhaar numbers/);
    expect(
      screen
        .getByRole("button", { name: /Overdue only/ })
        .getAttribute("aria-pressed"),
    ).toBe("true");
    expect(screen.queryByText("Pasted 3 PANs into ChatGPT")).toBeNull();
  });

  it("gives an auditor no selection and no bulk actions", async () => {
    renderAt("/incidents", "auditor");
    await screen.findByText(/412 Aadhaar numbers/);
    expect(screen.queryByLabelText("Select every incident shown")).toBeNull();
    expect(
      screen.queryByRole("button", { name: /Assign .*selected/ }),
    ).toBeNull();
  });

  it("enables the footer's bulk buttons with the count once a row is selected", async () => {
    renderAt("/incidents");
    await screen.findByText(/412 Aadhaar numbers/);
    const assign = screen.getByRole("button", { name: "Assign selected…" });
    expect((assign as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByLabelText("Select incident INC-0043"));
    expect(
      screen.getByRole("button", { name: "Assign 1 selected…" }),
    ).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Resolve 1 selected…" }),
    ).toBeTruthy();
  });

  it("confirms a bulk resolve, names the impact and requires a note (I-3)", async () => {
    const bulk = vi.fn(async () => ({
      action: "resolve",
      changed: [overdue.id, investigating.id],
      skipped: 0,
    }));
    (inboxApi as unknown as Record<string, unknown>).bulk = bulk;
    renderAt("/incidents");
    await screen.findByText(/412 Aadhaar numbers/);
    fireEvent.click(screen.getByLabelText("Select every incident shown"));
    fireEvent.pointerDown(
      screen.getByRole("button", { name: "Resolve 2 selected…" }),
      {
        button: 0,
        ctrlKey: false,
      },
    );
    fireEvent.click(
      await screen.findByRole("menuitem", { name: "True positive" }),
    );
    const dialog = await screen.findByRole("dialog", {
      name: "Resolve 2 incidents as true positive?",
    });
    expect(within(dialog).getByText(/leave the open queue/)).toBeTruthy();
    expect(bulk).not.toHaveBeenCalled();
    const go = within(dialog).getByRole("button", {
      name: "Resolve 2",
    }) as HTMLButtonElement;
    expect(go.disabled).toBe(true);
    fireEvent.change(within(dialog).getByLabelText(/Why/), {
      target: { value: "Confirmed with the branch" },
    });
    fireEvent.click(go);
    await waitFor(() =>
      expect(bulk).toHaveBeenCalledWith(
        expect.arrayContaining([overdue.id, investigating.id]),
        {
          action: "resolve",
          resolution: "true_positive",
          note: "Confirmed with the branch",
        },
      ),
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    delete (inboxApi as unknown as Record<string, unknown>).bulk;
  });
});

describe("the queue as an enterprise tool (I-4, I-5)", () => {
  it("shows dashes, not zeros, when incidents fail to load", async () => {
    vi.mocked(inboxApi.incidents).mockRejectedValue(
      new Error("500 Internal Server Error"),
    );
    renderAt("/incidents");
    await screen.findByText(/Couldn't load incidents/);
    const band = screen.getByRole("group", { name: "Page summary" });
    expect(within(band).queryByText("0")).toBeNull();
    expect(within(band).getAllByText("—")).toHaveLength(4);
  });

  it("asks the server for the tab's status and shows the band's whole-workspace figures", async () => {
    renderAt("/incidents");
    await screen.findByText(/412 Aadhaar numbers/);
    expect(inboxApi.incidents).toHaveBeenCalledWith({ status: "open" });
    const cell = document.querySelector(
      'a[href="/incidents?status=open&assignee=none"]',
    );
    await waitFor(() => expect(cell?.textContent).toMatch(/2\s*unassigned/));
  });

  it("searches by person, device and INC number, and keeps the search in the URL", async () => {
    renderAt("/incidents");
    await screen.findByText(/412 Aadhaar numbers/);
    const box = screen.getByLabelText("Search incidents");
    fireEvent.change(box, { target: { value: "ACME-DEL" } });
    expect(screen.queryByText(/412 Aadhaar numbers/)).toBeNull();
    expect(screen.getByText(/3 PAN numbers|PAN/)).toBeTruthy();
    expect(screen.getByTestId("where").textContent).toContain("q=ACME-DEL");
    fireEvent.change(box, { target: { value: "INC-0043" } });
    expect(screen.getByText(/412 Aadhaar numbers/)).toBeTruthy();
    fireEvent.change(box, { target: { value: "nobody-matches" } });
    expect(
      screen.getByText(
        "No incidents match. Widen the status tab or clear a filter.",
      ),
    ).toBeTruthy();
  });

  it("shows who owns each incident", async () => {
    vi.mocked(inboxApi.incidents).mockResolvedValue({
      incidents: [
        overdue,
        {
          ...investigating,
          assigned_to: "u-9",
          assigned_email: "arjun.analyst@acme.example",
        },
      ],
      counts: { new: 1, investigating: 1, waiting: 0, resolved: 0 },
      queue: { matching: 2, overdue: 1, unassigned: 1 },
    });
    renderAt("/incidents");
    await screen.findByText(/412 Aadhaar numbers/);
    expect(screen.getByRole("columnheader", { name: "Owner" })).toBeTruthy();
    expect(screen.getByText("arjun.analyst")).toBeTruthy();
    expect(
      screen.getAllByText("Unassigned").some((el) => el.closest("td")),
    ).toBe(true);
  });

  it("exports the rows shown as CSV", async () => {
    const created: Blob[] = [];
    const url = vi.spyOn(URL, "createObjectURL").mockImplementation((b) => {
      created.push(b as Blob);
      return "blob:x";
    });
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    renderAt("/incidents?channel=usb");
    await screen.findByText(/412 Aadhaar numbers/);
    fireEvent.click(screen.getByRole("button", { name: /Export/ }));
    expect(created).toHaveLength(1);
    const text = await created[0]!.text();
    const lines = text.split("\n");
    expect(lines[0]).toMatch(/^Reference,Risk,What happened,Person,Device/);
    expect(lines).toHaveLength(2); // the USB filter: one row
    expect(lines[1]).toMatch(/^INC-0043,73,/);
    url.mockRestore();
  });

  it("says when the queue is longer than what is loaded and loads more", async () => {
    vi.mocked(inboxApi.incidents).mockImplementation((async (opts?: {
      offset?: number;
    }) =>
      opts?.offset
        ? {
            incidents: [investigating],
            counts: { new: 1, investigating: 1, waiting: 0, resolved: 0 },
            queue: { matching: 2, overdue: 1, unassigned: 2 },
          }
        : {
            incidents: [overdue],
            counts: { new: 1, investigating: 1, waiting: 0, resolved: 0 },
            queue: { matching: 2, overdue: 1, unassigned: 2 },
          }) as never);
    renderAt("/incidents");
    await screen.findByText(/412 Aadhaar numbers/);
    expect(screen.getByRole("note").textContent).toMatch(
      /Showing the first 1 of 2 open incidents/,
    );
    fireEvent.click(screen.getByRole("button", { name: "Load 1 more" }));
    await waitFor(() =>
      expect(inboxApi.incidents).toHaveBeenCalledWith({
        status: "open",
        offset: 1,
      }),
    );
    await screen.findByText(/PAN/);
    expect(screen.queryByText(/Showing the first/)).toBeNull();
  });
});

describe("the queue's mockup functions", () => {
  it("keeps the filters in the URL and reads them back", async () => {
    renderAt("/incidents?status=open&channel=ai_prompt");
    expect(await screen.findByText("Pasted 3 PANs into ChatGPT")).toBeTruthy();
    expect(screen.queryByText(/412 Aadhaar numbers/)).toBeNull();
    fireEvent.keyDown(screen.getByLabelText("Filter by channel"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "Any" }));
    // Open is the default tab, so the plain queue's address is /incidents.
    expect(screen.getByTestId("where").textContent).toBe("/incidents");
    fireEvent.keyDown(screen.getByLabelText("Filter by assignee"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "Unassigned" }));
    expect(screen.getByTestId("where").textContent).toBe(
      "/incidents?assignee=none",
    );
    fireEvent.keyDown(screen.getByLabelText("Filter by risk"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: /Medium/i }));
    expect(screen.getByTestId("where").textContent).toContain("risk=medium");
  });

  it("opens on the Open segment, as the mockup does", async () => {
    renderAt("/incidents");
    await screen.findByText(/412 Aadhaar numbers/);
    const tabs = screen.getByRole("tablist", { name: "Filter by status" });
    const open = within(tabs).getAllByRole("tab")[0]!;
    expect(open.textContent).toMatch(/^Open/);
    expect(open.getAttribute("aria-selected")).toBe("true");
  });

  it("moves with J / K and opens the highlighted incident's page with Enter", async () => {
    renderAt("/incidents?status=all");
    await screen.findByText("Pasted 3 PANs into ChatGPT");
    fireEvent.keyDown(window, { key: "j" });
    fireEvent.keyDown(window, { key: "j" });
    const current = document.querySelector('tr[aria-current="true"]');
    expect(current?.getAttribute("data-incident-row")).toBe(investigating.id);
    fireEvent.keyDown(window, { key: "Enter" });
    expect(screen.getByTestId("where").textContent).toBe(
      `/incidents/${investigating.id}`,
    );
  });

  it("assigns the highlighted incident to you with A", async () => {
    (known as Record<string, unknown>).assignIncident = vi.fn(
      async () => undefined,
    );
    renderAt("/incidents");
    await screen.findByText(/412 Aadhaar numbers/);
    fireEvent.keyDown(window, { key: "j" });
    fireEvent.keyDown(window, { key: "a" });
    expect(known.assignIncident).toHaveBeenCalledWith(overdue.id, "u-1", {
      assigned_to: null,
    });
    delete (known as Record<string, unknown>).assignIncident;
  });

  it("asks before A takes an incident from a colleague, and names them (I-2)", async () => {
    (known as Record<string, unknown>).assignIncident = vi.fn(
      async () => undefined,
    );
    vi.mocked(inboxApi.incidents).mockResolvedValue({
      incidents: [
        {
          ...overdue,
          assigned_to: "u-9",
          assigned_email: "arjun.analyst@acme.example",
        },
      ],
      counts: { new: 1, investigating: 0, waiting: 0, resolved: 0 },
      queue: { matching: 1, overdue: 1, unassigned: 0 },
    });
    renderAt("/incidents");
    await screen.findByText(/412 Aadhaar numbers/);
    fireEvent.keyDown(window, { key: "j" });
    fireEvent.keyDown(window, { key: "a" });
    const dialog = await screen.findByRole("dialog", {
      name: /Take INC-0043 from arjun\.analyst\?/,
    });
    expect(known.assignIncident).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole("button", { name: "Take over" }));
    await waitFor(() =>
      expect(known.assignIncident).toHaveBeenCalledWith(overdue.id, "u-1", {
        assigned_to: "u-9",
      }),
    );
    delete (known as Record<string, unknown>).assignIncident;
  });

  it("lists the keys in the Shortcuts dialog", async () => {
    renderAt("/incidents");
    await screen.findByText(/412 Aadhaar numbers/);
    fireEvent.click(screen.getByRole("button", { name: /Shortcuts/ }));
    const dialog = await screen.findByRole("dialog", {
      name: "Keyboard shortcuts",
    });
    expect(
      within(dialog).getByText(
        "Assign the highlighted incident to you (asks first if someone else owns it)",
      ),
    ).toBeTruthy();
  });

  it("counts the person filter alone as a filter: the empty state and Clear filters say so", async () => {
    renderAt("/incidents?status=all&user=nobody.here");
    expect(
      await screen.findByText(
        "No incidents match. Widen the status tab or clear a filter.",
      ),
    ).toBeTruthy();
    expect(screen.queryByText("No incidents with this status.")).toBeNull();
    // The footer counts this empty view, not the workspace (I-6 low).
    expect(screen.getByTestId("queue-footer-counts").textContent).toMatch(
      /^0 in this view · 0 overdue/,
    );
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(screen.getByTestId("where").textContent).not.toContain("user=");
  });

  it("saves the current filters as a view and opens it again", async () => {
    localStorage.clear();
    renderAt("/incidents?status=open&channel=usb");
    await screen.findByText(/412 Aadhaar numbers/);
    fireEvent.click(screen.getByRole("button", { name: /Saved views/ }));
    fireEvent.change(
      await screen.findByLabelText("Name for the current filters"),
      {
        target: { value: "USB open" },
      },
    );
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(localStorage.getItem("dlp-saved-views:u-1")).toContain("USB open");
    fireEvent.keyDown(screen.getByLabelText("Filter by channel"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "Any" }));
    expect(screen.getByTestId("where").textContent).toBe("/incidents");
    fireEvent.click(screen.getByRole("button", { name: "USB open" }));
    expect(screen.getByTestId("where").textContent).toBe(
      "/incidents?channel=usb",
    );
  });
});

describe("the incident page", () => {
  it("reads the single incident and shows the actions and the score breakdown", async () => {
    renderAt(`/incidents/${overdue.id}`);
    const h1 = await screen.findByRole("heading", {
      name: "ravi.k copied a file with 412 Aadhaar numbers to a USB drive, 6 times",
    });
    expect(h1.getAttribute("data-crumb")).toBe("INC-0043");
    expect(p2Api.incident).toHaveBeenCalledWith(overdue.id);
    expect(screen.getByRole("button", { name: /Create ticket/ })).toBeTruthy();
    expect(
      screen.getByRole("link", { name: /Breach notification draft/ }),
    ).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Why 73" })).toBeTruthy();
    expect(screen.getByText("Data classified RESTRICTED")).toBeTruthy();
    expect(screen.getByText("+35")).toBeTruthy();
    expect(screen.getByText(/would have blocked it/)).toBeTruthy();
    expect(screen.getByText("2 other incidents")).toBeTruthy();
  });

  it("folds repeats into one run with its occurrences, oldest first, with the marks", async () => {
    renderAt(`/incidents/${overdue.id}`);
    await screen.findByRole("heading", { name: /ravi\.k copied/ });
    expect(screen.getByText("×6")).toBeTruthy();
    // One run, so one set of event actions -- never six.
    expect(
      screen.getAllByText("Evidence requires a separate grant"),
    ).toHaveLength(1);
    const titles = [...document.querySelectorAll("ol li strong")].map(
      (s) => s.textContent,
    );
    expect(titles).toEqual([
      "Copied to a USB drive",
      "Incident opened",
      "Assigned to anita.m",
      "Note from anita.m",
      "SLA passed",
    ]);
    fireEvent.click(screen.getByRole("button", { name: "Show 6 occurrences" }));
    // Operation words, not the raw "file_copy" token (I-8 low).
    expect(
      screen.getAllByText(/Copied · 2\.4 MB|Copied · 2\.3 MB/).length,
    ).toBe(6);
    expect(document.body.textContent).not.toContain("file_copy");
    expect(screen.getByText("Called the branch.")).toBeTruthy();
    expect(screen.getByText("High incidents are due within 4 h")).toBeTruthy();
  });

  it("says the newest runs are shown when the story is capped", async () => {
    vi.mocked(p2Api.incident).mockResolvedValue({
      ...detail(),
      event_groups: 250,
    });
    renderAt(`/incidents/${overdue.id}`);
    expect(
      await screen.findByText(
        /The newest 1 of 250 runs are shown; Raw events lists every event\./,
      ),
    ).toBeTruthy();
  });

  it("links the device and offers Story and Raw events", async () => {
    renderAt(`/incidents/${overdue.id}`);
    await screen.findByRole("heading", { name: /ravi\.k copied/ });
    const view = screen.getByRole("group", { name: "Timeline view" });
    expect(
      within(view)
        .getByRole("button", { name: "Story" })
        .getAttribute("aria-pressed"),
    ).toBe("true");
    fireEvent.click(within(view).getByRole("button", { name: "Raw events" }));
    expect(screen.getByTestId("where").textContent).toBe(
      `/incidents/${overdue.id}?view=raw`,
    );
    expect(screen.getByLabelText("Add a note for the team")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Add note" })).toBeTruthy();
  });

  it("pages Raw events on the server's cursor and stops when it has none", async () => {
    const ev = (id: string) => ({ ...event, id, event_id: id, risk_score: 0 });
    vi.mocked(api.events).mockImplementation((async (q: {
      before?: string;
    }) => {
      if (!q.before)
        return {
          events: Array.from({ length: 50 }, (_, i) => ev(`a-${i}`)),
          nextBefore: "cur-1",
        };
      if (q.before === "cur-1")
        return {
          events: Array.from({ length: 50 }, (_, i) => ev(`b-${i}`)),
          nextBefore: "cur-2",
        };
      return { events: [ev("c-0")], nextBefore: undefined };
    }) as never);
    renderAt(`/incidents/${overdue.id}?view=raw`);
    fireEvent.click(
      await screen.findByRole("button", { name: "Load 50 more" }),
    );
    await waitFor(() =>
      expect(vi.mocked(api.events).mock.calls.at(-1)![0]).toMatchObject({
        before: "cur-1",
      }),
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "Load 50 more" }),
    );
    await waitFor(() =>
      expect(vi.mocked(api.events).mock.calls.at(-1)![0]).toMatchObject({
        before: "cur-2",
      }),
    );
    await waitFor(() =>
      expect(
        screen.queryByRole("button", { name: /Load 50 more|Loading/ }),
      ).toBeNull(),
    );
  });

  it("resolves only through the dialog, which has no default verdict (I-7 low)", async () => {
    renderAt(`/incidents/${overdue.id}`);
    await screen.findByRole("heading", { name: /ravi\.k copied/ });
    // No one-click "Resolve as" block on the page.
    expect(screen.queryByText("Resolve as")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /^Resolve…/ }));
    const dialog = await screen.findByRole("dialog", {
      name: "Resolve INC-0043",
    });
    expect(
      within(dialog)
        .getAllByRole("radio")
        .some((r) => (r as HTMLInputElement).checked),
    ).toBe(false);
    const go = within(dialog).getByRole("button", {
      name: "Resolve incident",
    }) as HTMLButtonElement;
    expect(go.disabled).toBe(true);
    fireEvent.click(within(dialog).getByLabelText("True positive"));
    expect(go.disabled).toBe(false);
  });

  it("jumps to the note box from the top of the timeline", async () => {
    renderAt(`/incidents/${overdue.id}`);
    await screen.findByRole("heading", { name: /ravi\.k copied/ });
    fireEvent.click(screen.getByRole("button", { name: "Write a note" }));
    expect(document.activeElement).toBe(
      screen.getByLabelText("Add a note for the team"),
    );
  });

  it("opens the resolve dialog that names the consequence", async () => {
    renderAt(`/incidents/${overdue.id}`);
    await screen.findByRole("heading", { name: /ravi\.k copied/ });
    fireEvent.click(
      screen.getByRole("button", { name: /Mark false positive/ }),
    );
    const dialog = await screen.findByRole("dialog", {
      name: "Resolve INC-0043",
    });
    expect(within(dialog).getByText(/leaves the open queue/)).toBeTruthy();
    expect(
      (within(dialog).getByLabelText("False positive") as HTMLInputElement)
        .checked,
    ).toBe(true);
  });

  it("refuses a stale status change: says the incident changed and reloads it (H3)", async () => {
    (known as Record<string, unknown>).setIncidentStatus = vi.fn(
      async (id: string) => {
        // What the real api.setIncidentStatus does on a 409 incident_changed.
        window.dispatchEvent(
          new CustomEvent(INCIDENT_CHANGED_EVENT, { detail: { id } }),
        );
        throw new ApiError(
          409,
          "This incident changed in another tab or by someone else (it is now resolved). Nothing was changed; reload it and try again.",
          "incident_changed",
        );
      },
    );
    renderAt(`/incidents/${overdue.id}`);
    await screen.findByRole("heading", { name: /ravi\.k copied/ });
    const reads = vi.mocked(p2Api.incident).mock.calls.length;
    fireEvent.click(screen.getByRole("button", { name: "Waiting on someone" }));
    await waitFor(() =>
      expect(known.setIncidentStatus).toHaveBeenCalledWith(
        overdue.id,
        "waiting",
        { status: "new" },
      ),
    );
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(
      /This incident changed in another tab or by someone else/,
    );
    await waitFor(() =>
      expect(vi.mocked(p2Api.incident).mock.calls.length).toBeGreaterThan(
        reads,
      ),
    );
    // Told once, by the page: the control's own notice does not repeat it.
    expect(
      screen.getAllByText(/changed in another tab or by someone else/),
    ).toHaveLength(1);
    delete (known as Record<string, unknown>).setIncidentStatus;
  });

  it("reloads the incident when the tab regains focus", async () => {
    renderAt(`/incidents/${overdue.id}`);
    await screen.findByRole("heading", { name: /ravi\.k copied/ });
    const reads = vi.mocked(p2Api.incident).mock.calls.length;
    fireEvent.focus(window);
    await waitFor(() =>
      expect(vi.mocked(p2Api.incident).mock.calls.length).toBeGreaterThan(
        reads,
      ),
    );
  });

  it("says so when the incident does not exist", async () => {
    renderAt("/incidents/not-a-real-id");
    expect(
      await screen.findByText(
        "This incident doesn't exist or your role can't see it",
      ),
    ).toBeTruthy();
    expect(
      screen
        .getByRole("link", { name: "Back to Incidents" })
        .getAttribute("href"),
    ).toBe("/incidents");
  });
});
