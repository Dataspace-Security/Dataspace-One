// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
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
    inboxApi: new Proxy({ incidents: vi.fn(), resolve: vi.fn() } as Record<string, unknown>, {
      get: (t, p: string) => (p in t ? t[p] : () => pending()),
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

import { api, type Incident } from "../lib/api";
import { inboxApi } from "../lib/inbox";
import { itOpsApi } from "../lib/itOps";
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
};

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
  });
  vi.mocked(api.ticketing).mockResolvedValue({ destinations: [] } as never);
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
  it("opens on the New tab with every row, the band and the overdue SLA", async () => {
    renderAt("/incidents");
    expect(await screen.findByText(/6 events matched/)).toBeTruthy();
    // The default tab is New: the investigating incident is not listed.
    expect(screen.queryByText("ACME-DEL-006")).toBeNull();
    expect(screen.getByText("Showing 1 of 2")).toBeTruthy();
    const band = screen.getByRole("group", { name: "Page summary" });
    expect(within(band).getByText("open")).toBeTruthy();
    expect(within(band).getByText("past SLA")).toBeTruthy();
    expect(screen.getAllByText("Overdue").length).toBeGreaterThan(0);
  });

  it("keeps ?id= opening the slide-out panel, with a link to the full page", async () => {
    renderAt(`/incidents?id=${overdue.id}`);
    const panel = await screen.findByRole("dialog", {
      name: "Incident: ravi.k on USB",
    });
    const full = within(panel).getByRole("link", { name: /Open full page/ });
    expect(full.getAttribute("href")).toBe(`/incidents/${overdue.id}`);
    expect(
      within(panel).getByRole("button", { name: /Create ticket/ }),
    ).toBeTruthy();
    expect(
      within(panel).getByRole("link", { name: /Breach notification draft/ }),
    ).toBeTruthy();
    fireEvent.click(
      within(panel).getByRole("button", { name: "Close incident panel" }),
    );
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("keeps ?overdue=1 landing on All with Overdue only on", async () => {
    renderAt("/incidents?overdue=1");
    expect(await screen.findByText(/6 events matched/)).toBeTruthy();
    expect(
      screen.getByRole("button", { name: /Overdue only/ }).getAttribute(
        "aria-pressed",
      ),
    ).toBe("true");
    expect(screen.getByText("Showing 1 of 2")).toBeTruthy();
  });

  it("gives an auditor no selection and no triage actions", async () => {
    renderAt(`/incidents?id=${overdue.id}`, "auditor");
    const panel = await screen.findByRole("dialog");
    expect(screen.queryByLabelText("Select every incident shown")).toBeNull();
    expect(within(panel).queryByRole("button", { name: /Create ticket/ })).toBeNull();
    // The auditor still gets the breach draft, as before.
    expect(
      within(panel).getByRole("link", { name: /Breach notification draft/ }),
    ).toBeTruthy();
  });
});

describe("the queue's mockup functions", () => {
  it("keeps the filters in the URL and reads them back", async () => {
    renderAt("/incidents?status=open&channel=ai_prompt");
    expect((await screen.findAllByText(/ACME-DEL-006/)).length).toBeGreaterThan(0);
    expect(screen.getByText("Showing 1 of 2")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Filter by channel"), {
      target: { value: "" },
    });
    expect(screen.getByTestId("where").textContent).toBe("/incidents?status=open");
    expect(screen.getByText("Showing 2 of 2")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Filter by assignee"), {
      target: { value: "none" },
    });
    expect(screen.getByTestId("where").textContent).toBe(
      "/incidents?status=open&assignee=none",
    );
  });

  it("offers an Open segment ahead of New, still opening on New", async () => {
    renderAt("/incidents");
    await screen.findByText(/6 events matched/);
    const tabs = screen.getByRole("tablist", { name: "Filter by status" });
    const names = within(tabs).getAllByRole("tab").map((t) => t.textContent);
    expect(names[0]).toMatch(/^Open/);
    expect(
      within(tabs).getByRole("tab", { name: /New/ }).getAttribute("aria-selected"),
    ).toBe("true");
  });

  it("moves with J / K and opens the highlighted incident with Enter", async () => {
    renderAt("/incidents?status=all");
    await screen.findAllByText(/ACME-DEL-006/);
    fireEvent.keyDown(window, { key: "j" });
    fireEvent.keyDown(window, { key: "j" });
    const current = document.querySelector('tr[aria-current="true"]');
    expect(current?.getAttribute("data-incident-row")).toBe(investigating.id);
    fireEvent.keyDown(window, { key: "Enter" });
    expect(
      await screen.findByRole("dialog", { name: "Incident: anita.m on AI prompt" }),
    ).toBeTruthy();
  });

  it("assigns the highlighted incident to you with A", async () => {
    (known as Record<string, unknown>).assignIncident = vi.fn(async () => undefined);
    renderAt("/incidents");
    await screen.findByText(/6 events matched/);
    fireEvent.keyDown(window, { key: "j" });
    fireEvent.keyDown(window, { key: "a" });
    expect(known.assignIncident).toHaveBeenCalledWith(overdue.id, "u-1");
    delete (known as Record<string, unknown>).assignIncident;
  });

  it("lists the keys in the Shortcuts dialog", async () => {
    renderAt("/incidents");
    await screen.findByText(/6 events matched/);
    fireEvent.click(screen.getByRole("button", { name: /Shortcuts/ }));
    const dialog = await screen.findByRole("dialog", { name: "Keyboard shortcuts" });
    expect(within(dialog).getByText("Assign the highlighted incident to you")).toBeTruthy();
  });

  it("saves the current filters as a view and opens it again", async () => {
    localStorage.clear();
    renderAt("/incidents?status=open&channel=usb");
    await screen.findByText(/6 events matched/);
    fireEvent.click(screen.getByRole("button", { name: /Saved views/ }));
    fireEvent.change(await screen.findByLabelText("Name for the current filters"), {
      target: { value: "USB open" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(localStorage.getItem("dlp-saved-views:u-1")).toContain("USB open");
    fireEvent.change(screen.getByLabelText("Filter by channel"), {
      target: { value: "" },
    });
    expect(screen.getByTestId("where").textContent).toBe("/incidents?status=open");
    fireEvent.click(screen.getByRole("button", { name: "USB open" }));
    expect(screen.getByTestId("where").textContent).toBe(
      "/incidents?status=open&channel=usb",
    );
  });
});

describe("the incident page", () => {
  it("shows the incident with the panel's actions and the score breakdown", async () => {
    renderAt(`/incidents/${overdue.id}`);
    expect(
      await screen.findByRole("heading", { name: "ravi.k on USB" }),
    ).toBeTruthy();
    expect(screen.getByRole("button", { name: /Create ticket/ })).toBeTruthy();
    expect(
      screen.getByRole("link", { name: /Breach notification draft/ }),
    ).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Why 73" })).toBeTruthy();
    expect(await screen.findByText("Data classified RESTRICTED")).toBeTruthy();
    expect(screen.getByText("+35")).toBeTruthy();
    expect(api.events).toHaveBeenCalledWith({
      incident_id: overdue.id,
      limit: 10,
    });
  });

  it("draws no empty Original files card under Tags when there is nothing to retrieve", async () => {
    vi.mocked(itOpsApi.retrievals).mockResolvedValue({
      capability_enabled: false,
      can_retrieve: false,
      can_download: false,
      notify_employee: false,
      max_mb: 50,
      retrievals: [],
      candidates: [],
    });
    const { container } = renderAt(`/incidents/${overdue.id}`);
    await screen.findByRole("heading", { name: "ravi.k on USB" });
    await vi.waitFor(() =>
      expect(itOpsApi.retrievals).toHaveBeenCalledWith(overdue.id),
    );
    await act(async () => {});
    expect(screen.queryByRole("region", { name: "Original files" })).toBeNull();
    // Tags is the last card in its column, and no card anywhere is empty.
    const tags = container.querySelector('[aria-labelledby="incident-tags"]');
    expect(tags).not.toBeNull();
    expect(tags!.nextElementSibling).toBeNull();
    const emptyCards = [
      ...container.querySelectorAll("div.rounded-lg.bg-card, section.rounded-lg.bg-card"),
    ].filter(
      (el) => el.childElementCount === 0 && !el.textContent?.trim(),
    );
    expect(emptyCards).toHaveLength(0);
  });

  it("links the device, words the timeline and offers the mockup's next steps", async () => {
    renderAt(`/incidents/${overdue.id}`);
    await screen.findByRole("heading", { name: "ravi.k on USB" });
    const device = screen.getByRole("link", { name: /Device ACME-BLR-008/ });
    expect(device.getAttribute("href")).toBe("/devices/dev-1");
    expect(await screen.findByText("Copied to a USB drive")).toBeTruthy();
    expect(screen.queryByText("file_copy")).toBeNull();
    expect(
      screen.getByRole("link", { name: /Turn this policy to Block/ }).getAttribute("href"),
    ).toBe("/policies?edit=p-1");
    // Story and Raw events, Story first.
    const view = screen.getByRole("group", { name: "Timeline view" });
    expect(within(view).getByRole("button", { name: "Story" }).getAttribute("aria-pressed")).toBe("true");
    fireEvent.click(within(view).getByRole("button", { name: "Raw events" }));
    expect(within(view).getByRole("button", { name: "Raw events" }).getAttribute("aria-pressed")).toBe("true");
    // The note bar: input, Add note.
    expect(screen.getByLabelText("Add a note for the team")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Add note" })).toBeTruthy();
    // No second back link: the breadcrumbs carry it.
    expect(screen.queryByRole("link", { name: "Incidents" })).toBeNull();
  });

  it("says so when the incident is not in the queue", async () => {
    renderAt("/incidents/not-a-real-id");
    expect(
      await screen.findByText("This incident isn't in the queue"),
    ).toBeTruthy();
    expect(
      screen.getByRole("link", { name: "Back to Incidents" }).getAttribute(
        "href",
      ),
    ).toBe("/incidents");
  });
});
