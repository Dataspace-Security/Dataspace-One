// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      ...actual.api,
      ticketing: vi.fn(),
      riskTicketThreshold: vi.fn(),
      setRiskTicketThreshold: vi.fn(),
      escalationContacts: vi.fn(),
      setEscalationContacts: vi.fn(),
      incidents: vi.fn(async () => []),
    },
  };
});

import { api, type TicketingDestination } from "../lib/api";
import { Ticketing } from "./Ticketing";

const m = vi.mocked(api);

const session = (role: string) => ({
  user_id: "u-1",
  tenant_id: "t-1",
  email: `${role}@alpha.example`,
  role,
  may_view_evidence: false,
});

const dest = (d: Partial<TicketingDestination> = {}): TicketingDestination => ({
  id: "td-1",
  name: "Service desk",
  url: "https://desk.example/api",
  enabled: true,
  auto_file_ticket: false,
  tickets_created: 0,
  created_at: "2026-11-01T00:00:00Z",
  kind: "servicenow",
  ...d,
});

const page = (role: string) =>
  render(
    <MemoryRouter>
      <Ticketing session={session(role)} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Ticketing", () => {
  it("lets only an admin step the threshold, and saves only on Save", async () => {
    m.ticketing.mockResolvedValue({ destinations: [] });
    m.riskTicketThreshold.mockResolvedValue({ threshold: 70 } as never);
    m.escalationContacts.mockResolvedValue({ emails: [] } as never);
    m.setRiskTicketThreshold.mockResolvedValue({ threshold: 75 } as never);

    page("analyst");
    expect(await screen.findByText("70")).toBeTruthy();
    expect(screen.queryByLabelText("Raise the threshold by 5")).toBeNull();
    cleanup();

    page("admin");
    fireEvent.click(await screen.findByLabelText("Raise the threshold by 5"));
    expect(m.setRiskTicketThreshold).not.toHaveBeenCalled();
    expect(
      (screen.getByLabelText("Threshold (0-100)") as HTMLInputElement).value,
    ).toBe("75");
    fireEvent.click(screen.getByText("Save"));
    await waitFor(() =>
      expect(m.setRiskTicketThreshold).toHaveBeenCalledWith(75),
    );
  });

  it("shows delivery and status-read state apart, and never 'Delivering' for a destination that has filed nothing", async () => {
    m.ticketing.mockResolvedValue({
      destinations: [
        dest({
          last_sync_at: "2026-11-27T08:00:00Z",
          last_sync_error: "401 from the instance",
        }),
        dest({
          id: "td-2",
          name: "Jira",
          last_ok_at: "2026-11-27T08:00:00Z",
          tickets_created: 3,
        }),
      ],
    });
    m.riskTicketThreshold.mockResolvedValue({ threshold: null } as never);
    m.escalationContacts.mockResolvedValue({ emails: [] } as never);
    page("auditor");
    expect(await screen.findByText("no ticket filed yet")).toBeTruthy();
    expect(
      screen.getByText("Status read failing: 401 from the instance"),
    ).toBeTruthy();
    expect(screen.getAllByText("Delivering").length).toBe(1);
    expect(screen.getByText(/^last /)).toBeTruthy();
    // A risk-threshold breach has no assignee, and the empty text says so.
    expect(
      screen.getByText(/risk-threshold breach, which has no assignee/),
    ).toBeTruthy();
  });

  it("turns Add contact on only for a full, new email address", async () => {
    m.ticketing.mockResolvedValue({ destinations: [] });
    m.riskTicketThreshold.mockResolvedValue({ threshold: null } as never);
    m.escalationContacts.mockResolvedValue({
      emails: ["soc@acme.in"],
    } as never);
    m.setEscalationContacts.mockResolvedValue({ emails: [] } as never);
    page("admin");
    const input = await screen.findByLabelText("Escalation contact email");
    const add = screen.getByRole("button", {
      name: "Add contact",
    }) as HTMLButtonElement;
    expect(add.disabled).toBe(true);

    fireEvent.change(input, { target: { value: "bad" } });
    expect(add.disabled).toBe(true);
    expect(screen.getByRole("alert").textContent).toMatch(/full email address/);

    fireEvent.change(input, { target: { value: "SOC@acme.in" } });
    expect(add.disabled).toBe(true);
    expect(screen.getByRole("alert").textContent).toMatch(/already a contact/);

    fireEvent.change(input, { target: { value: "lead@acme.in" } });
    expect(add.disabled).toBe(false);
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.click(add);
    await waitFor(() =>
      expect(m.setEscalationContacts).toHaveBeenCalledWith([
        "soc@acme.in",
        "lead@acme.in",
      ]),
    );
  });
});

describe("Ticketing risk scale and stat band", () => {
  it("puts each scale label under its own tick and pins the threshold above the knob", async () => {
    m.ticketing.mockResolvedValue({
      destinations: [dest({ auto_file_ticket: true })],
    });
    m.riskTicketThreshold.mockResolvedValue({ threshold: 70 } as never);
    m.escalationContacts.mockResolvedValue({ emails: [] } as never);
    m.incidents.mockResolvedValue([
      { id: "i-1", status: "open", risk_score: 55 },
      { id: "i-2", status: "open", risk_score: 81 },
    ] as never);
    const { container } = page("auditor");
    await waitFor(() =>
      expect(
        container.querySelector('[data-slot="scale-labels"]'),
      ).not.toBeNull(),
    );
    const labels = Array.from(
      container.querySelectorAll<HTMLElement>(
        '[data-slot="scale-labels"] > span',
      ),
    ).map((s) => [s.textContent, s.style.left]);
    expect(labels).toEqual([
      ["0 · Low", "0%"],
      ["40 · Medium", "40%"],
      ["70 · High", "70%"],
      ["90 · Critical", "90%"],
      ["100", "100%"],
    ]);
    const pin = container.querySelector<HTMLElement>(
      '[data-slot="scale-pin"]',
    )!;
    expect(pin.textContent).toBe("70");
    expect(pin.style.left).toBe("70%");
  });

  it("names no tool when no destination is enabled", async () => {
    m.ticketing.mockResolvedValue({
      destinations: [dest({ kind: "jira_cloud", enabled: false })],
    });
    m.riskTicketThreshold.mockResolvedValue({ threshold: 70 } as never);
    m.escalationContacts.mockResolvedValue({ emails: [] } as never);
    page("auditor");
    expect(await screen.findByText("None enabled")).toBeTruthy();
    expect(screen.queryByText("Signed webhook")).toBeNull();
  });

  // INT-1: a held (202) "File on escalation" change shows the amber
  // warning, and the switch keeps showing what is stored.
  it("shows the amber held warning for File on escalation and keeps the switch Off", async () => {
    m.ticketing.mockResolvedValue({ destinations: [dest()] });
    m.riskTicketThreshold.mockResolvedValue({ threshold: 70 } as never);
    m.escalationContacts.mockResolvedValue({ emails: [] } as never);
    const put = vi.fn(async () => ({ approval_id: "ap-1", status: "pending" }));
    (
      m as unknown as { putTicketingDestination: typeof put }
    ).putTicketingDestination = put;

    page("admin");
    const card = await screen.findByRole("article", { name: "Service desk" });
    const sw = within(card).getByRole("switch", { name: "Off" });
    fireEvent.click(sw);
    const notice = await screen.findByText(/waits for a second Owner or Admin/);
    expect(notice.closest("[class*='bg-tone-warning-bg']")).toBeTruthy();
    expect(put).toHaveBeenCalledWith(
      expect.objectContaining({ name: "Service desk", auto_file_ticket: true }),
    );
    expect(
      within(card).getByText(/Your change waits for approval/),
    ).toBeTruthy();
    // The reload answers the stored value: still Off.
    await waitFor(() =>
      expect(
        within(screen.getByRole("article", { name: "Service desk" })).getByRole(
          "switch",
          {
            name: "Off",
          },
        ),
      ).toBeTruthy(),
    );
  });
});
