// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: { ...actual.api, correlatedEvents: vi.fn() },
  };
});

import { api } from "../lib/api";
import { CorrelatedAction, StatusHistory } from "./IncidentLifecycle";

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("StatusHistory", () => {
  it("lists every change with who, why and the reopen marker", () => {
    render(
      <StatusHistory
        history={{
          status: "investigating",
          reopen_count: 1,
          allowed: ["waiting", "escalated", "resolved"],
          history: [
            {
              id: "1",
              from_status: "new",
              to_status: "triaged",
              actor: "asha@alpha.example",
              reason: "looks real",
              created_at: "2026-12-09T10:00:00Z",
            },
            {
              id: "2",
              from_status: "closed",
              to_status: "investigating",
              actor: "system",
              reason: "new activity after the incident was closed",
              reopened: true,
              created_at: "2026-12-09T11:00:00Z",
            },
          ],
        }}
      />,
    );
    const rows = screen.getAllByRole("listitem");
    expect(rows).toHaveLength(2);
    expect(rows[0]!.textContent).toContain("Triaged");
    expect(rows[0]!.textContent).toContain("By asha@alpha.example");
    expect(rows[0]!.textContent).toContain("looks real");
    expect(rows[1]!.textContent).toContain("Reopened");
    expect(rows[1]!.textContent).toContain("By the system");
    expect(screen.getByText(/reopened 1 time/)).toBeTruthy();
  });

  it("says so when nothing has changed yet", () => {
    render(
      <StatusHistory
        history={{ status: "new", reopen_count: 0, allowed: [], history: [] }}
      />,
    );
    expect(screen.getByText(/No status changes yet/)).toBeTruthy();
  });
});

describe("CorrelatedAction", () => {
  it("renders nothing for an event that is alone", () => {
    const { container } = render(
      <CorrelatedAction correlationId="c1" count={1} />,
    );
    expect(container.textContent).toBe("");
    const old = render(<CorrelatedAction count={5} />);
    expect(old.container.textContent).toBe("");
  });

  it("lists the other events of the action when asked", async () => {
    vi.mocked(api.correlatedEvents).mockResolvedValue({
      correlation_id: "c1",
      total: 3,
      truncated: false,
      limit: 200,
      events: [
        {
          id: "e1",
          occurred_at: "2026-12-09T10:00:00Z",
          channel: "usb",
          operation: "file_copy",
          object_path: "E:\\a.xlsx",
          verdict: "block",
          incident_id: "i1",
        },
        {
          id: "e2",
          occurred_at: "2026-12-09T10:00:01Z",
          channel: "usb",
          operation: "file_copy",
          object_path: "E:\\b.xlsx",
          verdict: "block",
        },
      ],
    });
    render(
      <MemoryRouter>
        <CorrelatedAction correlationId="c1" count={3} currentEventId="e2" />
      </MemoryRouter>,
    );
    const button = screen.getByRole("button", {
      name: "One of 3 events in this action",
    });
    await act(async () => {
      button.click();
    });
    expect(api.correlatedEvents).toHaveBeenCalledWith("c1");
    const list = screen.getByRole("list", { name: "Events in this action" });
    expect(list.textContent).toContain("E:\\a.xlsx");
    expect(list.textContent).toContain("E:\\b.xlsx");
    expect(screen.getByRole("link", { name: "incident" }).getAttribute("href")).toBe(
      "/incidents/i1",
    );
  });
});
