// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      ...actual.api,
      workingHours: vi.fn(),
      setWorkingHours: vi.fn(),
      privilegedUsers: vi.fn(),
      setPrivilegedUsers: vi.fn(),
      incidentSLA: vi.fn(),
      setIncidentSLA: vi.fn(),
    },
  };
});

import { api } from "../lib/api";
import { RiskScoring, workingWeek } from "./RiskScoring";

const m = vi.mocked(api);

const hours = {
  start_minute: 540,
  end_minute: 1140,
  days: 31,
  timezone: "Asia/Kolkata",
};

const page = (role: string) =>
  render(
    <MemoryRouter>
      <RiskScoring
        session={{
          user_id: "u",
          tenant_id: "t",
          email: `${role}@acme.example`,
          role,
          may_view_evidence: false,
        }}
        onUnauthenticated={() => {}}
      />
    </MemoryRouter>,
  );

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Settings › Risk scoring (SEG-1)", () => {
  it("edits the working week and the privileged users that moved from Compliance", async () => {
    m.workingHours.mockResolvedValue(hours as never);
    m.privilegedUsers.mockResolvedValue({ identifiers: ["root"] } as never);
    m.incidentSLA.mockResolvedValue({
      high_hours: 4,
      medium_hours: 24,
      low_hours: 120,
      custom: false,
    } as never);
    m.setWorkingHours.mockResolvedValue(hours as never);
    m.setPrivilegedUsers.mockResolvedValue({
      identifiers: ["root", "ceo@bank.example"],
    } as never);
    page("owner");

    expect(
      await screen.findByRole("heading", { name: "Risk scoring" }),
    ).toBeTruthy();
    fireEvent.change(await screen.findByLabelText("End"), {
      target: { value: "18:30" },
    });
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]!);
    await waitFor(() => expect(m.setWorkingHours).toHaveBeenCalled());
    expect(m.setWorkingHours.mock.calls[0]![0]).toMatchObject({
      start_minute: 540,
      end_minute: 1110,
    });
    expect(
      await screen.findByText(
        /Every event scored from now on uses this working week/,
      ),
    ).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Add an identifier"), {
      target: { value: "ceo@bank.example" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[1]!);
    await waitFor(() =>
      expect(m.setPrivilegedUsers).toHaveBeenCalledWith([
        "root",
        "ceo@bank.example",
      ]),
    );
  });

  it("reads the settings to an analyst without offering a change", async () => {
    m.workingHours.mockResolvedValue(hours as never);
    m.privilegedUsers.mockResolvedValue({ identifiers: [] } as never);
    m.incidentSLA.mockResolvedValue({
      high_hours: 4,
      medium_hours: 24,
      low_hours: 120,
      custom: false,
    } as never);
    page("analyst");
    expect(
      await screen.findByText(
        "09:00–19:00, Mon/Tue/Wed/Thu/Fri, Asia/Kolkata. Changing this requires an admin role.",
      ),
    ).toBeTruthy();
    expect(
      await screen.findByText(/No privileged users configured\./),
    ).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
  });

  it("says a failed read with Retry instead of an empty card", async () => {
    m.workingHours.mockRejectedValue(new Error("database unavailable"));
    m.privilegedUsers.mockResolvedValue({ identifiers: [] } as never);
    m.incidentSLA.mockResolvedValue({
      high_hours: 4,
      medium_hours: 24,
      low_hours: 120,
      custom: false,
    } as never);
    page("owner");
    expect(await screen.findByText("database unavailable")).toBeTruthy();
  });

  it("writes the working week in one line", () => {
    expect(workingWeek({ ...hours, days: 0b1100000 } as never)).toBe(
      "09:00–19:00, Sat/Sun, Asia/Kolkata",
    );
  });
});
