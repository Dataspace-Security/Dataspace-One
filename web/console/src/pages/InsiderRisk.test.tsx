// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

/*
 * Insider-risk indicators (PRD 4/5) under Rule 23: every view says these are
 * indicators for review, and offers nothing that acts on a person -- a
 * reviewer can only mark an indicator reviewed or dismissed.
 */

vi.mock("../lib/dlpFollowUp", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/dlpFollowUp")>(
      "../lib/dlpFollowUp",
    );
  return {
    ...actual,
    insiderApi: {
      repeatOffenders: vi.fn(),
      anomalies: vi.fn(),
      detect: vi.fn(),
      review: vi.fn(),
      chain: vi.fn(),
      personTimeline: vi.fn(),
      fileTimeline: vi.fn(),
    },
  };
});

import { insiderApi, RULE_23_NOTICE } from "../lib/dlpFollowUp";
import { checkA11y, formatIssues } from "../lib/a11y";
import { IncidentChain, InsiderRisk, Timeline } from "./InsiderRisk";

const m = insiderApi as unknown as Record<string, ReturnType<typeof vi.fn>>;

beforeEach(() => {
  m.repeatOffenders!.mockResolvedValue({
    people: [
      {
        user_ref: "User 7F3A2C",
        user_pseudonymous: true,
        incidents: 4,
        channels: ["usb", "print"],
        first_seen: "2026-12-01T00:00:00Z",
        last_seen: "2026-12-09T00:00:00Z",
        latest_incident_id: "i-9",
      },
    ],
    window_days: 30,
    threshold: 3,
    notice: RULE_23_NOTICE,
  });
  m.anomalies!.mockResolvedValue({
    anomalies: [
      {
        id: "an-1",
        detector: "printing",
        title: "Unusual printing",
        user_ref: "User 7F3A2C",
        day: "2026-12-09T00:00:00Z",
        observed: 25,
        baseline: 2,
        unit: "events",
        status: "open",
      },
    ],
    notice: RULE_23_NOTICE,
  });
  m.review!.mockResolvedValue({ id: "an-1", status: "dismissed" });
  m.chain!.mockResolvedValue({
    incidents: [
      {
        id: "i-1",
        number: 101,
        channel: "cloud_sync",
        user_ref: "User 7F3A2C",
        risk_score: 40,
        status: "new",
        first_seen: "2026-12-09T08:00:00Z",
        same_person: true,
        same_file: true,
      },
      {
        id: "i-2",
        number: 102,
        channel: "usb",
        user_ref: "User 7F3A2C",
        risk_score: 60,
        status: "new",
        first_seen: "2026-12-09T09:00:00Z",
        same_person: true,
        same_file: true,
      },
    ],
    steps: [
      {
        event_id: "e1",
        occurred_at: "2026-12-09T08:00:00Z",
        channel: "cloud_sync",
        operation: "download",
        hostname: "h",
        user_ref: "u",
        object_path: "p",
        verdict: "allow",
      },
      {
        event_id: "e2",
        occurred_at: "2026-12-09T09:00:00Z",
        channel: "usb",
        operation: "file_copy",
        hostname: "h",
        user_ref: "u",
        object_path: "p",
        verdict: "block",
      },
      {
        event_id: "e3",
        occurred_at: "2026-12-09T10:00:00Z",
        channel: "print",
        operation: "print_job",
        hostname: "h",
        user_ref: "u",
        object_path: "p",
        verdict: "allow",
      },
    ],
    cross_channel: true,
    window_hours: 72,
    notice: RULE_23_NOTICE,
  });
  m.personTimeline!.mockResolvedValue({
    user_ref: "User 7F3A2C",
    entries: [
      {
        at: "2026-12-09T09:00:00Z",
        kind: "incident",
        channel: "usb",
        id: "i-2",
        risk_score: 60,
        status: "new",
      },
      {
        at: "2026-12-09T00:00:00Z",
        kind: "anomaly",
        detector: "printing",
        id: "an-1",
        status: "open",
      },
    ],
    repeat_offender: true,
    days: 30,
    notice: RULE_23_NOTICE,
  });
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

async function at(path: string, el: React.ReactNode) {
  let view!: ReturnType<typeof render>;
  await act(async () => {
    view = render(
      <MemoryRouter initialEntries={[path]}>
        <div lang="en">{el}</div>
      </MemoryRouter>,
    );
  });
  return view;
}

describe("InsiderRisk", () => {
  it("says what it is, lists indicators, and only lets a reviewer record a review", async () => {
    const { container } = await at(
      "/insider-risk",
      <InsiderRisk canReview isAdmin />,
    );
    expect(screen.getByTestId("rule-23").textContent).toContain("not findings");
    expect(screen.getByRole("rowheader", { name: "User 7F3A2C" })).toBeTruthy();
    expect(
      screen.getByText(/25 events that day against a usual 2/),
    ).toBeTruthy();
    // Nothing here acts on a person.
    const buttons = screen
      .getAllByRole("button")
      .map((b) => b.textContent ?? "");
    for (const word of [
      "Block",
      "Suspend",
      "Disable",
      "Report to HR",
      "Discipline",
    ]) {
      expect(
        buttons.some((b) => b.includes(word)),
        word,
      ).toBe(false);
    }
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    });
    expect(m.review).toHaveBeenCalledWith("an-1", "dismissed", "");
    const issues = checkA11y(container.firstElementChild!);
    expect(issues, formatIssues(issues)).toEqual([]);
  });

  it("gives an auditor no review controls", async () => {
    await at(
      "/insider-risk",
      <InsiderRisk canReview={false} isAdmin={false} />,
    );
    expect(screen.queryByRole("button", { name: "Dismiss" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Check today/ })).toBeNull();
  });

  it("draws the cross-channel chain in order", async () => {
    const { container } = await at(
      "/incidents/i-2",
      <IncidentChain incidentId="i-2" />,
    );
    const steps = screen.getByRole("list", {
      name: "The file's path, in order",
    });
    expect(steps.textContent).toMatch(/cloud_sync.*usb.*print/);
    expect(screen.getByText("Across channels")).toBeTruthy();
    expect(screen.getByText(RULE_23_NOTICE)).toBeTruthy();
    const issues = checkA11y(container.firstElementChild!);
    expect(issues, formatIssues(issues)).toEqual([]);
  });

  it("shows a person's timeline with the notice", async () => {
    const { container } = await at("/timeline?incident=i-2", <Timeline />);
    expect(m.personTimeline).toHaveBeenCalledWith({ incident: "i-2" });
    expect(screen.getByText(/repeat incidents/)).toBeTruthy();
    expect(screen.getByTestId("rule-23")).toBeTruthy();
    const issues = checkA11y(container.firstElementChild!);
    expect(issues, formatIssues(issues)).toEqual([]);
  });

  it("asks for an incident or indicator instead of calling the server with nothing", async () => {
    await at("/timeline", <Timeline />);
    expect(m.personTimeline).not.toHaveBeenCalled();
    expect(m.fileTimeline).not.toHaveBeenCalled();
    expect(screen.getByTestId("timeline-pick").textContent).toMatch(
      /Pick what to follow first/,
    );
    expect(screen.queryByRole("alert")).toBeNull();
    cleanup();
    await at("/timeline?file=1", <Timeline />);
    expect(m.fileTimeline).not.toHaveBeenCalled();
    expect(screen.getByText("File timeline")).toBeTruthy();
  });
});
