// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { SessionInfo } from "../lib/api";
import {
  applyLink,
  canApply,
  contributorText,
  insightsApi,
  trendText,
  type Proposal,
} from "../lib/insights";
import { groupOf } from "../lib/nav";
import { Insights, visibleTabs } from "./Insights";

const session = (role: string) => ({ role }) as unknown as SessionInfo;

const view = (role: string, path = "/insights") =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Insights session={session(role)} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

const proposal = (over: Partial<Proposal> = {}): Proposal => ({
  id: "p1",
  rule: "repeated_usb_exfil",
  action: "exception.revoke",
  action_label: "Revoke the device's USB exception",
  risk_level: "R3",
  title: "Revoke the USB exception on lap-1",
  detail: { device_id: "d1", signal: "4 copies of restricted data to USB" },
  target_kind: "exception_grant",
  target_id: "g1",
  target_label: "lap-1",
  recovery_plan: "Ask for a new exception.",
  status: "proposed",
  needs_approval: true,
  created_at: new Date().toISOString(),
  ...over,
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("insights helpers", () => {
  it("writes contributors and trends as a person reads them", () => {
    expect(
      contributorText({
        name: "exploit maturity trend",
        value: 7,
        detail: "EPSS +0.12",
      }),
    ).toBe("+7 exploit maturity trend (EPSS +0.12)");
    expect(contributorText({ name: "deployment risk", value: -2.5 })).toBe(
      "-2.5 deployment risk",
    );
    const t = {
      line: { slope: 0, intercept: 0, r2: 0, n: 0 },
      reliable: false,
    };
    expect(trendText({ ...t, per_week: 1.234, direction: "rising" }, "%")).toBe(
      "rising 1.2% a week",
    );
    expect(trendText({ ...t, per_week: 0, direction: "flat" })).toBe("flat");
  });

  it("applies a proposal on the action's own page, and only once approved", () => {
    expect(applyLink(proposal())).toBe("/devices/d1");
    expect(
      applyLink(
        proposal({ action: "patch.emergency_ring", target_id: "KB 1" }),
      ),
    ).toBe("/patches?package=KB%201");
    expect(canApply(proposal())).toBe(false);
    expect(canApply(proposal({ status: "submitted" }))).toBe(false);
    expect(canApply(proposal({ status: "approved" }))).toBe(true);
  });

  it("shows behaviour to the people who triage, and the rest to report readers", () => {
    expect(visibleTabs("analyst").map((t) => t.id)).toEqual(["behaviour"]);
    expect(visibleTabs("auditor").map((t) => t.id)).not.toContain("behaviour");
    expect(visibleTabs("admin")).toHaveLength(8);
    expect(groupOf("/insights")).toBe("reports");
  });
});

describe("Insights page", () => {
  it("opens on the weekly plan with the parts behind each score", async () => {
    vi.spyOn(insightsApi, "priorities").mockResolvedValue({
      plan: {
        week: "2026-W50",
        generated_at: "",
        outstanding: 1,
        items: [
          {
            rank: 1,
            approach:
              "Emergency: the internet-facing devices first, then the rest through the rings.",
            why: [
              "known exploited (CISA KEV) (+30.0): a CVE it fixes is in the KEV catalogue",
            ],
            row: {
              package_id: "kb1",
              title: "Web server fix",
              vendor: "Acme",
              severity: "critical",
              kev: true,
              cves: [],
              missing: 2,
              base: 60,
              score: 76,
              internet_facing_hosts: ["web-1"],
              sensitive_hosts: [],
              contributors: [
                {
                  name: "internet-facing devices",
                  value: 5,
                  detail: "1 of 2 missing devices face the internet",
                },
              ],
              context: { failure_rate: 0, deploy_risk: 0 },
            },
          },
        ],
      },
      rows: [],
    });
    view("auditor");
    expect(
      await screen.findByText(/Fix these first, week 2026-W50/),
    ).toBeTruthy();
    expect(
      screen.getByText(/Emergency: the internet-facing devices first/),
    ).toBeTruthy();
    expect(screen.getByText(/score 76 \(base 60\)/)).toBeTruthy();
    // An auditor does not run the analysis.
    expect(
      screen.queryByRole("button", { name: "Run the analysis now" }),
    ).toBeNull();
  });

  it("tells an analyst that behaviour indicators are for review only", async () => {
    const findings = vi.spyOn(insightsApi, "findings").mockResolvedValue([
      {
        id: "f1",
        area: "behaviour",
        kind: "volume_spike",
        subject_kind: "user",
        subject_id: "u",
        subject_label: "Person 7f3a",
        severity: "medium",
        score: 9,
        title: "Unusual volume on usb for Person 7f3a",
        explanation: {
          summary: "400 events on usb",
          contributors: [{ name: "robust z (events)", value: 9.1 }],
        },
        status: "open",
        first_seen: "",
        last_seen: "",
      },
    ]);
    const setStatus = vi
      .spyOn(insightsApi, "setStatus")
      .mockResolvedValue({} as never);
    view("analyst");
    expect(
      await screen.findByText("Unusual volume on usb for Person 7f3a"),
    ).toBeTruthy();
    expect(findings).toHaveBeenCalledWith("behaviour", "");
    expect(
      screen.getByText(
        /They raise no incident, change no risk score and block nothing/,
      ),
    ).toBeTruthy();
    expect(screen.getByText("+9.1 robust z (events)")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Acknowledge" }));
    await waitFor(() =>
      expect(setStatus).toHaveBeenCalledWith("f1", "acknowledged"),
    );
  });

  it("submits a proposal for approval with a reason, and applies only an approved one", async () => {
    vi.spyOn(insightsApi, "proposals").mockResolvedValue([
      proposal(),
      proposal({
        id: "p2",
        title: "Approved one",
        status: "approved",
        approval_request_id: "r1",
      }),
    ]);
    const submit = vi
      .spyOn(insightsApi, "submit")
      .mockResolvedValue(proposal({ status: "submitted" }));
    const applied = vi
      .spyOn(insightsApi, "applied")
      .mockResolvedValue(proposal({ status: "applied" }));
    view("admin", "/insights?tab=remediation");
    const button = await screen.findByRole("button", {
      name: "Submit for approval",
    });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(
      screen.getByLabelText("Reason for Revoke the USB exception on lap-1"),
      {
        target: { value: "four restricted copies to USB this week" },
      },
    );
    fireEvent.click(button);
    await waitFor(() =>
      expect(submit).toHaveBeenCalledWith(
        "p1",
        "four restricted copies to USB this week",
      ),
    );
    expect(await screen.findByText(/you cannot approve your own/)).toBeTruthy();
    // Only the approved one offers "Mark applied", next to its page.
    const marks = screen.getAllByRole("button", { name: "Mark applied" });
    expect(marks).toHaveLength(1);
    expect(
      screen
        .getByRole("link", { name: "Apply it from its page" })
        .getAttribute("href"),
    ).toBe("/devices/d1");
    fireEvent.click(marks[0]!);
    await waitFor(() => expect(applied).toHaveBeenCalledWith("p2"));
  });

  it("offers a recommendation's draft to an administrator", async () => {
    vi.spyOn(insightsApi, "findings").mockResolvedValue([
      {
        id: "o1",
        area: "optimization",
        kind: "site_without_relay",
        subject_kind: "site",
        subject_id: "Pune",
        subject_label: "Pune",
        severity: "low",
        score: 40,
        title: "Pune has 40 devices and no patch relay",
        explanation: {
          summary: "Every device downloads each package.",
          draft: {
            action: "patch.relay_assign",
            risk_level: "R3",
            title: "Choose a patch relay at Pune",
          },
        },
        status: "open",
        first_seen: "",
        last_seen: "",
      },
    ]);
    const draft = vi
      .spyOn(insightsApi, "draft")
      .mockResolvedValue({
        created: true,
        action: "patch.relay_assign",
        risk_level: "R3",
      });
    view("admin", "/insights?tab=optimization");
    fireEvent.click(
      await screen.findByRole("button", {
        name: "Create draft: Choose a patch relay at Pune (R3)",
      }),
    );
    await waitFor(() => expect(draft).toHaveBeenCalledWith("o1"));
    expect(await screen.findByText(/Drafted a R3 proposal/)).toBeTruthy();
  });
});
