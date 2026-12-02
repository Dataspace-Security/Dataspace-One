// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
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
      compliance: vi.fn(),
      complianceGaps: vi.fn(async () => []),
      complianceHistory: vi.fn(async () => []),
      complianceSnapshot: vi.fn(),
      retention: vi.fn(() => new Promise(() => {})),
      workingHours: vi.fn(() => new Promise(() => {})),
      privilegedUsers: vi.fn(() => new Promise(() => {})),
      dsarExport: vi.fn(),
    },
  };
});

import { api, type ComplianceFramework } from "../lib/api";
import { Compliance, DataSubjectRequests } from "./Compliance";

const m = vi.mocked(api);

const session = {
  user_id: "u-1",
  tenant_id: "t-1",
  email: "auditor@alpha.example",
  role: "auditor",
  may_view_evidence: false,
};

const measured = new Date(Date.now() - 10 * 60_000).toISOString();

const iso: ComplianceFramework = {
  id: "iso27001",
  name: "ISO 27001",
  authority: "ISO/IEC",
  summary: { total: 2, satisfied: 0, gaps: 1, manual: 0, unknown: 1 },
  controls: [
    {
      ref: "A.8.16",
      title: "Monitoring activities",
      requirement: "Networks and systems are monitored",
      severity: "high",
      status: "gap",
      note: "Measured over the last 7 days.",
      findings: [
        {
          probe_id: "agent_heartbeat",
          status: "gap",
          summary: "3 devices have not reported in a day",
          measured_at: measured,
        },
        {
          probe_id: "policy_enforcing",
          status: "satisfied",
          summary: "Every policy is enforcing",
          measured_at: measured,
        },
      ],
    },
    {
      ref: "A.5.1",
      title: "Policies",
      requirement: "A policy set exists",
      severity: "low",
      status: "unknown",
      findings: [
        {
          probe_id: "clock_sanity",
          status: "unknown",
          summary: "The clock probe did not run",
          measured_at: measured,
        },
      ],
    },
  ],
};

const empty: ComplianceFramework = {
  id: "nis2",
  name: "NIS2",
  authority: "EU",
  summary: { total: 0, satisfied: 0, gaps: 0, manual: 0, unknown: 0 },
  controls: [],
};

const page = () =>
  render(
    <MemoryRouter>
      <Compliance session={session} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Compliance", () => {
  it("keeps the framework and filter in the address and moves between cards with the arrow keys (COMP-2, COMP-3)", async () => {
    m.compliance.mockResolvedValue({
      frameworks: [iso, empty],
      totals: { total: 2, satisfied: 0, gaps: 1, manual: 0, unknown: 1 },
    } as never);
    render(
      <MemoryRouter initialEntries={["/compliance?fw=nis2&show=gap"]}>
        <Compliance session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    const nis2 = await screen.findByRole("radio", { name: /NIS2/ });
    const isoCard = screen.getByRole("radio", { name: /ISO 27001/ });
    expect(nis2.getAttribute("aria-checked")).toBe("true");
    // One Tab stop: the selected card.
    expect(nis2.tabIndex).toBe(0);
    expect(isoCard.tabIndex).toBe(-1);
    expect(
      screen.getByRole("radio", { name: "Gaps" }).getAttribute("aria-checked"),
    ).toBe("true");
    fireEvent.keyDown(nis2, { key: "ArrowLeft" });
    expect(isoCard.getAttribute("aria-checked")).toBe("true");
    expect(document.activeElement).toBe(isoCard);
    fireEvent.keyDown(isoCard, { key: "End" });
    expect(nis2.getAttribute("aria-checked")).toBe("true");
  });

  it("lists every framework, shows the could-not-check tile, and every check behind a control", async () => {
    m.compliance.mockResolvedValue({
      frameworks: [iso, empty],
      totals: { total: 2, satisfied: 0, gaps: 1, manual: 0, unknown: 1 },
    } as never);
    page();
    expect(await screen.findByRole("radio", { name: /NIS2/ })).toBeTruthy();
    expect(screen.getByText("could not check")).toBeTruthy();
    expect(screen.getByLabelText("could not check").textContent).toBe("1");

    // The gap control's note and every one of its checks.
    expect(
      screen.getAllByText("Measured over the last 7 days.").length,
    ).toBeGreaterThan(0);
    fireEvent.click(screen.getAllByText("2 checks")[0]!);
    // COMP-4: the check's name in words, its id in the tooltip.
    expect(screen.getAllByText("Agent heartbeat").length).toBeGreaterThan(0);
    expect(
      screen.getAllByTitle("Check policy_enforcing").length,
    ).toBeGreaterThan(0);
    expect(
      screen.getAllByText(/3 devices have not reported in a day\./).length,
    ).toBeGreaterThan(0);
    expect(screen.getAllByText(/measured .* ago/).length).toBeGreaterThan(0);
  });

  it("opens a stored snapshot down to its controls and evidence", async () => {
    m.compliance.mockResolvedValue({
      frameworks: [iso],
      totals: iso.summary,
    } as never);
    m.complianceHistory.mockResolvedValue([
      {
        id: "s-1",
        taken_on: "2026-11-20",
        taken_at: "2026-11-20T00:05:00Z",
        controls_total: 2,
        controls_satisfied: 0,
        controls_gaps: 1,
        controls_manual: 0,
      },
    ] as never);
    m.complianceSnapshot.mockResolvedValue({
      document: { frameworks: [iso] },
    } as never);
    page();
    fireEvent.click(await screen.findByRole("button", { name: "View" }));
    const detail = await screen.findByText("Reference");
    const table = detail.closest("table")!;
    expect(within(table).getByText("A.8.16")).toBeTruthy();
    expect(within(table).getByText("Could not check")).toBeTruthy();
    fireEvent.click(within(table).getByText("2 checks"));
    expect(within(table).getByText("Agent heartbeat")).toBeTruthy();
  });

  it("shows the server's message when the checks cannot load", async () => {
    m.compliance.mockRejectedValue(new Error("the database is not reachable"));
    page();
    expect(
      await screen.findByText("the database is not reachable"),
    ).toBeTruthy();
  });
  it("labels a known framework card short, keeps its full name, and lists every control unpaged", async () => {
    const many: ComplianceFramework = {
      id: "gdpr",
      name: "General Data Protection Regulation (EU) 2016/679",
      authority: "European Parliament and Council of the European Union",
      summary: { total: 14, satisfied: 14, gaps: 0, manual: 0, unknown: 0 },
      controls: Array.from({ length: 14 }, (_, i) => ({
        ref: `Art. ${i + 1}`,
        title: `Control number ${i + 1}`,
        requirement: "Something is done",
        severity: "low" as const,
        status: "satisfied" as const,
        findings: [
          {
            probe_id: `probe_${i}`,
            status: "satisfied" as const,
            summary: "it holds",
            measured_at: measured,
          },
        ],
      })),
    };
    m.compliance.mockResolvedValue({
      frameworks: [many],
      totals: many.summary,
    } as never);
    page();
    const card = await screen.findByRole("radio", {
      name: /General Data Protection Regulation.*European Parliament/,
    });
    expect(within(card).getByText("GDPR")).toBeTruthy();
    expect(within(card).getByText("EU")).toBeTruthy();
    // Every control is on the page: no "Rows per page" paging.
    expect(screen.getByText("Control number 14")).toBeTruthy();
    expect(screen.queryByLabelText("Rows per page")).toBeNull();
  });

  it("keeps no retention, data subject or risk-scoring controls of its own, and links to the one place each lives (SEG-1)", async () => {
    m.compliance.mockResolvedValue({
      frameworks: [iso],
      totals: { total: 2, satisfied: 0, gaps: 1, manual: 0, unknown: 1 },
    } as never);
    m.retention.mockResolvedValue({
      retention: {
        event_days: 400,
        evidence_days: 90,
        incident_days: 730,
        is_default: false,
      },
      limits: {
        min_event_days: 30,
        min_evidence_days: 7,
        min_incident_days: 90,
        max_days: 3650,
      },
      not_swept: [],
    } as never);
    m.workingHours.mockResolvedValue({
      start_minute: 540,
      end_minute: 1140,
      days: 31,
      timezone: "Asia/Kolkata",
    } as never);
    m.privilegedUsers.mockResolvedValue({
      identifiers: ["ceo@bank.example", "root"],
    } as never);
    render(
      <MemoryRouter>
        <Compliance
          session={{ ...session, role: "owner" }}
          onUnauthenticated={() => {}}
        />
      </MemoryRouter>,
    );
    const card = within(
      (
        await screen.findByRole("heading", { name: "Related settings" })
      ).closest("section")!,
    );
    expect(
      await card.findByText(
        /Raw events 400 days · match evidence 90 days · incidents 730 days \(2 years\)/,
      ),
    ).toBeTruthy();
    expect(
      card
        .getByRole("link", { name: "Settings › Data retention" })
        .getAttribute("href"),
    ).toBe("/settings/retention");
    expect(
      card
        .getByRole("link", { name: "Open the request tool" })
        .getAttribute("href"),
    ).toBe("/settings/retention#data-requests");
    expect(
      await card.findByText(
        /09:00–19:00, Mon\/Tue\/Wed\/Thu\/Fri, Asia\/Kolkata · 2 privileged users/,
      ),
    ).toBeTruthy();
    expect(
      card
        .getByRole("link", { name: "Settings › Risk scoring" })
        .getAttribute("href"),
    ).toBe("/settings/risk-scoring");
    expect(screen.queryByLabelText("Raw events retention in days")).toBeNull();
    expect(screen.queryByLabelText("Email address to search for")).toBeNull();
    expect(screen.queryByLabelText("Start")).toBeNull();
    expect(screen.queryByLabelText("Add an identifier")).toBeNull();
  });

  it("refuses a data subject search that is not an email, without asking the server", async () => {
    render(<DataSubjectRequests />);
    const box = await screen.findByLabelText("Email address to search for");
    fireEvent.change(box, { target: { value: "not-an-email" } });
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    expect(screen.getByRole("alert").textContent).toMatch(
      /Enter an email address/,
    );
    expect(box.getAttribute("aria-invalid")).toBe("true");
    expect(m.dsarExport).not.toHaveBeenCalled();

    // Typing clears the message; a real address is sent.
    m.dsarExport.mockResolvedValue(new Promise(() => {}) as never);
    fireEvent.change(box, { target: { value: "person@bank.example" } });
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    expect(m.dsarExport).toHaveBeenCalledWith("person@bank.example");
  });

  it("words a data subject search for the admin reading it, with the coverage note as a sentence (COMP-5)", async () => {
    m.dsarExport.mockResolvedValue({
      identifier: "anita@bank.example",
      generated_at: new Date().toISOString(),
      coverage_note: "does not include discovery findings (files at rest)",
      account: null,
      events: [],
      incidents: [],
      incident_notes: [],
      approval_requests: [],
      audit_entries: [],
      summary: {
        text: "",
        categories: [
          {
            key: "incident_notes",
            label: "Investigation notes you wrote",
            count: 2,
            truncated: false,
          },
          { key: "events", label: "Policy events", count: 5, truncated: false },
        ],
      },
    } as never);
    render(<DataSubjectRequests />);
    fireEvent.change(
      await screen.findByLabelText("Email address to search for"),
      {
        target: { value: "anita@bank.example" },
      },
    );
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    expect(
      await screen.findByText("Investigation notes this person wrote"),
    ).toBeTruthy();
    expect(screen.queryByText("Investigation notes you wrote")).toBeNull();
    expect(screen.getByText("Policy events")).toBeTruthy();
    expect(
      screen.getByText(
        "This search does not include discovery findings (files at rest).",
      ),
    ).toBeTruthy();
  });
});

describe("Compliance recorded history", () => {
  it("says a failed read, with the server's message and Retry, not that nothing was recorded", async () => {
    m.compliance.mockResolvedValue({
      frameworks: [iso],
      totals: iso.summary,
    } as never);
    m.complianceHistory.mockRejectedValueOnce(
      new Error("snapshot store offline"),
    );
    page();
    const alert = await screen.findByRole("alert", {
      name: "Couldn't load the recorded history",
    });
    expect(within(alert).getByText("snapshot store offline")).toBeTruthy();
    expect(screen.queryByText("Nothing recorded yet.")).toBeNull();
    m.complianceHistory.mockResolvedValueOnce([]);
    fireEvent.click(within(alert).getByRole("button", { name: /Retry/ }));
    expect(await screen.findByText("Nothing recorded yet.")).toBeTruthy();
    expect(
      screen.queryByRole("alert", {
        name: "Couldn't load the recorded history",
      }),
    ).toBeNull();
  });

  // COMP-1: on a phone each control card keeps the status the table's
  // Status column shows, and an evidenced control has one View, not two.
  it("keeps each phone card's status badge and one View", async () => {
    const real = window.matchMedia;
    window.matchMedia = ((query: string) => ({
      matches: query.includes("max-width: 767.98px"),
      media: query,
      onchange: null,
      addEventListener() {},
      removeEventListener() {},
      addListener() {},
      removeListener() {},
      dispatchEvent: () => false,
    })) as unknown as typeof window.matchMedia;
    try {
      const fw: ComplianceFramework = {
        ...iso,
        summary: { total: 3, satisfied: 1, gaps: 1, manual: 1, unknown: 0 },
        controls: [
          iso.controls[0]!,
          {
            ref: "A.5.2",
            title: "Roles",
            requirement: "Roles are defined",
            severity: "low",
            status: "satisfied",
            findings: [
              {
                probe_id: "rbac",
                status: "satisfied",
                summary: "Roles exist",
                measured_at: measured,
              },
            ],
          },
          {
            ref: "A.5.3",
            title: "Board approval",
            requirement: "The board approves the policy",
            severity: "low",
            status: "manual",
            findings: [],
          },
        ],
      };
      m.compliance.mockResolvedValue({
        frameworks: [fw],
        totals: fw.summary,
      } as never);
      page();
      expect(await screen.findByText("Roles")).toBeTruthy();
      expect(screen.getAllByText("Gap").length).toBeGreaterThan(0);
      expect(screen.getAllByText("Evidenced").length).toBeGreaterThan(0);
      expect(screen.getAllByText("Outside evidence").length).toBeGreaterThan(0);
      // The auditor's one View on the evidenced card, one on the outside-evidence card.
      // (A stored snapshot row elsewhere on the page has its own View.)
      const cardViews = (ref: string) =>
        screen
          .getAllByRole("button", { name: "View" })
          .filter((b) =>
            b.closest("div.py-1.flex-col")?.textContent?.includes(ref),
          );
      expect(cardViews("A.5.2")).toHaveLength(1);
      expect(cardViews("A.5.3")).toHaveLength(1);
    } finally {
      window.matchMedia = real;
    }
  });
});
