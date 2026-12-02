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
      reportPackFrameworks: vi.fn(),
      reportPacks: vi.fn(),
      reportSchedules: vi.fn(),
      generateReportPacks: vi.fn(),
      createReportSchedule: vi.fn(),
      updateReportSchedule: vi.fn(),
      deleteReportSchedule: vi.fn(),
      runReportSchedule: vi.fn(),
      compliance: vi.fn(async () => ({
        frameworks: [
          {
            id: "dpdp",
            name: "DPDP Act 2023",
            authority: "MeitY",
            summary: { total: 2, satisfied: 1, gaps: 1, manual: 0, unknown: 0 },
            controls: [
              {
                ref: "s.8(5)",
                title: "Breach notification readiness",
                requirement: "",
                severity: "high",
                status: "gap",
                findings: [],
              },
              {
                ref: "s.8(4)",
                title: "Reasonable security safeguards",
                requirement: "",
                severity: "high",
                status: "satisfied",
                findings: [],
              },
            ],
          },
        ],
        totals: { total: 2, satisfied: 1, gaps: 1, manual: 0, unknown: 0 },
      })),
    },
  };
});

import { api, type ReportPack, type ReportSchedule } from "../lib/api";
import { ReportPacks, filterPacks } from "./ReportPacks";

const m = vi.mocked(api);

const session = (role: string) => ({
  user_id: "u",
  tenant_id: "t",
  email: `${role}@acme.example`,
  role,
  may_view_evidence: false,
});

const pack: ReportPack = {
  id: "pk-1",
  framework_id: "dpdp",
  framework_name: "DPDP Act 2023",
  period_from: "2026-10-01",
  period_to: "2026-10-31",
  generated_at: new Date(Date.now() - 86_400_000).toISOString(),
  generated_by_email: "owner@acme.example",
  trigger: "on_demand",
  summary: {
    total: 10,
    satisfied: 7,
    gaps: 1,
    manual: 2,
    unknown: 0,
  } as ReportPack["summary"],
  size_bytes: 2048,
  sha256: "abcdef0123456789abcdef",
  emailed_to: null,
  email_error: "relay refused",
};

const schedule: ReportSchedule = {
  id: "s-1",
  name: "Monthly DPDP",
  framework_ids: ["dpdp"],
  cadence: "monthly",
  delivery: "email",
  recipients: ["auditor@firm.example"],
  enabled: false,
  next_run_at: new Date(Date.now() + 86_400_000).toISOString(),
  created_at: new Date().toISOString(),
};

function setup(mail = true) {
  m.reportPackFrameworks.mockResolvedValue({
    frameworks: [
      { id: "dpdp", name: "DPDP Act 2023", authority: "MeitY" },
      { id: "rbi", name: "RBI Cyber Security Framework", authority: "RBI" },
    ],
    cadences: ["weekly", "monthly", "quarterly"],
    mail_configured: mail,
  });
  m.reportPacks.mockResolvedValue([pack]);
  m.reportSchedules.mockResolvedValue([schedule]);
}

const page = (role = "owner") =>
  render(
    <MemoryRouter>
      <ReportPacks session={session(role)} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Report packs", () => {
  it("a row shows its ring, coverage and, opened, what the pack covers; Generate PDF makes that one pack", async () => {
    setup();
    m.generateReportPacks.mockResolvedValue([{ ...pack, id: "pk-3" }]);
    page();
    expect(
      await screen.findByTitle(
        "50% of this framework's controls are evidenced today",
      ),
    ).toBeTruthy();
    expect(screen.getByText("1 of 2 covered · 1 open")).toBeTruthy();
    // The control list is one click away, not on every row.
    expect(screen.queryByText("Reasonable security safeguards")).toBeNull();
    const more = screen.getByRole("button", {
      name: "What’s included in DPDP Act 2023",
    });
    expect(more.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(more);
    expect(more.getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByText("Reasonable security safeguards")).toBeTruthy();
    expect(
      screen.getByText(/Breach notification readiness: open item/),
    ).toBeTruthy();
    fireEvent.click(
      screen.getAllByRole("button", { name: "Generate PDF" })[1]!,
    );
    await waitFor(() => expect(m.generateReportPacks).toHaveBeenCalled());
    expect(m.generateReportPacks.mock.calls[0]![0].framework_ids).toEqual([
      "rbi",
    ]);
    expect(await screen.findByText(/Ready:/)).toBeTruthy();
  });

  it("is one table row per framework on a wide screen, under the period controls, with no jump links (SEG-2)", async () => {
    setup();
    page();
    const pdf = (
      await screen.findAllByRole("button", { name: "Generate PDF" })
    )[0]!;
    const table = pdf.closest("table")!;
    expect(table).toBeTruthy();
    // A tablet scrolls the table sideways rather than squeezing it.
    expect(table.parentElement!.className).toMatch(/\boverflow-x-auto\b/);
    expect(table.querySelectorAll("tbody > tr")).toHaveLength(2);
    expect(screen.getByRole("heading", { name: "Frameworks" })).toBeTruthy();
    expect(
      screen.queryByRole("navigation", { name: "On this page" }),
    ).toBeNull();
    expect(
      screen.getByRole("heading", { name: "Scheduled reports" }),
    ).toBeTruthy();
  });

  it("shows the first six frameworks and the rest on request, never hiding a ticked one (SEG-2)", async () => {
    setup();
    const many = Array.from({ length: 11 }, (_, i) => ({
      id: `fw-${i}`,
      name: `Framework ${i + 1}`,
      authority: "Regulator",
    }));
    m.reportPackFrameworks.mockResolvedValue({
      frameworks: many,
      cadences: ["weekly", "monthly", "quarterly"],
      mail_configured: true,
    });
    page();
    const table = (
      await screen.findAllByRole("button", { name: "Generate PDF" })
    )[0]!.closest("table")!;
    expect(table.querySelectorAll("tbody > tr")).toHaveLength(6);
    const toggle = screen.getByRole("button", {
      name: "Show all 11 frameworks (5 more)",
    });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(toggle);
    expect(table.querySelectorAll("tbody > tr")).toHaveLength(11);
    fireEvent.click(screen.getByLabelText("Include Framework 9"));
    fireEvent.click(
      screen.getByRole("button", { name: "Show fewer frameworks" }),
    );
    // Six, plus the ticked ninth.
    expect(table.querySelectorAll("tbody > tr")).toHaveLength(7);
    expect(screen.getByLabelText("Include Framework 9")).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Show all 11 frameworks (4 more)" }),
    ).toBeTruthy();
  });

  it("stacks the frameworks as a list on a phone, each with its actions (390 px overflowed)", async () => {
    const mm = window.matchMedia;
    window.matchMedia = ((q: string) => ({
      matches: q.includes("max-width: 767.98px"),
      media: q,
      addEventListener: () => {},
      removeEventListener: () => {},
    })) as unknown as typeof window.matchMedia;
    try {
      setup();
      page();
      const list = await screen.findByRole("list", { name: "Frameworks" });
      expect(
        screen.queryByRole("columnheader", { name: /Coverage today/ }),
      ).toBeNull();
      const items = within(list).getAllByRole("listitem");
      expect(items).toHaveLength(2);
      expect(items[0]!.className).toMatch(/\bmin-w-0\b/);
      const pdf = within(items[1]!).getByRole("button", {
        name: "Generate PDF",
      });
      expect(pdf.closest("div")!.className).toMatch(/\bflex-wrap\b/);
      expect(
        within(items[1]!).getByRole("button", {
          name: "Preview RBI Cyber Security Framework",
        }),
      ).toBeTruthy();
      expect(
        within(items[1]!).getByLabelText(
          "Include RBI Cyber Security Framework",
        ),
      ).toBeTruthy();
    } finally {
      window.matchMedia = mm;
    }
  });

  it("generates the ticked frameworks for the chosen period", async () => {
    setup();
    m.generateReportPacks.mockResolvedValue([{ ...pack, id: "pk-2" }]);
    page();
    const gen = await screen.findByRole("button", { name: /^Generate$/ });
    expect((gen as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByLabelText(/Include DPDP Act 2023/));
    fireEvent.click(
      screen.getByLabelText(/Include RBI Cyber Security Framework/),
    );
    fireEvent.click(screen.getByRole("button", { name: "Generate 2 packs" }));
    await waitFor(() => expect(m.generateReportPacks).toHaveBeenCalled());
    const body = m.generateReportPacks.mock.calls[0]![0];
    expect(body.framework_ids).toEqual(["dpdp", "rbi"]);
    expect(body.from).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(await screen.findByText(/Ready:/)).toBeTruthy();
    expect(m.reportPacks).toHaveBeenCalledTimes(2);
  });

  it("lists the history with the author, the controls, a failed email and the download", async () => {
    setup();
    page();
    expect(await screen.findByText("owner@acme.example")).toBeTruthy();
    expect(screen.getByText("7 of 10 evidenced, 1 gap, 2 manual")).toBeTruthy();
    expect(screen.getByText("Email failed")).toBeTruthy();
    expect(screen.getByText("relay refused")).toBeTruthy();
    const link = screen.getByRole("link", { name: /^Download$/ });
    expect(link.getAttribute("href")).toBe("/api/v1/report-packs/pk-1/file");
    expect(link.getAttribute("title")).toBe("SHA-256 abcdef0123456789abcdef");
  });

  it("keeps schedules editable for an owner, with a two-step delete", async () => {
    setup();
    m.deleteReportSchedule.mockResolvedValue(undefined as never);
    page();
    expect(await screen.findByText("Monthly DPDP")).toBeTruthy();
    expect(screen.getByText("paused")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    expect(m.deleteReportSchedule).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Delete schedule" }));
    await waitFor(() =>
      expect(m.deleteReportSchedule).toHaveBeenCalledWith("s-1"),
    );
    expect(await screen.findByText("Deleted “Monthly DPDP”.")).toBeTruthy();
  });

  it("Run now on an emailed schedule asks for a second click, then sends and says so (RP-3)", async () => {
    setup();
    m.runReportSchedule.mockResolvedValue({
      packs: [{ ...pack, id: "pk-9" }],
      deliveryError: undefined,
    });
    page();
    expect(await screen.findByText("Monthly DPDP")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Run now" }));
    expect(m.runReportSchedule).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Send to 1 now" }));
    await waitFor(() =>
      expect(m.runReportSchedule).toHaveBeenCalledWith("s-1"),
    );
    expect(
      await screen.findByText(
        "Ran “Monthly DPDP” now: 1 pack sent to auditor@firm.example and listed under History.",
      ),
    ).toBeTruthy();
    // History is read again so the new pack shows.
    expect(m.reportPacks.mock.calls.length).toBeGreaterThan(1);
  });

  it("Run now without a mail relay runs at once and says the packs were not delivered", async () => {
    setup(false);
    m.runReportSchedule.mockResolvedValue({
      packs: [pack],
      deliveryError:
        "email delivery is not configured on this deployment; the packs were saved for download",
    });
    page();
    fireEvent.click(await screen.findByRole("button", { name: "Run now" }));
    await waitFor(() =>
      expect(m.runReportSchedule).toHaveBeenCalledWith("s-1"),
    );
    expect(
      await screen.findByText(
        /made, but not delivered\. Email delivery is not configured on this deployment; the packs were saved for download\./,
      ),
    ).toBeTruthy();
  });

  it("New schedule opens the form and saves through scheduleProblem's rules", async () => {
    setup();
    m.createReportSchedule.mockResolvedValue(schedule);
    page();
    fireEvent.click(
      await screen.findByRole("button", { name: /New schedule/ }),
    );
    const save = screen.getByRole("button", { name: "Save schedule" });
    expect((save as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Q" } });
    fireEvent.click(screen.getByLabelText("RBI Cyber Security Framework"));
    fireEvent.change(screen.getByLabelText(/Recipients/), {
      target: { value: "a@b.example" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save schedule" }));
    await waitFor(() =>
      expect(m.createReportSchedule).toHaveBeenCalledWith({
        name: "Q",
        framework_ids: ["rbi"],
        cadence: "monthly",
        delivery: "email",
        recipients: ["a@b.example"],
        format: "pdf",
      }),
    );
    expect(await screen.findByText("Schedule saved.")).toBeTruthy();
  });

  it("an auditor reads and generates but cannot schedule", async () => {
    setup();
    page("auditor");
    await screen.findByText("Monthly DPDP");
    expect(screen.queryByRole("button", { name: /New schedule/ })).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Edit/ })).toBeNull();
  });

  it("warns when no mail relay is configured", async () => {
    setup(false);
    page();
    expect(await screen.findByText(/no mail relay configured/)).toBeTruthy();
  });

  it("shows the server's error with a retry when frameworks fail", async () => {
    setup();
    m.reportPackFrameworks.mockRejectedValue(new Error("packs down"));
    page();
    expect(await screen.findByText("packs down")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Retry/ }));
    await waitFor(() =>
      expect(m.reportPackFrameworks).toHaveBeenCalledTimes(2),
    );
  });
});

describe("Report packs: History filters, set up and stats", () => {
  it("filters the history by search, framework and range", () => {
    const now = Date.parse("2026-11-28T12:00:00Z");
    const a = { ...pack, id: "a", generated_at: "2026-11-27T10:00:00Z" };
    const b = {
      ...pack,
      id: "b",
      framework_id: "rbi",
      framework_name: "RBI",
      emailed_to: ["auditor@sharmaco.in"],
      email_error: undefined,
      generated_at: "2026-07-01T10:00:00Z",
    };
    const ids = (r: ReportPack[]) => r.map((x) => x.id);
    expect(
      ids(filterPacks([a, b], { q: "", frameworks: [], hours: 0 }, now)),
    ).toEqual(["a", "b"]);
    expect(
      ids(
        filterPacks([a, b], { q: "sharmaco", frameworks: [], hours: 0 }, now),
      ),
    ).toEqual(["b"]);
    expect(
      ids(filterPacks([a, b], { q: "", frameworks: ["dpdp"], hours: 0 }, now)),
    ).toEqual(["a"]);
    expect(
      ids(filterPacks([a, b], { q: "", frameworks: [], hours: 24 * 90 }, now)),
    ).toEqual(["a"]);
  });

  it("titles the table History, offers a copy-hash button, and names the stats as the mock", async () => {
    setup();
    page();
    expect(
      await screen.findByRole("heading", { name: "History" }),
    ).toBeTruthy();
    expect(screen.getByRole("button", { name: "Copy full hash" })).toBeTruthy();
    expect(screen.getByRole("searchbox", { name: "Search" })).toBeTruthy();
    expect(screen.getByText("packs ready to generate")).toBeTruthy();
    // The only schedule is paused, so nothing is on a schedule.
    expect(screen.getByText("on a schedule")).toBeTruthy();
  });

  it("'set up' on an unscheduled card opens the schedule form with that framework ticked", async () => {
    setup();
    page();
    const setUp = await screen.findByRole("button", { name: "set up" });
    fireEvent.click(setUp);
    const rbi = (await screen.findByLabelText(/RBI Cyber Security Framework/, {
      selector: "input#sched-rbi",
    })) as HTMLInputElement;
    expect(rbi.checked).toBe(true);
    expect(
      (
        screen.getByLabelText(/DPDP Act 2023/, {
          selector: "input#sched-dpdp",
        }) as HTMLInputElement
      ).checked,
    ).toBe(false);
  });
});
