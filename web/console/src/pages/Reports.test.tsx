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

vi.mock("../lib/reports", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/reports")>("../lib/reports");
  return {
    ...actual,
    reportsApi: {
      catalog: vi.fn(),
      runBuiltin: vi.fn(),
      runSpec: vi.fn(),
      runSaved: vi.fn(),
      saved: vi.fn(),
      save: vi.fn(),
      update: vi.fn(),
      remove: vi.fn(),
      share: vi.fn(),
      files: vi.fn(async () => []),
      links: vi.fn(async () => []),
      revokeLink: vi.fn(),
      schedules: vi.fn(async () => []),
      createSchedule: vi.fn(),
      updateSchedule: vi.fn(),
      deleteSchedule: vi.fn(),
      runSchedule: vi.fn(),
      exportSpec: vi.fn(),
    },
  };
});

import {
  reportsApi,
  type ReportOutput,
  type ReportsCatalog,
  type SavedReport,
} from "../lib/reports";
import { Reports } from "./Reports";

const m = vi.mocked(reportsApi);

const session = (role: string) => ({
  user_id: "u-me",
  tenant_id: "t",
  email: `${role}@acme.example`,
  role,
  may_view_evidence: false,
});

const catalog = (canManage: boolean): ReportsCatalog => ({
  builtins: [
    {
      id: "posture",
      kind: "executive",
      title: "Security posture",
      description: "Where the fleet stands.",
      metrics: [],
      sections: [],
    },
    {
      id: "open_incidents",
      kind: "operational",
      title: "Open incidents",
      description: "Incidents not yet resolved.",
      metrics: [],
      sections: [],
    },
  ],
  datasets: [
    {
      id: "incidents",
      label: "Incidents",
      description: "DLP incidents.",
      time_column: "created_at",
      columns: [
        {
          id: "severity",
          label: "Severity",
          type: "string",
          values: ["high", "low"],
        },
        { id: "risk_score", label: "Risk score", type: "number" },
        { id: "created_at", label: "Opened", type: "time" },
      ],
      default_columns: ["severity", "created_at"],
    },
  ],
  operators: {
    string: ["eq", "in"],
    number: ["gt"],
    time: ["after"],
    date: ["after"],
    bool: ["is_true"],
  },
  aggregates: {
    count: null,
    avg: ["number"],
    count_distinct: ["string", "number"],
  },
  charts: ["table", "bar", "line", "pie"],
  formats: ["csv", "xlsx", "pdf"],
  cadences: ["weekly", "monthly", "quarterly"],
  deliveries: ["email", "link", "download"],
  roles: ["owner", "admin", "analyst", "auditor"],
  max_rows: 5000,
  max_period_days: 400,
  mail_configured: true,
  link_ready: true,
  can_manage: canManage,
});

const run: ReportOutput = {
  report_id: "posture",
  kind: "executive",
  title: "Security posture",
  description: "",
  period: { from: "2026-11-11", to: "2026-12-10", days: 30 },
  previous: { from: "2026-10-12", to: "2026-11-10", days: 30 },
  metrics: [
    {
      id: "incidents",
      label: "Incidents opened",
      better: "down",
      value: 12,
      previous: 8,
      delta: 4,
      delta_pct: 50,
    },
    { id: "devices", label: "Devices enrolled", snapshot: true, value: 40 },
  ],
  sections: [
    {
      id: "by_sev",
      title: "Incidents opened, by severity",
      chart: "bar",
      spec: { dataset: "incidents", group_by: ["severity"] },
      result: {
        columns: [
          { id: "severity", label: "Severity", type: "string" },
          { id: "count", label: "Count", type: "number" },
        ],
        rows: [
          ["high", 9],
          ["low", 3],
        ],
        truncated: false,
        limit: 1000,
      },
    },
  ],
  generated_at: "2026-12-10T10:00:00Z",
};

const savedReport = (over: Partial<SavedReport>): SavedReport => ({
  id: "r1",
  owner_id: "u-me",
  owner_email: "owner@acme.example",
  name: "Board posture",
  description: "",
  kind: "builtin",
  builtin_id: "posture",
  spec: {},
  visibility: "workspace",
  roles: [],
  created_at: "2026-12-01T00:00:00Z",
  updated_at: "2026-12-01T00:00:00Z",
  ...over,
});

function renderPage(role = "admin") {
  return render(
    <MemoryRouter>
      <Reports session={session(role)} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Reports page", () => {
  it("lists executive and operational reports and runs one with a comparison", async () => {
    m.catalog.mockResolvedValue(catalog(true));
    m.saved.mockResolvedValue([]);
    m.runBuiltin.mockResolvedValue(run);
    renderPage();

    const exec = await screen.findByRole("region", {
      name: "Executive reports",
    });
    expect(within(exec).getByText("Security posture")).toBeTruthy();
    const ops = screen.getByRole("region", { name: "Operational reports" });
    expect(within(ops).getByText("Open incidents")).toBeTruthy();

    fireEvent.click(
      screen.getByRole("button", { name: "Run Security posture" }),
    );
    await waitFor(() => expect(m.runBuiltin).toHaveBeenCalled());
    const [id, period] = m.runBuiltin.mock.calls[0]!;
    expect(id).toBe("posture");
    expect(period.compare).toBe(true);

    const tile = await screen.findByTestId("metric-incidents");
    expect(tile.textContent).toContain("12");
    expect(tile.textContent).toContain("+4 (+50%) on the previous period (8)");
    expect(screen.getByTestId("metric-devices").textContent).toContain(
      "As it stands now",
    );
    // The section's table and export links for every format.
    expect(screen.getAllByText("high").length).toBeGreaterThan(0);
    const panel = screen.getByRole("region", {
      name: "Security posture report",
    });
    const hrefs = within(panel)
      .getAllByRole("link")
      .map((a) => a.getAttribute("href"));
    for (const f of ["csv", "xlsx", "pdf"]) {
      expect(
        hrefs.some((h) =>
          h?.includes(`/api/v1/reports/builtin/posture/export?format=${f}`),
        ),
      ).toBe(true);
    }
  });

  it("does not run for a period that ends in the future", async () => {
    m.catalog.mockResolvedValue(catalog(true));
    m.saved.mockResolvedValue([]);
    renderPage();
    await screen.findByRole("region", { name: "Executive reports" });
    fireEvent.change(screen.getByLabelText("To"), {
      target: { value: "2999-01-01" },
    });
    expect(screen.getByRole("alert").textContent).toMatch(/future/);
    fireEvent.click(
      screen.getByRole("button", { name: "Run Security posture" }),
    );
    expect(m.runBuiltin).not.toHaveBeenCalled();
  });

  it("builds a custom report from the catalogue and saves it privately", async () => {
    m.catalog.mockResolvedValue(catalog(true));
    m.saved.mockResolvedValue([]);
    m.save.mockResolvedValue(savedReport({ kind: "custom" }));
    m.runSpec.mockResolvedValue({
      ...run,
      metrics: [],
      title: "Custom report: Incidents",
    });
    renderPage();
    fireEvent.click(await screen.findByRole("tab", { name: "Custom report" }));

    // A filter on severity, typed from the column's own operators.
    fireEvent.click(screen.getByRole("button", { name: /Add filter/ }));
    fireEvent.keyDown(screen.getByLabelText("Filter 1 operator"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "is one of" }));
    fireEvent.change(screen.getByLabelText("Filter 1 value"), {
      target: { value: "high, low" },
    });
    // Group by severity, average risk, as a bar chart.
    fireEvent.click(screen.getByLabelText("Group by Severity"));
    fireEvent.click(screen.getByRole("button", { name: /Add summary/ }));
    fireEvent.keyDown(screen.getByLabelText("Summary 1"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "Risk score" }));
    fireEvent.keyDown(screen.getByLabelText("Chart type"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "Bar" }));

    fireEvent.click(screen.getByRole("button", { name: /^Run$/ }));
    await waitFor(() => expect(m.runSpec).toHaveBeenCalled());
    expect(m.runSpec.mock.calls[0]![0]).toEqual({
      dataset: "incidents",
      filters: [{ column: "severity", op: "in", value: ["high", "low"] }],
      group_by: ["severity"],
      aggregates: [{ fn: "avg", column: "risk_score" }],
      chart: "bar",
    });

    fireEvent.change(screen.getByLabelText("Report name"), {
      target: { value: "Risk by severity" },
    });
    fireEvent.click(screen.getByRole("button", { name: /^Save$/ }));
    await waitFor(() => expect(m.save).toHaveBeenCalled());
    const input = m.save.mock.calls[0]![0];
    expect(input.name).toBe("Risk by severity");
    expect(input.visibility).toBe("private");
    expect(input.spec?.dataset).toBe("incidents");
  });

  it("numbers the builder's steps by what is shown when Columns is hidden", async () => {
    m.catalog.mockResolvedValue(catalog(true));
    m.saved.mockResolvedValue([]);
    renderPage();
    fireEvent.click(await screen.findByRole("tab", { name: "Custom report" }));
    const headings = () =>
      screen
        .getAllByRole("heading", { level: 3 })
        .map((h) => h.textContent)
        .filter((t) => /^\d\./.test(t ?? ""));
    expect(headings()).toEqual([
      "1. Dataset",
      "2. Columns",
      "3. Filters",
      "4. Group and summarise",
      "5. Chart",
    ]);
    fireEvent.click(screen.getByLabelText("Group by Severity"));
    expect(headings()).toEqual([
      "1. Dataset",
      "2. Filters",
      "3. Group and summarise",
      "4. Chart",
    ]);
  });

  it("deletes a saved report only on the confirming second click", async () => {
    m.catalog.mockResolvedValue(catalog(true));
    m.saved.mockResolvedValue([savedReport({})]);
    m.remove.mockResolvedValue(undefined as never);
    renderPage();
    fireEvent.click(await screen.findByRole("tab", { name: "Saved reports" }));
    fireEvent.click(
      await screen.findByRole("button", { name: "Delete Board posture" }),
    );
    expect(m.remove).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Confirm delete" }));
    await waitFor(() => expect(m.remove).toHaveBeenCalled());
  });

  it("shares and schedules saved reports only for owners and admins", async () => {
    m.catalog.mockResolvedValue(catalog(false));
    m.saved.mockResolvedValue([savedReport({ owner_id: "someone-else" })]);
    renderPage("auditor");
    fireEvent.click(await screen.findByRole("tab", { name: "Saved reports" }));
    await screen.findByText("Board posture");
    expect(screen.queryByRole("button", { name: /Share/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /Schedule/ })).toBeNull();
    // Not the auditor's report, so not theirs to delete either.
    expect(
      screen.queryByRole("button", { name: "Delete Board posture" }),
    ).toBeNull();
  });

  it("makes a share link and shows it once", async () => {
    m.catalog.mockResolvedValue(catalog(true));
    m.saved.mockResolvedValue([savedReport({})]);
    m.share.mockResolvedValue({
      link: {
        id: "l1",
        run_id: "f1",
        report_id: "r1",
        report_name: "Board posture",
        format: "pdf",
        recipient: "Board",
        created_at: "",
        expires_at: "",
        downloads: 0,
      },
      path: "/public/reports/tok",
      url: "https://dlp.example.in/public/reports/tok",
    });
    renderPage();
    fireEvent.click(await screen.findByRole("tab", { name: "Saved reports" }));
    fireEvent.click(await screen.findByRole("button", { name: /Share/ }));
    fireEvent.change(screen.getByLabelText("Who the link is for"), {
      target: { value: "Board" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Make link/ }));
    await screen.findByText("https://dlp.example.in/public/reports/tok");
    const [id, body] = m.share.mock.calls[0]!;
    expect(id).toBe("r1");
    expect(body).toMatchObject({
      format: "pdf",
      days: 7,
      label: "Board",
      compare: true,
    });
  });

  it("schedules a saved report with recipients", async () => {
    m.catalog.mockResolvedValue(catalog(true));
    m.saved.mockResolvedValue([savedReport({})]);
    m.createSchedule.mockResolvedValue({} as never);
    renderPage();
    fireEvent.click(await screen.findByRole("tab", { name: "Saved reports" }));
    fireEvent.click(await screen.findByRole("button", { name: /Schedule/ }));
    fireEvent.keyDown(screen.getByLabelText("Schedule format"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "XLSX" }));
    fireEvent.change(screen.getByLabelText("Recipients"), {
      target: { value: "CISO@acme.example, board@acme.example" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Create schedule/ }));
    await waitFor(() => expect(m.createSchedule).toHaveBeenCalled());
    expect(m.createSchedule.mock.calls[0]![0]).toEqual({
      report_id: "r1",
      cadence: "monthly",
      delivery: "email",
      format: "xlsx",
      recipients: ["ciso@acme.example", "board@acme.example"],
      compare: true,
    });
  });
});
