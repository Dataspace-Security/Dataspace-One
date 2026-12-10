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

// gaps-p8, GC3: CSV packs, preview, contents, link delivery, file retention.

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
      compliance: vi.fn(() => new Promise(() => {})),
    },
  };
});

vi.mock("../lib/api-p8", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p8")>("../lib/api-p8");
  return {
    ...actual,
    reportPackExtrasApi: {
      preview: vi.fn(),
      settings: vi.fn(async () => ({ keep_days: 365, link_days: 7 })),
      setSettings: vi.fn(),
      links: vi.fn(),
    },
  };
});

import { api, type ReportPack } from "../lib/api";
import { reportPackExtrasApi } from "../lib/api-p8";
import { ReportPacks } from "./ReportPacks";

const m = vi.mocked(api);
const x = vi.mocked(reportPackExtrasApi);

const base: ReportPack = {
  id: "pk-1",
  framework_id: "dpdp",
  framework_name: "DPDP Act 2023",
  period_from: "2026-10-01",
  period_to: "2026-10-31",
  generated_at: new Date(Date.now() - 86_400_000).toISOString(),
  trigger: "scheduled",
  schedule_name: "Monthly DPDP",
  summary: { total: 2, satisfied: 1, gaps: 1, manual: 0, unknown: 0 },
  size_bytes: 2048,
  sha256: "abcdef0123456789abcdef",
  emailed_to: ["auditor@firm.example"],
  format: "csv_zip",
};

function setup() {
  m.reportPackFrameworks.mockResolvedValue({
    frameworks: [
      {
        id: "dpdp",
        name: "DPDP Act 2023",
        authority: "MeitY",
        contents: [
          {
            ref: "s.8(4)",
            title: "Reasonable security safeguards",
            status: "satisfied",
            covered: true,
          },
          {
            ref: "s.10",
            title: "Board-approved policy",
            status: "manual",
            covered: false,
            outside_docs: 1,
          },
        ],
      },
    ],
    cadences: ["weekly", "monthly", "quarterly"],
    mail_configured: true,
    formats: ["pdf", "csv_zip"],
    deliveries: ["email", "link", "download"],
    link_ready: true,
  });
  m.reportPacks.mockResolvedValue([
    base,
    { ...base, id: "pk-2", format: "pdf", emailed_to: [] },
  ]);
  m.reportSchedules.mockResolvedValue([]);
  x.links.mockResolvedValue([
    {
      id: "l-1",
      pack_id: "pk-1",
      recipient: "auditor@firm.example",
      created_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 6 * 86_400_000).toISOString(),
      downloads: 2,
    },
  ]);
}

const page = (role = "owner") =>
  render(
    <MemoryRouter>
      <ReportPacks
        session={{
          user_id: "u",
          tenant_id: "t",
          email: `${role}@acme.in`,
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

describe("Report packs (GC3)", () => {
  it("reads What's included from the server's contents and generates a CSV pack", async () => {
    setup();
    m.generateReportPacks.mockResolvedValue([{ ...base, id: "pk-3" }]);
    page();
    fireEvent.click(
      await screen.findByRole("button", {
        name: "What’s included in DPDP Act 2023",
      }),
    );
    expect(
      await screen.findByText(
        /Board-approved policy: not covered, 1 outside document listed/,
      ),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "CSV" }));
    await waitFor(() => expect(m.generateReportPacks).toHaveBeenCalled());
    expect(m.generateReportPacks.mock.calls[0]![0].format).toBe("csv_zip");
    expect(await screen.findByText(/DPDP Act 2023 \(CSV · ZIP\)/)).toBeTruthy();
  });

  it("History has the Format column and facet, the keep period, and link delivery from the records", async () => {
    setup();
    page();
    expect(await screen.findByText(/Files are kept for 1 year/)).toBeTruthy();
    expect(
      await screen.findByText(
        /Link sent to auditor@firm\.example · downloaded 2 times/,
      ),
    ).toBeTruthy();
    expect(screen.getAllByText("CSV · ZIP").length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: /Format/ })).toBeTruthy();
    const links = screen.getAllByRole("link", { name: /^Download$/ });
    expect(links[0]!.getAttribute("href")).toBe(
      "/api/v1/report-packs/pk-1/file",
    );
  });

  it("Preview shows the server's sections and saves nothing", async () => {
    setup();
    x.preview.mockResolvedValue({
      framework_id: "dpdp",
      framework_name: "DPDP Act 2023",
      authority: "MeitY",
      from: "2026-10-01",
      to: "2026-10-31",
      recorded_days: 0,
      summary: { total: 2, satisfied: 1, gaps: 0, manual: 1, unknown: 0 },
      pages: [
        { title: "Cover", lines: ["Compliance report pack · DPDP Act 2023"] },
        { title: "Summary", lines: ["2 controls"] },
        {
          title: "Controls",
          lines: ["s.10  Board-approved policy · needs outside evidence"],
        },
      ],
      contents: [],
      csv_files: ["README.txt", "controls.csv"],
    });
    page();
    fireEvent.click(
      await screen.findByRole("button", { name: "Preview DPDP Act 2023" }),
    );
    expect(
      await screen.findByText(/Board-approved policy · needs outside evidence/),
    ).toBeTruthy();
    expect(x.preview).toHaveBeenCalledWith(
      "dpdp",
      expect.any(String),
      expect.any(String),
    );
    expect(m.generateReportPacks).not.toHaveBeenCalled();
  });

  it("the schedule form offers link delivery and the CSV format", async () => {
    setup();
    m.createReportSchedule.mockResolvedValue({} as never);
    page();
    fireEvent.click(
      await screen.findByRole("button", { name: /New schedule/ }),
    );
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "Link" },
    });
    fireEvent.click(screen.getByLabelText("DPDP Act 2023"));
    fireEvent.keyDown(screen.getByLabelText("Delivery"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: /Email a link/ }));
    fireEvent.keyDown(screen.getByLabelText("Format"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "CSV files in a ZIP" }));
    fireEvent.change(screen.getByLabelText(/Recipients/), {
      target: { value: "a@b.example" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save schedule" }));
    await waitFor(() =>
      expect(m.createReportSchedule).toHaveBeenCalledWith(
        expect.objectContaining({
          delivery: "link",
          format: "csv_zip",
          recipients: ["a@b.example"],
        }),
      ),
    );
  });
});
