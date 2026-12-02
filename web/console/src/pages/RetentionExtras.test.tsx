// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

/*
 * gaps-p8, GC10 on the Data retention page: the band's data-request count
 * and next deletion run, the recordings row, the deletion log, the request
 * log, the scoped legal hold and the notice version -- all from the server.
 */

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      retention: vi.fn(),
      setRetention: vi.fn(),
      legalHold: vi.fn(),
      setLegalHold: vi.fn(),
      changeSettings: vi.fn(),
      notice: vi.fn(),
      setNotice: vi.fn(),
      devices: vi.fn(),
    },
  };
});
vi.mock("../lib/api-p8", () => ({
  retentionExtrasApi: {
    extras: vi.fn(),
    deletionLog: vi.fn(),
    dsarRequests: vi.fn(),
    noticeVersions: vi.fn(),
    setLegalHold: vi.fn(),
    downloadDsarZip: vi.fn(),
  },
}));

import { api } from "../lib/api";
import { retentionExtrasApi } from "../lib/api-p8";
import { RetentionSettings } from "./RetentionSettings";

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const m = api as any;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const x = retentionExtrasApi as any;

const next = new Date(Date.now() + 2 * 3600 * 1000).toISOString();

beforeEach(() => {
  m.retention.mockResolvedValue({
    retention: {
      event_days: 400,
      evidence_days: 90,
      incident_days: 1095,
      is_default: false,
    },
    plan_cap_days: 0,
    limits: {},
    not_swept: [],
    classes: [
      {
        key: "events",
        label: "Events",
        description: "",
        field: "event_days",
        set_days: 400,
        default_days: 400,
        effective_days: 400,
        plan_cap_days: 0,
        min_days: 30,
        max_days: 3650,
        note: "",
      },
    ],
  });
  m.legalHold.mockResolvedValue(null);
  m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
  m.notice.mockResolvedValue({
    published: true,
    contact_email: "dpo@acme.in",
    extra_text: "Hello",
    url: "https://x/notice/acme",
    slug: "acme",
  });
  m.devices.mockResolvedValue([
    { ID: "dev-1", Hostname: "ACME-BLR-005", OS: "windows" },
    { ID: "dev-2", Hostname: "ACME-MUM-001", OS: "windows" },
  ]);
  x.extras.mockResolvedValue({
    sweep: {
      interval_hours: 6,
      runs_at_start: true,
      last_run_at: new Date().toISOString(),
      next_run_at: next,
    },
    recordings: { available: false, enabled: false, retention_days: 30 },
    data_requests_90d: 3,
    notice: {
      version: 2,
      published_at: "2026-10-12T10:00:00Z",
      published_by_email: "samiran@acme.in",
    },
  });
  x.deletionLog.mockResolvedValue({
    runs: [
      {
        ran_at: "2026-11-28T02:00:00Z",
        events: 12,
        evidence: 3,
        incidents: 0,
        archived_events: 0,
        employee_reports: 0,
        capped: [],
        held: "",
      },
    ],
    last_run_at: "2026-11-28T08:00:00Z",
  });
  x.dsarRequests.mockResolvedValue({
    total: 2,
    days: 90,
    requests: [
      {
        id: "r1",
        kind: "export",
        subject: "vikram.p@acme.in",
        subject_erased: false,
        requested_at: "2026-11-02T10:00:00Z",
        requested_by_email: "samiran@acme.in",
        outcome: "exported",
        row_count: 88,
      },
      {
        id: "r2",
        kind: "erase",
        subject_erased: true,
        requested_at: "2026-10-14T10:00:00Z",
        requested_by_email: "samiran@acme.in",
        outcome: "erased",
        row_count: 40,
      },
      {
        id: "r3",
        kind: "erase",
        subject_erased: true,
        requested_at: "2026-10-15T10:00:00Z",
        requested_by_email: "samiran@acme.in",
        outcome: "withheld",
        row_count: 1,
      },
    ],
  });
  x.noticeVersions.mockResolvedValue([
    {
      version: 2,
      published_at: "2026-10-12T10:00:00Z",
      published_by_email: "samiran@acme.in",
      contact_email: "dpo@acme.in",
      extra_text: "Hello",
    },
    {
      version: 1,
      published_at: "2026-09-01T10:00:00Z",
      published_by_email: "samiran@acme.in",
      contact_email: "",
      extra_text: "",
    },
  ]);
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function renderPage(role: string) {
  return render(
    <MemoryRouter>
      <RetentionSettings
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        session={
          {
            user_id: "u",
            tenant_id: "t",
            email: `${role}@acme.in`,
            role,
          } as any
        }
        onUnauthenticated={() => {}}
      />
    </MemoryRouter>,
  );
}

describe("retention extras", () => {
  it("fills the band and the recordings row from the server", async () => {
    renderPage("owner");
    await screen.findByRole("list", { name: "Retention by kind of data" });
    await waitFor(() =>
      expect(
        within(screen.getByRole("group", { name: "Page summary" })).getByText(
          "data requests · 90 days",
        ),
      ).toBeTruthy(),
    );
    const band = screen.getByRole("group", { name: "Page summary" });
    expect(within(band).getByText(/^next deletion run · /)).toBeTruthy();
    const row = await screen.findByTestId("retention-recordings");
    expect(within(row).getByText("Not recorded")).toBeTruthy();
    expect(screen.getByText(/the next run is due/)).toBeTruthy();
    expect(await screen.findByTestId("notice-version")).toBeTruthy();
    expect(screen.getByTestId("notice-version").textContent).toMatch(
      /v2 · published/,
    );
  });

  it("opens the deletion log with counts, never content", async () => {
    renderPage("admin");
    fireEvent.click(
      await screen.findByRole("button", { name: "Deletion log" }),
    );
    const sheet = await screen.findByRole("dialog");
    expect(
      await within(sheet).findByText("12 events · 3 evidence copies"),
    ).toBeTruthy();
    expect(
      within(sheet)
        .getByRole("link", { name: "audit log" })
        .getAttribute("href"),
    ).toBe("/audit?action=retention.swept");
  });

  it("lists data requests, an erased person unnamed, for an admin only", async () => {
    renderPage("admin");
    const log = await screen.findByRole("region", {
      name: "Requests in the last 90 days",
    });
    expect(await within(log).findByText("vikram.p@acme.in")).toBeTruthy();
    expect(within(log).getByText("Erased person")).toBeTruthy();
    expect(within(log).getByText("Erased 40 rows")).toBeTruthy();
    // D7: a withheld erasure is not listed as having erased anyone.
    expect(within(log).getByText("Kept · legal hold (1 row)")).toBeTruthy();
    expect(within(log).getAllByText("Erased person")).toHaveLength(1);
    expect(within(log).getByText("Not named · erased earlier")).toBeTruthy();
    cleanup();
    renderPage("auditor");
    await screen.findByRole("list", { name: "Retention by kind of data" });
    expect(
      screen.queryByRole("region", { name: "Requests in the last 90 days" }),
    ).toBeNull();
    expect(x.dsarRequests).toHaveBeenCalledTimes(1);
  });

  it("places a scoped hold naming people and devices", async () => {
    const scoped = {
      held_at: "2026-11-28T10:00:00Z",
      held_by_email: "owner@acme.in",
      reason: "docket 9",
      scope: "scoped",
      people: ["sanjay.b@acme.in"],
      device_ids: ["dev-1"],
    };
    m.legalHold.mockResolvedValueOnce(null).mockResolvedValue(scoped);
    x.setLegalHold.mockResolvedValue(scoped);
    renderPage("owner");
    const card = within(
      await screen.findByRole("region", { name: "Legal hold" }),
    );
    fireEvent.click(await card.findByRole("button", { name: "Place hold…" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText("Reason for the hold"), {
      target: { value: "docket 9" },
    });
    fireEvent.click(
      within(dialog).getByLabelText("Only named people and devices"),
    );
    const submit = within(dialog).getByRole("button", {
      name: "Place hold",
    }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    fireEvent.change(
      within(dialog).getByLabelText("People (email addresses)"),
      {
        target: { value: "Sanjay.B@acme.in" },
      },
    );
    fireEvent.click(await within(dialog).findByLabelText(/ACME-BLR-005/));
    expect(submit.disabled).toBe(false);
    await act(async () => {
      fireEvent.click(submit);
    });
    expect(x.setLegalHold).toHaveBeenCalledWith("docket 9", {
      scope: "scoped",
      people: ["sanjay.b@acme.in"],
      device_ids: ["dev-1"],
    });
    expect(m.setLegalHold).not.toHaveBeenCalled();
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect((await card.findByTestId("legal-hold-scope")).textContent).toMatch(
      /1 person and 1 device/,
    );
    expect(
      await card.findByRole("link", { name: "ACME-BLR-005" }),
    ).toBeTruthy();
    expect(
      await screen.findByText(/A legal hold is on for 1 person and 1 device/),
    ).toBeTruthy();
  });
});
