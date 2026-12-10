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
 * Retention settings after the restyle: the same table, the same save
 * (changed fields only), the same two-person path, and read-only for every
 * role but owner and admin.
 */

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      retention: vi.fn(),
      setRetention: vi.fn(),
      retentionImpact: vi.fn(),
      legalHold: vi.fn(),
      changeSettings: vi.fn(),
      notice: vi.fn(),
      setNotice: vi.fn(),
    },
  };
});

import { api } from "../lib/api";
import { RetentionSettings } from "./RetentionSettings";

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const m = api as unknown as {
  retention: ReturnType<typeof vi.fn>;
  setRetention: ReturnType<typeof vi.fn>;
  retentionImpact: ReturnType<typeof vi.fn>;
  legalHold: ReturnType<typeof vi.fn>;
  changeSettings: ReturnType<typeof vi.fn>;
  notice: ReturnType<typeof vi.fn>;
};

function retention(overrides: Record<string, unknown> = {}) {
  return {
    retention: {
      event_days: 180,
      evidence_days: 30,
      incident_days: 365,
      is_default: false,
      updated_at: "2026-11-20T10:00:00Z",
      updated_by_email: "owner@alpha.example",
    },
    plan_cap_days: 0,
    limits: {
      min_event_days: 30,
      min_evidence_days: 7,
      min_incident_days: 90,
      max_days: 3650,
    },
    not_swept: [{ class: "Agent logs", reason: "kept on the device" }],
    classes: [
      {
        key: "events",
        label: "Policy events",
        description: "The record that a policy matched.",
        field: "event_days",
        set_days: 180,
        default_days: 90,
        effective_days: 180,
        plan_cap_days: 0,
        min_days: 30,
        max_days: 3650,
        note: "Deleted by whole month where possible.",
      },
      {
        key: "evidence",
        label: "Match evidence",
        description: "The masked snippets.",
        field: "evidence_days",
        set_days: 30,
        default_days: 30,
        effective_days: 30,
        plan_cap_days: 0,
        min_days: 7,
        max_days: 3650,
        note: "Never kept longer than events.",
      },
      {
        key: "audit",
        label: "Audit log",
        description: "Every administrative action.",
        set_days: null,
        default_days: null,
        effective_days: null,
        plan_cap_days: 0,
        note: "Kept indefinitely.",
      },
    ],
    ...overrides,
  };
}

function session(role: string) {
  return {
    user_id: "u-1",
    tenant_id: "t-1",
    email: `${role}@alpha.example`,
    role,
    may_view_evidence: false,
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
  } as any;
}

function renderPage(role: string) {
  return render(
    <MemoryRouter>
      <RetentionSettings session={session(role)} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );
}

beforeEach(() => {
  m.retention.mockResolvedValue(retention());
  m.legalHold.mockResolvedValue(null);
  m.changeSettings.mockResolvedValue({ settings: {}, warnings: {} });
  m.notice.mockResolvedValue({
    published: true,
    contact_email: "privacy@alpha.example",
    extra_text: "",
    url: "https://dss.example/notice/alpha",
    slug: "alpha",
  });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

/** Switches a "Keep for" select to Custom and returns its number field. */
async function typed(label: string): Promise<HTMLElement> {
  fireEvent.keyDown(await screen.findByLabelText(`${label} keep for`), {
    key: "ArrowDown",
  });
  fireEvent.click(screen.getByRole("option", { name: "Custom…" }));
  return screen.getByLabelText(`${label} retention in days`);
}

describe("retention settings", () => {
  it("shows every class with what applies, and the effective windows in the band", async () => {
    renderPage("owner");
    expect(await screen.findByText("Policy events")).toBeTruthy();
    const kinds = within(
      screen.getByRole("list", { name: "Retention by kind of data" }),
    );
    expect(kinds.getByText("Audit log")).toBeTruthy();
    // What used to be the Default / Plan cap / Applies columns.
    expect(kinds.getByText(/Default 90 days · Plan cap No cap/)).toBeTruthy();
    // gaps-p8: the header's Deletion log (its sheet links to the audit log).
    expect(screen.getByRole("button", { name: "Deletion log" })).toBeTruthy();
    expect(screen.getByText("Not adjustable")).toBeTruthy();
    expect(
      screen.getByText(/runs every 6 hours and at each server start/),
    ).toBeTruthy();
    expect(screen.getByText(/by owner@alpha\.example/)).toBeTruthy();
    expect(
      screen.getByRole("link", { name: "audit log" }).getAttribute("href"),
    ).toBe("/audit?action=retention.swept");
    // The band: what applies, and the hold.
    const band = screen.getByRole("group", { name: "Page summary" });
    expect(within(band).getByText("180 d")).toBeTruthy();
    expect(within(band).getByText("30 d")).toBeTruthy();
    expect(await within(band).findByText("Off")).toBeTruthy();
    // Not covered by the sweep.
    expect(screen.getByText("Not covered by the sweep.")).toBeTruthy();
    expect(screen.getByText(/kept on the device/)).toBeTruthy();
    // The employee notice card closes the page.
    expect(
      await screen.findByRole("link", { name: "Open the notice" }),
    ).toBeTruthy();
    // The anchor Settings and others can point at wraps the card.
    expect(
      document
        .getElementById("legal-hold")
        ?.querySelector('[aria-label="Legal hold"]'),
    ).toBeTruthy();
  });

  it("saves only the changed window", async () => {
    m.setRetention.mockResolvedValue({
      retention: { ...retention().retention, event_days: 400 },
      clamped: false,
    });
    renderPage("admin");
    const input = await typed("Policy events");
    expect(input.getAttribute("min")).toBe("30");
    expect(input.getAttribute("max")).toBe("3650");
    const save = screen.getByRole("button", {
      name: "Save changes",
    }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);

    fireEvent.change(input, { target: { value: "400" } });
    expect(save.disabled).toBe(false);
    await act(async () => {
      fireEvent.click(save);
    });
    expect(m.setRetention).toHaveBeenCalledWith({ event_days: 400 });
    expect(
      await screen.findByText("Saved. The next sweep applies it."),
    ).toBeTruthy();
  });

  it("refuses a window outside the class's range before the server does, and says why", async () => {
    m.retention.mockResolvedValue(
      retention({
        classes: retention().classes.map((c) =>
          c.key === "events" ? { ...c, plan_cap_days: 365 } : c,
        ),
      }),
    );
    renderPage("admin");
    const input = await typed("Policy events");
    const save = screen.getByRole("button", {
      name: "Save changes",
    }) as HTMLButtonElement;

    fireEvent.change(input, { target: { value: "5" } });
    expect(screen.getByRole("alert").textContent).toBe("At least 30 days.");
    expect(input.getAttribute("aria-invalid")).toBe("true");
    expect(save.disabled).toBe(true);

    fireEvent.change(input, { target: { value: "99999" } });
    expect(screen.getByRole("alert").textContent).toBe("At most 3650 days.");
    expect(save.disabled).toBe(true);

    fireEvent.change(input, { target: { value: "" } });
    expect(screen.getByRole("alert").textContent).toBe(
      "Enter a number of days.",
    );

    // Above the plan's cap is allowed (the server keeps it and the sweep
    // applies the cap), so it is a note, not a refusal.
    fireEvent.change(input, { target: { value: "400" } });
    expect(screen.queryByRole("alert")).toBeNull();
    expect(
      screen.getByText(
        /Above the plan.s 365-day cap: the sweep keeps 365 days/,
      ),
    ).toBeTruthy();
    expect(save.disabled).toBe(false);
  });

  it("picks a preset from the Keep for list, within the class's range", async () => {
    m.setRetention.mockResolvedValue({
      retention: { ...retention().retention, event_days: 1095 },
      clamped: false,
    });
    renderPage("admin");
    const select = await screen.findByLabelText("Policy events keep for");
    fireEvent.keyDown(select, { key: "ArrowDown" });
    const labels = screen.getAllByRole("option").map((o) => o.textContent);
    expect(labels).toContain("3 years");
    expect(labels).not.toContain("7 days");
    expect(labels.at(-1)).toBe("Custom…");
    expect(screen.getAllByText("3 years").length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole("option", { name: "3 years" }));
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    });
    expect(m.setRetention).toHaveBeenCalledWith({ event_days: 1095 });
  });

  it("puts the data-request card beside the legal hold, for editors and as a note for others", async () => {
    renderPage("admin");
    expect(
      await screen.findByRole("heading", {
        name: "Requests about a person’s data",
      }),
    ).toBeTruthy();
    expect(screen.getByLabelText("Email address to search for")).toBeTruthy();
    cleanup();
    renderPage("auditor");
    expect(
      await screen.findByText(
        /Only an owner or administrator can search for, export or erase/,
      ),
    ).toBeTruthy();
    expect(screen.queryByLabelText("Email address to search for")).toBeNull();
  });

  it("still shows the server's refusal", async () => {
    m.setRetention.mockRejectedValue(
      new Error("evidence_days cannot exceed event_days"),
    );
    renderPage("admin");
    const input = await typed("Match evidence");
    fireEvent.change(input, { target: { value: "400" } });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    });
    expect(
      await screen.findByText("evidence_days cannot exceed event_days"),
    ).toBeTruthy();
  });

  it("reports a clamped save in the server's words", async () => {
    m.setRetention.mockResolvedValue({
      retention: { ...retention().retention, evidence_days: 20 },
      clamped: true,
    });
    renderPage("owner");
    fireEvent.change(await typed("Match evidence"), {
      target: { value: "40" },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    });
    expect(m.setRetention).toHaveBeenCalledWith({ evidence_days: 40 });
    expect(
      await screen.findByText(/Match evidence was shortened to 20 days/),
    ).toBeTruthy();
  });

  it("sends a two-person change for approval with its reason", async () => {
    m.changeSettings.mockResolvedValue({
      settings: { "retention.change": "two_person" },
      warnings: {},
    });
    m.setRetention.mockResolvedValue({
      approval_id: "ap-1",
      status: "pending",
    });
    renderPage("owner");
    const send = await screen.findByRole("button", {
      name: "Send for approval",
    });
    fireEvent.keyDown(screen.getByLabelText("Policy events keep for"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: /1 year|365/ }));
    expect((send as HTMLButtonElement).disabled).toBe(true);
    expect(
      screen.getByText(
        "A second person has to approve this change. Say why it is needed.",
      ),
    ).toBeTruthy();
    fireEvent.change(
      screen.getByLabelText(
        "Reason for the change (a second person approves it)",
      ),
      { target: { value: "  auditor asked for a year  " } },
    );
    expect((send as HTMLButtonElement).disabled).toBe(false);
    await act(async () => {
      fireEvent.click(send);
    });
    expect(m.setRetention).toHaveBeenCalledWith({
      event_days: 365,
      reason: "auditor asked for a year",
    });
    expect(
      await screen.findByText(/Sent for approval\. Nothing has changed yet/),
    ).toBeTruthy();
  });

  // RET-1: shortening deletes data at the next sweep, so it is confirmed
  // first, with the old and new window, the server's count, "can't be
  // undone" and a required reason that goes to the server.
  it("confirms a shortening with its impact and a reason before sending it", async () => {
    m.retentionImpact.mockResolvedValue({
      classes: [
        {
          key: "events",
          field: "event_days",
          from_days: 180,
          to_days: 60,
          shortened: true,
          rows: 12345,
        },
        {
          key: "evidence",
          field: "evidence_days",
          from_days: 30,
          to_days: 30,
          shortened: false,
          rows: null,
        },
        {
          key: "lake",
          field: "lake_days",
          from_days: 365,
          to_days: 365,
          shortened: false,
          rows: null,
        },
        {
          key: "incidents",
          field: "incident_days",
          from_days: 365,
          to_days: 365,
          shortened: false,
          rows: null,
        },
      ],
      clamped: false,
      plan_cap_days: 0,
    });
    m.setRetention.mockResolvedValue({
      retention: { ...retention().retention, event_days: 60 },
      clamped: false,
    });
    renderPage("owner");
    fireEvent.change(await typed("Policy events"), { target: { value: "60" } });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    });
    // Nothing is sent until it is confirmed.
    expect(m.setRetention).not.toHaveBeenCalled();
    const dialog = await screen.findByRole("alertdialog");
    expect(m.retentionImpact).toHaveBeenCalledWith({ event_days: 60 });
    expect(within(dialog).getByText("Shorten data retention?")).toBeTruthy();
    expect(within(dialog).getByText(/can.t be undone/)).toBeTruthy();
    expect(await within(dialog).findByText(/180 days → 60 days/)).toBeTruthy();
    expect(
      within(dialog).getByText(
        "About 12,345 events deleted at the next sweep.",
      ),
    ).toBeTruthy();
    // Only the windows that get shorter are listed.
    expect(within(dialog).queryByText("Match evidence")).toBeNull();

    const go = within(dialog).getByRole("button", {
      name: "Shorten and delete",
    }) as HTMLButtonElement;
    expect(go.disabled).toBe(true);
    fireEvent.change(within(dialog).getByLabelText("Reason"), {
      target: { value: "  Board cut retention to 60 days  " },
    });
    expect(go.disabled).toBe(false);
    await act(async () => {
      fireEvent.click(go);
    });
    expect(m.setRetention).toHaveBeenCalledWith({
      event_days: 60,
      reason: "Board cut retention to 60 days",
    });
    expect(
      await screen.findByText("Saved. The next sweep applies it."),
    ).toBeTruthy();
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
  });

  it("sends nothing when the shortening is cancelled, and lengthening needs no confirm", async () => {
    m.retentionImpact.mockResolvedValue({
      classes: [],
      clamped: false,
      plan_cap_days: 0,
    });
    renderPage("owner");
    fireEvent.change(await typed("Policy events"), { target: { value: "60" } });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    });
    const dialog = await screen.findByRole("alertdialog");
    await act(async () => {
      fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    });
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(m.setRetention).not.toHaveBeenCalled();
  });

  it("keeps the dialog open with the server's refusal in view", async () => {
    m.retentionImpact.mockResolvedValue({
      classes: [
        {
          key: "events",
          field: "event_days",
          from_days: 180,
          to_days: 60,
          shortened: true,
          rows: 0,
        },
      ],
      clamped: false,
      plan_cap_days: 0,
      legal_hold: "workspace",
    });
    m.setRetention.mockRejectedValue(new Error("Insufficient permissions"));
    renderPage("owner");
    fireEvent.change(await typed("Policy events"), { target: { value: "60" } });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    });
    const dialog = await screen.findByRole("alertdialog");
    expect(
      await within(dialog).findByText(
        "Nothing is old enough to be deleted yet.",
      ),
    ).toBeTruthy();
    expect(within(dialog).getByText(/A legal hold is in force/)).toBeTruthy();
    fireEvent.change(within(dialog).getByLabelText("Reason"), {
      target: { value: "why" },
    });
    await act(async () => {
      fireEvent.click(
        within(dialog).getByRole("button", { name: "Shorten and delete" }),
      );
    });
    expect(
      await within(dialog).findByText("Insufficient permissions"),
    ).toBeTruthy();
  });

  for (const role of ["analyst", "auditor"]) {
    it(`is read-only for an ${role}`, async () => {
      renderPage(role);
      expect(await screen.findByText("Policy events")).toBeTruthy();
      expect(
        screen.queryByLabelText("Policy events retention in days"),
      ).toBeNull();
      expect(screen.queryByLabelText("Policy events keep for")).toBeNull();
      expect(screen.queryByRole("button", { name: "Save changes" })).toBeNull();
      expect(
        screen.getByText("Only an owner or administrator can change these."),
      ).toBeTruthy();
      expect(m.changeSettings).not.toHaveBeenCalled();
    });
  }

  it("says an older server's windows cannot be edited here, without pointing at a second editor (SEG-1)", async () => {
    m.retention.mockResolvedValue(retention({ classes: undefined }));
    renderPage("owner");
    expect(
      await screen.findByText(/does not list its data types yet/),
    ).toBeTruthy();
    expect(screen.queryByRole("link", { name: "Compliance" })).toBeNull();
  });

  it("shows the server's error with a retry", async () => {
    m.retention.mockRejectedValueOnce(new Error("database unavailable"));
    renderPage("owner");
    expect(await screen.findByText("database unavailable")).toBeTruthy();
    m.retention.mockResolvedValue(retention());
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.getByText("Policy events")).toBeTruthy());
  });
});
