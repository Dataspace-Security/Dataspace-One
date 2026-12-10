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
 * Discovery remediation (PRD 39): the preview comes first and the run names
 * the count it showed; delete says it waits for a second person; undo asks
 * why; the page passes the WCAG checks.
 */

vi.mock("../lib/dlpFollowUp", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/dlpFollowUp")>(
      "../lib/dlpFollowUp",
    );
  return {
    ...actual,
    remediationApi: {
      preview: vi.fn(),
      run: vi.fn(),
      actions: vi.fn(),
      undo: vi.fn(),
      exposure: vi.fn(),
      settings: vi.fn(),
      putSettings: vi.fn(),
      finding: vi.fn(),
    },
  };
});

import { remediationApi } from "../lib/dlpFollowUp";
import { checkA11y, formatIssues } from "../lib/a11y";
import { Remediation } from "./Remediation";

const m = remediationApi as unknown as Record<string, ReturnType<typeof vi.fn>>;

const preview = {
  action: "encrypt",
  matched: 3,
  eligible: 2,
  max_targets: 500,
  over_limit: false,
  sample_paths: ["C:\\Users\\priya\\a.xlsx", "C:\\Users\\priya\\b.xlsx"],
  devices: [
    { device_id: "d1", hostname: "alpha-laptop", os: "windows", files: 2 },
  ],
  skipped: [{ reason: "already has an action waiting", files: 1 }],
  needs_approval: false,
};

const moved = {
  id: "a1",
  device_id: "d1",
  hostname: "alpha-laptop",
  path: "C:\\Users\\priya\\salaries.xlsx",
  label: "RESTRICTED",
  action: "move",
  status: "done",
  result_path: "C:\\ProgramData\\DSS One\\Secure\\salaries.xlsx",
  reason: "salaries belong in the secure share",
  created_at: "2026-12-09T10:00:00Z",
  undo_until: "2026-12-23T10:00:00Z",
  undoable: true,
};

beforeEach(() => {
  m.preview!.mockResolvedValue(preview);
  m.run!.mockResolvedValue({ status: "dispatched", batch_id: "b1" });
  m.actions!.mockResolvedValue({ actions: [moved] });
  m.undo!.mockResolvedValue({
    ...moved,
    status: "undo_queued",
    undoable: false,
  });
  m.exposure!.mockResolvedValue({
    labels: [
      { label: "RESTRICTED", before: 3, remediated: 1, kept: 0, exposed: 2 },
    ],
    before: 3,
    exposed: 2,
  });
  m.settings!.mockResolvedValue({
    move_dest_windows: "C:\\ProgramData\\DSS One\\Secure",
    move_dest_macos: "/Library/Application Support/DSS One/Secure",
    move_dest_linux: "/var/lib/dssone/secure",
    undo_days: 14,
    owner_deadline_days: 7,
    max_bulk_targets: 500,
  });
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

async function renderPage(isAdmin = true) {
  let view!: ReturnType<typeof render>;
  await act(async () => {
    view = render(
      <MemoryRouter initialEntries={["/remediation"]}>
        <div lang="en">
          <Remediation isAdmin={isAdmin} />
        </div>
      </MemoryRouter>,
    );
  });
  return view;
}

describe("Remediation", () => {
  it("previews, then runs on exactly the previewed count", async () => {
    await renderPage();
    fireEvent.change(screen.getByLabelText("Only files labelled"), {
      target: { value: "RESTRICTED" },
    });
    await act(async () => {
      fireEvent.click(
        screen.getByRole("button", { name: "Preview (changes nothing)" }),
      );
    });
    expect(m.preview).toHaveBeenCalledWith(
      "encrypt",
      expect.objectContaining({ label: "RESTRICTED" }),
      undefined,
    );
    expect(screen.getByTestId("remediation-preview").textContent).toContain(
      "2 files on 1 device",
    );
    expect(screen.getByText("C:\\Users\\priya\\a.xlsx")).toBeTruthy();
    expect(m.run).not.toHaveBeenCalled();

    const run = screen.getByRole("button", {
      name: "Run on 2 files",
    }) as HTMLButtonElement;
    expect(run.disabled).toBe(true); // a reason is required
    fireEvent.change(
      screen.getByLabelText("Reason (written to the audit log)"),
      {
        target: { value: "restricted exports must be encrypted" },
      },
    );
    await act(async () => {
      fireEvent.click(run);
    });
    expect(m.run).toHaveBeenCalledWith(
      "encrypt",
      expect.objectContaining({ label: "RESTRICTED" }),
      "restricted exports must be encrypted",
      2,
      undefined,
    );
  });

  it("says a delete waits for a second person", async () => {
    m.preview!.mockResolvedValue({
      ...preview,
      action: "delete",
      needs_approval: true,
    });
    await renderPage();
    fireEvent.change(screen.getByLabelText("Action"), {
      target: { value: "delete" },
    });
    await act(async () => {
      fireEvent.click(
        screen.getByRole("button", { name: "Preview (changes nothing)" }),
      );
    });
    expect(screen.getByText(/Deleting needs a second person/)).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Ask to delete 2" }),
    ).toBeTruthy();
  });

  it("undoes a move with a reason, inside the window", async () => {
    await renderPage();
    fireEvent.click(screen.getByRole("button", { name: /^Undo \(until/ }));
    fireEvent.change(screen.getByLabelText("Why put it back?"), {
      target: { value: "the owner needs it back" },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Undo" }));
    });
    expect(m.undo).toHaveBeenCalledWith("a1", "the owner needs it back");
  });

  it("shows readers the history and exposure but no controls", async () => {
    await renderPage(false);
    expect(screen.queryByRole("button", { name: /Preview/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Undo/ })).toBeNull();
    expect(screen.getByRole("rowheader", { name: "RESTRICTED" })).toBeTruthy();
  });

  it("meets the WCAG checks with a preview open", async () => {
    const { container } = await renderPage();
    await act(async () => {
      fireEvent.click(
        screen.getByRole("button", { name: "Preview (changes nothing)" }),
      );
    });
    const issues = checkA11y(container.firstElementChild!);
    expect(issues, formatIssues(issues)).toEqual([]);
  });
});

describe("Remediation of a cloud connector's finding", () => {
  it("offers the connector's actions, and says when it is monitor-only", async () => {
    m.finding!.mockResolvedValue({
      source: "connector",
      actions: [],
      connector: {
        id: "c1",
        name: "Microsoft 365",
        kind: "m365",
        remediate: false,
      },
      available_actions: [],
      connector_actions: [
        {
          id: "x1",
          action: "notify_owner",
          status: "unsupported",
          detail: "no mail relay is configured",
          path: "/drive/payroll.csv",
          created_at: "2026-12-09T10:00:00Z",
        },
      ],
    });
    await act(async () => {
      render(
        <MemoryRouter initialEntries={["/remediation?finding=f1"]}>
          <Remediation isAdmin />
        </MemoryRouter>,
      );
    });
    expect(m.finding).toHaveBeenCalledWith("f1");
    expect(screen.getByText(/Microsoft 365 is monitor-only/)).toBeTruthy();
    expect(screen.queryByRole("option", { name: "Encrypt in place" })).toBe(
      null,
    );
    expect(screen.getByText(/no mail relay is configured/)).toBeTruthy();
  });

  it("lists only the connector's actions when remediation is on", async () => {
    m.finding!.mockResolvedValue({
      source: "connector",
      actions: [],
      connector: {
        id: "c1",
        name: "Microsoft 365",
        kind: "m365",
        remediate: true,
      },
      available_actions: ["remove_public_link", "notify_owner"],
      connector_actions: [],
    });
    await act(async () => {
      render(
        <MemoryRouter initialEntries={["/remediation?finding=f1"]}>
          <Remediation isAdmin />
        </MemoryRouter>,
      );
    });
    fireEvent.keyDown(screen.getByLabelText("Action"), { key: "ArrowDown" });
    const options = screen
      .getAllByRole("option")
      .map((o) => o.textContent ?? "");
    expect(options).toEqual(["Remove the public link", "Ask the owner"]);
  });
});
