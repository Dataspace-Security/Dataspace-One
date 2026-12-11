// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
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
      approvals: vi.fn(),
      decidedApprovals: vi.fn(),
      decideApproval: vi.fn(),
      devices: vi.fn(() =>
        Promise.resolve([{ ID: "d-1", Hostname: "LAPTOP-7" }]),
      ),
    },
  };
});

vi.mock("../lib/exceptions", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/exceptions")>(
      "../lib/exceptions",
    );
  return {
    ...actual,
    exceptionsApi: {
      ...actual.exceptionsApi,
      active: vi.fn(),
      revoke: vi.fn(),
    },
  };
});

vi.mock("../lib/api-p3", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p3")>("../lib/api-p3");
  return {
    ...actual,
    requestsApi: {
      settings: vi.fn(() =>
        Promise.resolve({
          expiry_hours: 48,
          decider_roles: ["owner", "admin", "analyst"],
          allowed_roles: ["owner", "admin", "analyst"],
          can_decide: true,
        }),
      ),
      saveSettings: vi.fn(),
      approveOnce: vi.fn(() =>
        Promise.resolve({ id: "a-1", status: "approved" }),
      ),
    },
  };
});

import { api, type ApprovalRequest } from "../lib/api";
import { requestsApi } from "../lib/api-p3";
import { exceptionsApi } from "../lib/exceptions";
import { fireEvent } from "@testing-library/react";
import { rungOf } from "../lib/modeLadder";
import { Approvals, decidedSummary, decisionImpact } from "./Approvals";

const session = {
  user_id: "u-1",
  tenant_id: "t-1",
  email: "admin@alpha.example",
  role: "admin",
  may_view_evidence: false,
};

const exceptionRequest: ApprovalRequest = {
  id: "a-1",
  device_id: "d-1",
  dedupe_key: "exception:abc",
  channel: "browser_upload",
  actor_user: "priya",
  message: "customers.csv to drive.google.com — Exception to “No PII to Drive”",
  requested_at: "2026-11-20T09:00:00Z",
  status: "pending",
  kind: "exception",
  reason: "Sending the reconciliation to the auditor",
  duration: "1d",
  policy_id: "p-1",
  policy_name: "No PII to Drive",
  destination: "drive.google.com",
};

const approvalRequest: ApprovalRequest = {
  id: "a-2",
  device_id: "d-1",
  dedupe_key: "hash",
  channel: "ai_prompt",
  message: "sent to chatgpt.com — needs approval",
  requested_at: "2026-11-20T09:05:00Z",
  status: "pending",
};

beforeEach(() => {
  vi.mocked(api.approvals).mockResolvedValue([
    exceptionRequest,
    approvalRequest,
  ]);
  vi.mocked(api.decidedApprovals).mockResolvedValue([]);
  vi.mocked(exceptionsApi.active).mockResolvedValue([
    {
      id: "g-1",
      device_id: "d-1",
      hostname: "LAPTOP-7",
      policy_id: "p-1",
      policy_name: "No PII to Drive",
      source: "request",
      actor_user: "priya",
      destination: "drive.google.com",
      duration: "1d",
      starts_at: "2026-11-24T09:00:00Z",
      expires_at: new Date(Date.now() + 5 * 3600_000).toISOString(),
      created_by_email: "admin@alpha.example",
    },
  ]);
  vi.mocked(api.decideApproval).mockResolvedValue({
    id: "a-1",
    status: "approved",
  });
  vi.mocked(exceptionsApi.revoke).mockResolvedValue({} as never);
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  // Opening a sheet writes ?id= into the address; the next test starts clean.
  window.history.replaceState(null, "", "/");
});

async function openSheetFor(text: string | RegExp) {
  const cell = (await screen.findAllByText(text))[0]!;
  fireEvent.click(cell.closest("tr")!.querySelector("td")!);
  return screen.findByRole("dialog");
}

/** Presses the decision in the confirm dialog every Approve and Deny opens. */
async function confirmDecision(verb: string) {
  const dialogs = await screen.findAllByRole("dialog");
  const dialog = dialogs.find((d) => d.querySelector("#rq-confirm-note"));
  if (!dialog) throw new Error("no decision confirm dialog");
  fireEvent.click(within(dialog).getByRole("button", { name: verb }));
}

describe("Exception requests", () => {
  it("shows an exception request's policy, time box and reason beside an approval", async () => {
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );

    await waitFor(() =>
      expect(screen.getByTestId("exception-detail")).toBeTruthy(),
    );
    const detail = screen.getByTestId("exception-detail");
    expect(detail.textContent).toContain("Policy: No PII to Drive");
    expect(detail.textContent).toContain("For 1 day");
    expect(detail.textContent).toContain(
      "Reason: Sending the reconciliation to the auditor",
    );
    // One detail block: the approve verdict's request has none.
    expect(screen.getAllByTestId("exception-detail")).toHaveLength(1);
    expect(screen.getAllByText("Exception").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Approval").length).toBeGreaterThan(0);
  });

  it("says what approving does", async () => {
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    await waitFor(() =>
      expect(screen.getByTestId("exception-scope")).toBeTruthy(),
    );
    expect(screen.getByTestId("exception-scope").textContent).toContain(
      "lifts that policy for that person on their device",
    );
  });

  it("grants a shorter time box from the sheet, kept to the destination by default", async () => {
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    const sheet = await openSheetFor(/customers\.csv/);
    const select = within(sheet).getByLabelText("Grant for");
    // As long as asked or shorter: a day was asked, so no week.
    expect(select.textContent).toBe("1 day");
    fireEvent.keyDown(select, { key: "ArrowDown" });
    expect(screen.getAllByRole("option").map((o) => o.textContent)).toEqual([
      "1 hour",
      "1 day",
    ]);
    fireEvent.click(screen.getByRole("option", { name: "1 hour" }));
    expect(within(sheet).getByText(/Only to drive.google.com/)).toBeTruthy();
    fireEvent.click(
      within(sheet).getByRole("button", { name: "Approve for 1 hour" }),
    );
    await confirmDecision("Approve for 1 hour");
    await waitFor(() =>
      expect(api.decideApproval).toHaveBeenCalledWith("a-1", true, undefined, {
        duration: "1h",
        narrow: true,
      }),
    );
  });
  it("denies with a note from the sheet", async () => {
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    const sheet = await openSheetFor(/customers\.csv/);
    fireEvent.change(within(sheet).getByLabelText(/^Note to/), {
      target: { value: "use the share" },
    });
    // One word for it, in the row and the sheet alike (requests.html).
    fireEvent.click(within(sheet).getByRole("button", { name: "Deny" }));
    expect(screen.queryByText("Decline")).toBeNull();
    // The confirm carries the note typed in the sheet.
    const dialog = await screen.findByRole("dialog", { name: /^Deny / });
    expect(
      (within(dialog).getByLabelText(/^Note to/) as HTMLTextAreaElement).value,
    ).toBe("use the share");
    await confirmDecision("Deny");
    await waitFor(() =>
      expect(api.decideApproval).toHaveBeenCalledWith(
        "a-1",
        false,
        "use the share",
        undefined,
      ),
    );
  });

  it("decides from the row only after a confirm that says what it does (I-8)", async () => {
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    await screen.findByText(/customers\.csv/);
    const once = document.querySelector(
      '[data-decision="approve-once"]',
    ) as HTMLElement;
    expect(once.textContent).toBe("Approve once");
    expect(once.getAttribute("title")).toBe(
      "Lets priya do this to drive.google.com once, within the next 24 hours, only in the same kind of action they asked about.",
    );
    fireEvent.click(once);
    const dialog = await screen.findByRole("dialog", {
      name: /^Approve once .* from priya\?$/,
    });
    expect(dialog.textContent).toMatch(/can't be taken back once it is used/);
    expect(requestsApi.approveOnce).not.toHaveBeenCalled();
    fireEvent.change(within(dialog).getByLabelText(/^Note to/), {
      target: { value: "ok for today" },
    });
    await confirmDecision("Approve once");
    await waitFor(() =>
      expect(requestsApi.approveOnce).toHaveBeenCalledWith(
        "a-1",
        "ok for today",
        true,
      ),
    );
  });
  it("lists exceptions in force with time left, and revokes after a confirm", async () => {
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    const list = await screen.findByTestId("active-exceptions");
    await waitFor(() =>
      expect(list.textContent).toContain("priya on LAPTOP-7"),
    );
    expect(list.textContent).toMatch(/[45] h left/);
    fireEvent.click(screen.getByText("Revoke"));
    expect(exceptionsApi.revoke).not.toHaveBeenCalled();
    fireEvent.click(screen.getByText("Confirm revoke"));
    await waitFor(() =>
      expect(exceptionsApi.revoke).toHaveBeenCalledWith("g-1"),
    );
  });

  it("lets an auditor read exceptions in force but not revoke them", async () => {
    render(
      <MemoryRouter>
        <Approvals
          session={{ ...session, role: "auditor" }}
          onUnauthenticated={() => {}}
        />
      </MemoryRouter>,
    );
    const list = await screen.findByTestId("active-exceptions");
    await waitFor(() => expect(list.textContent).toContain("No PII to Drive"));
    expect(screen.queryByText("Revoke")).toBeNull();
  });
});

describe("Exception requests parity", () => {
  function decidedRow(i: number): ApprovalRequest {
    return {
      ...exceptionRequest,
      id: `dec-${i}`,
      status: i % 2 ? "denied" : "approved",
      // Well before this week: the history shows it all the same.
      requested_at: "2026-01-10T09:00:00Z",
      decided_at: "2026-01-10T10:00:00Z",
      decided_by_email: "lead@alpha.example",
      message: `decided request number ${i}`,
    };
  }

  it("says a failed queue load failed, with the server's message, not that nothing is waiting", async () => {
    vi.mocked(api.approvals).mockRejectedValue(new Error("queue offline"));
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(await screen.findByText("queue offline")).toBeTruthy();
    expect(screen.queryByText("Nothing is waiting on a decision.")).toBeNull();
  });

  it("says a failed history load failed, with the server's message", async () => {
    vi.mocked(api.decidedApprovals).mockRejectedValue(
      new Error("history offline"),
    );
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(await screen.findByText("history offline")).toBeTruthy();
  });

  it("lists every decided request, old ones included, with its kind and detail", async () => {
    vi.mocked(api.decidedApprovals).mockResolvedValue(
      Array.from({ length: 14 }, (_, i) => decidedRow(i)),
    );
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    await waitFor(() =>
      expect(screen.getAllByTestId("decided-row")).toHaveLength(14),
    );
    const row = screen.getAllByTestId("decided-row")[0]!;
    expect(row.textContent).toContain("Exception");
    expect(row.textContent).toContain("Policy: No PII to Drive");
    expect(screen.getByRole("columnheader", { name: "Kind" })).toBeTruthy();
  });

  it("opens a decided request's sheet from its row", async () => {
    vi.mocked(api.decidedApprovals).mockResolvedValue([decidedRow(0)]);
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    const row = await screen.findByTestId("decided-row");
    fireEvent.click(row.querySelector("td")!);
    expect(
      await screen.findByText(
        /by lead@alpha\.example\. Recorded in the audit log/,
      ),
    ).toBeTruthy();
  });

  it("names the chosen time box and the Only to choice on Approve", async () => {
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    const sheet = await openSheetFor(/customers\.csv/);
    const select = within(sheet).getByLabelText("Grant for");
    const approve = () =>
      within(sheet)
        .getByRole("button", { name: /^Approve for/ })
        .getAttribute("title");
    expect(approve()).toBe(
      "Lets priya send files that match this policy to drive.google.com for 1 day; every upload is still logged.",
    );
    fireEvent.keyDown(select, { key: "ArrowDown" });
    fireEvent.click(screen.getByRole("option", { name: "1 hour" }));
    expect(approve()).toContain("for 1 hour");
    fireEvent.click(within(sheet).getByLabelText(/Only to drive.google.com/));
    expect(approve()).toContain("to any destination");
  });
  it("points 'Which policies allow requests?' at the rungs whose answers offer an exception", async () => {
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    const link = await screen.findByRole("link", {
      name: "Which policies allow requests?",
    });
    // Policies filters on ?mode= by ladder rung. The browser offers an
    // exception on a block, a warning, a redaction and a reason prompt
    // (agent browser exceptions.go): Block, Warn and Justify, where the
    // approve verdict also sits (lib/modeLadder rungOf).
    expect(link.getAttribute("href")).toBe("/policies?mode=block,warn,justify");
    expect(rungOf("justify", "enforce")).toBe("justify");
    expect(rungOf("approve", "enforce")).toBe("justify");
    expect(rungOf("block", "enforce")).toBe("block");
    expect(rungOf("warn", "enforce")).toBe("warn");
  });

  it("labels the pending queue's time column Expires, with the time left once the server sends it", async () => {
    vi.mocked(api.approvals).mockResolvedValue([
      {
        ...exceptionRequest,
        requested_at: new Date(Date.now() - 30 * 3600_000).toISOString(),
        expires_at: new Date(Date.now() + 18.5 * 3600_000).toISOString(),
      } as never,
    ]);
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(
      await screen.findByRole("columnheader", { name: "Expires" }),
    ).toBeTruthy();
    const cell = await screen.findByTestId("expiry");
    expect(cell.textContent).toContain("18 h left");
    expect(
      cell.querySelector('[role="progressbar"]')!.getAttribute("aria-valuenow"),
    ).toBe("62");
  });
  it("takes the median time to decide as the mean of the two middle values for an even count", async () => {
    const decidedAt = Date.now() - 3600_000;
    const decidedIn = (id: string, hours: number): ApprovalRequest => ({
      ...decidedRow(0),
      id,
      decided_at: new Date(decidedAt).toISOString(),
      requested_at: new Date(decidedAt - hours * 3600_000).toISOString(),
    });
    vi.mocked(api.decidedApprovals).mockResolvedValue([
      decidedIn("m-1", 1),
      decidedIn("m-2", 2),
    ]);
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(await screen.findByText("1.5 h")).toBeTruthy();
  });

  it("shows the decider's note in a decided request's sheet history", async () => {
    vi.mocked(api.decidedApprovals).mockResolvedValue([
      { ...decidedRow(1), note: "Use the managed drive instead" },
    ]);
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    const row = await screen.findByTestId("decided-row");
    fireEvent.click(row.querySelector("td")!);
    const line = await screen.findByTestId("sheet-decision");
    expect(line.textContent).toContain("Denied by lead@alpha.example");
    expect(line.textContent).toContain("Use the managed drive instead");
  });

  it("shows a withdrawn request as withdrawn, with the requester's notes, never as denied", async () => {
    vi.mocked(api.decidedApprovals).mockResolvedValue([
      {
        ...decidedRow(1),
        status: "withdrawn",
        decided_by_email: undefined,
        details: [
          {
            id: "d-1",
            body: "The auditor is Deloitte",
            created_at: "2026-11-20T10:00:00Z",
          },
        ],
      },
    ]);
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    const row = await screen.findByTestId("decided-row");
    expect(row.textContent).toContain("Withdrawn");
    expect(row.textContent).toContain("The person who asked");
    expect(row.textContent).not.toContain("Denied");
    fireEvent.click(row.querySelector("td")!);
    expect((await screen.findByTestId("sheet-details")).textContent).toContain(
      "The auditor is Deloitte",
    );
    const line = await screen.findByTestId("sheet-decision");
    expect(line.textContent).toContain("Withdrawn by the person who asked");
  });

  it("counts only approved and denied as decisions; expired and withdrawn apart", async () => {
    vi.mocked(api.decidedApprovals).mockResolvedValue([
      decidedRow(0),
      decidedRow(1),
      { ...decidedRow(2), status: "expired", decided_by_email: undefined },
      { ...decidedRow(3), status: "withdrawn", decided_by_email: undefined },
    ]);
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(
      await screen.findByText("2 decisions in range · 1 expired · 1 withdrawn"),
    ).toBeTruthy();
    expect(decidedSummary([{ status: "expired" }])).toBe(
      "0 decisions in range · 1 expired",
    );
  });

  it("titles the request sheet as a sentence that reads with any message", async () => {
    vi.mocked(api.decidedApprovals).mockResolvedValue([
      {
        ...decidedRow(0),
        actor_user: "sanjay",
        message: "Syncing branch-ledger.xlsx to Dropbox",
      },
    ]);
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    const row = await screen.findByTestId("decided-row");
    fireEvent.click(row.querySelector("td")!);
    expect(
      await screen.findByRole("heading", {
        name: "sanjay asked to go ahead: Syncing branch-ledger.xlsx to Dropbox",
      }),
    ).toBeTruthy();
  });

  it("offers a time box only for an exception, and says what each request asked for", async () => {
    window.history.replaceState(null, "", "/");
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    // The approve-verdict request: let through once, so no "Approve for…".
    const approvalCell = await screen.findByText(
      "sent to chatgpt.com — needs approval",
    );
    fireEvent.click(approvalCell.closest("tr")!.querySelector("td")!);
    const sheet = await screen.findByRole("dialog");
    expect(
      within(sheet).queryByRole("button", { name: /^Approve for/ }),
    ).toBeNull();
    expect(within(sheet).getByRole("button", { name: "Approve" })).toBeTruthy();
    expect(sheet.textContent).toContain("asked for approval to go ahead");
    expect(sheet.textContent).not.toContain("asked for an exception");
  });

  it("says once, for the tab, that it has no decided requests", async () => {
    // An earlier test's open sheet is kept in the page URL; start clean.
    window.history.replaceState(null, "", "/");
    vi.mocked(api.decidedApprovals).mockResolvedValue([decidedRow(0)]);
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    await screen.findByTestId("decided-row");
    fireEvent.click(screen.getByRole("tab", { name: /Denied/ }));
    expect(
      await screen.findAllByText("No denied requests in this range."),
    ).toHaveLength(1);
    expect(screen.queryByText("Nothing has been decided yet.")).toBeNull();
  });
});

describe("Requests: filters, the sheet's decisions and links", () => {
  const renderPage = () =>
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
  const openRow = async (text: string) => {
    const cell = await screen.findByText(text);
    fireEvent.click(cell.closest("tr")!.querySelector("td")!);
    return screen.findByRole("dialog");
  };

  it("says the filters hide the pending requests, keeps the true count, and clears them", async () => {
    window.history.replaceState(null, "", "/");
    renderPage();
    await screen.findByText(/customers\.csv/);
    fireEvent.change(screen.getByLabelText("Filter by person or file"), {
      target: { value: "nobody-matches-this" },
    });
    expect(
      await screen.findByText("No pending requests match these filters."),
    ).toBeTruthy();
    expect(screen.queryByText("Nothing is waiting on a decision.")).toBeNull();
    expect(
      screen.getByText("2 requests are waiting on a decision."),
    ).toBeTruthy();
    expect(screen.getByRole("tab", { name: /Pending/ }).textContent).toContain(
      "0 of 2",
    );
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(await screen.findByText(/customers\.csv/)).toBeTruthy();
    expect(screen.getByRole("tab", { name: /Pending/ }).textContent).toContain(
      "2",
    );
    expect(
      screen.getByRole("tab", { name: /Pending/ }).textContent,
    ).not.toContain("of");
  });

  it("offers Approve once and Approve for the time box in an exception's sheet", async () => {
    window.history.replaceState(null, "", "/");
    renderPage();
    const sheet = await openRow(
      "customers.csv to drive.google.com — Exception to “No PII to Drive”",
    );
    const approves = within(sheet).getAllByRole("button", { name: /^Approve/ });
    expect(approves.map((b) => b.textContent)).toEqual([
      "Approve for 1 day",
      "Approve once",
    ]);
    expect(within(sheet).getByRole("button", { name: "Deny" })).toBeTruthy();
    fireEvent.click(approves[0]!);
    await confirmDecision("Approve for 1 day");
    await waitFor(() =>
      expect(api.decideApproval).toHaveBeenCalledWith("a-1", true, undefined, {
        duration: "1d",
        narrow: true,
      }),
    );
  });
  it("links the sheet's policy to its editor and the device to its page, with a framed Close", async () => {
    window.history.replaceState(null, "", "/");
    renderPage();
    const sheet = await openRow(
      "customers.csv to drive.google.com — Exception to “No PII to Drive”",
    );
    const policy = within(sheet).getAllByRole("link", {
      name: /No PII to Drive|p-1/,
    })[0];
    expect(policy?.getAttribute("href")).toBe("/policies/p-1/edit");
    expect(
      within(sheet).getByRole("link", { name: "d-1" }).getAttribute("href"),
    ).toBe("/devices/d-1");
    const close = within(sheet).getByRole("button", { name: "Close" });
    expect(close.className).toContain("border");
  });

  it("draws Policy and Channel as facets that turn solid once set", async () => {
    window.history.replaceState(null, "", "/");
    renderPage();
    await screen.findByText(/customers\.csv/);
    const channel = screen.getByLabelText("Filter by channel");
    expect(channel.className).toContain("border-dashed");
    fireEvent.keyDown(channel, { key: "ArrowDown" });
    fireEvent.click(screen.getByRole("option", { name: /Browser upload/ }));
    expect(channel.className).toContain("border-solid");
  });

  it("says a typed reason has not been acted on only while the request is pending", async () => {
    window.history.replaceState(null, "", "/");
    vi.mocked(api.decidedApprovals).mockResolvedValue([
      {
        ...exceptionRequest,
        id: "dec-r",
        status: "approved",
        message: "a decided request with a reason",
        decided_at: "2026-11-21T09:00:00Z",
      },
      {
        ...approvalRequest,
        id: "dec-n",
        status: "denied",
        message: "a decided request without a reason",
        decided_at: "2026-11-21T09:00:00Z",
      },
    ]);
    renderPage();
    let sheet = await openRow(
      "customers.csv to drive.google.com — Exception to “No PII to Drive”",
    );
    expect(sheet.textContent).toContain(
      "Typed in the warning dialog. The action has not happened yet.",
    );
    fireEvent.keyDown(sheet, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    sheet = await openRow("a decided request with a reason");
    expect(sheet.textContent).toContain("Typed in the warning dialog.");
    expect(sheet.textContent).not.toContain("has not happened");
    fireEvent.keyDown(sheet, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    sheet = await openRow("a decided request without a reason");
    expect(sheet.textContent).toContain("No reason given.");
    expect(sheet.textContent).not.toContain("Typed in the warning dialog");
    expect(sheet.textContent).not.toContain("has not happened");
  });

  it("says an unknown ?id link names no request, and takes it off the address", async () => {
    window.history.replaceState(null, "", "/approvals?id=does-not-exist&x=1");
    renderPage();
    const notice = await screen.findByTestId("request-not-found");
    expect(notice.textContent).toContain(
      "This request isn't in the queue or the decided history",
    );
    expect(notice.textContent).toContain("does-not");
    expect(window.location.search).toBe("?x=1");
    expect(screen.queryByRole("dialog")).toBeNull();
    fireEvent.click(within(notice).getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByTestId("request-not-found")).toBeNull();
    window.history.replaceState(null, "", "/");
  });

  it("opens a known ?id link's sheet with no notice", async () => {
    window.history.replaceState(null, "", "/approvals?id=a-2");
    renderPage();
    expect(await screen.findByRole("dialog")).toBeTruthy();
    await screen.findByTestId("active-exceptions");
    expect(screen.queryByTestId("request-not-found")).toBeNull();
    window.history.replaceState(null, "", "/");
  });
});

describe("Exception requests header on a phone", () => {
  it("folds Export and the More items into one menu, with no menu inside it", async () => {
    globalThis.ResizeObserver ??= class {
      observe() {}
      unobserve() {}
      disconnect() {}
    } as unknown as typeof ResizeObserver;
    vi.stubGlobal(
      "matchMedia",
      (query: string) =>
        ({
          matches: /max-width/.test(query),
          media: query,
          addEventListener: () => {},
          removeEventListener: () => {},
          addListener: () => {},
          removeListener: () => {},
        }) as unknown as MediaQueryList,
    );
    try {
      render(
        <MemoryRouter>
          <Approvals session={session} onUnauthenticated={() => {}} />
        </MemoryRouter>,
      );
      await screen.findByTestId("active-exceptions");
      const more = screen.getAllByRole("button", { name: "More actions" });
      expect(more).toHaveLength(1);
      fireEvent.pointerDown(more[0]!, { button: 0, ctrlKey: false });
      const menu = await screen.findByRole("menu");
      expect(within(menu).queryByRole("button")).toBeNull();
      expect(
        within(menu)
          .getAllByRole("menuitem")
          .map((i) => i.textContent),
      ).toEqual([
        "Request settings",
        "Export",
        "Hide in-force exceptions",
        "Offline exception codes",
      ]);
      fireEvent.click(
        within(menu).getByRole("menuitem", {
          name: "Hide in-force exceptions",
        }),
      );
      await waitFor(() =>
        expect(screen.queryByTestId("active-exceptions")).toBeNull(),
      );
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe("the time-box wording fits the channel (Detect live test N1)", () => {
  it("says prompts for an AI-prompt exception and files otherwise", async () => {
    const { matchingWords } = await import("./Approvals");
    expect(matchingWords("ai_prompt", false)).toBe("Matching prompts");
    expect(matchingWords("ai_prompt", true)).toBe(
      "Matching prompts to this assistant",
    );
    expect(matchingWords("browser_upload", true)).toBe(
      "Matching files to this site",
    );
    expect(matchingWords(undefined, false)).toBe("Matching files");
  });
});

describe("what a decision says before it is made (I-8)", () => {
  const base = {
    id: "r-1",
    kind: "approval",
    channel: "browser_upload",
    message: "Upload kyc.xlsx to drive.google.com",
    actor_user: "priya",
    requested_at: "2026-11-29T10:00:00Z",
    status: "pending",
  } as never;
  it("says an approval cannot be undone and a denial is final", () => {
    expect(decisionImpact(base, true).undo).toMatch(/can't be undone/);
    expect(decisionImpact(base, false)).toMatchObject({
      verb: "Deny",
      undo: "The decision is final for this request.",
    });
  });
});

describe("round 5: the view is in the address, the export in UTC (A2, A3)", () => {
  it("reads and writes the tab, search and filters", async () => {
    const { viewFromSearch, viewToSearch } = await import("./Approvals");
    expect(viewFromSearch("?status=denied&q=priya&range=30d")).toEqual({
      status: "denied",
      q: "priya",
      policy: "",
      channel: "",
      range: "30d",
    });
    expect(viewFromSearch("?status=bogus&range=1y").status).toBe("pending");
    const next = viewToSearch(new URLSearchParams("id=a-1"), {
      status: "pending",
      q: "",
      policy: "No PII",
      channel: "",
      range: "all",
    });
    expect(next.toString()).toBe("id=a-1&policy=No+PII");
  });

  it("keeps the tab and search in the address and opens on them from a link", async () => {
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    fireEvent.click(await screen.findByRole("tab", { name: /Denied/ }));
    fireEvent.change(screen.getByLabelText("Filter by person or file"), {
      target: { value: "priya" },
    });
    await waitFor(() =>
      expect(window.location.search).toBe("?status=denied&q=priya"),
    );
    cleanup();
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(
      (await screen.findByRole("tab", { name: /Denied/ })).getAttribute(
        "aria-selected",
      ),
    ).toBe("true");
    expect(
      (screen.getByLabelText("Filter by person or file") as HTMLInputElement)
        .value,
    ).toBe("priya");
  });

  it("writes the export's times as ISO UTC, with requested-at and the device", async () => {
    vi.mocked(api.decidedApprovals).mockResolvedValue([
      {
        ...exceptionRequest,
        id: "dec-1",
        status: "approved",
        requested_at: "2026-11-20T09:00:00Z",
        decided_at: "2026-11-20T10:30:00Z",
        decided_by_email: "lead@alpha.example",
      },
    ]);
    let blob: Blob | undefined;
    const create = vi.fn((b: Blob) => {
      blob = b;
      return "blob:x";
    });
    const saved = { create: URL.createObjectURL, revoke: URL.revokeObjectURL };
    URL.createObjectURL = create as unknown as typeof URL.createObjectURL;
    URL.revokeObjectURL = () => {};
    const click = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => {});
    try {
      render(
        <MemoryRouter>
          <Approvals session={session} onUnauthenticated={() => {}} />
        </MemoryRouter>,
      );
      fireEvent.click(await screen.findByRole("tab", { name: /Approved/ }));
      fireEvent.click(
        (await screen.findAllByRole("button", { name: /^Export$/ }))[0]!,
      );
      await waitFor(() => expect(create).toHaveBeenCalled());
      const text = await blob!.text();
      const [head, first] = text.split(/\r?\n/);
      expect(head).toMatch(/^Requested \(UTC\),Decided \(UTC\),Person,Device,/);
      expect(first).toContain(
        "2026-11-20T09:00:00.000Z,2026-11-20T10:30:00.000Z,priya,LAPTOP-7",
      );
    } finally {
      URL.createObjectURL = saved.create;
      URL.revokeObjectURL = saved.revoke;
      click.mockRestore();
    }
  });

  it("says the expiry is for new requests, and each row has its own", async () => {
    render(
      <MemoryRouter>
        <Approvals session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(
      await screen.findByText(
        /new requests expire .+ after they are made, and nothing is sent; each row shows its own time left/,
      ),
    ).toBeTruthy();
  });
});
