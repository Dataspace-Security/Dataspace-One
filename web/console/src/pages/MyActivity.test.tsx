// @vitest-environment jsdom
import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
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

// The page reads six self-scoped fetchers: myEvents (agent telemetry),
// myAudit (the caller's own console actions; console roles only), and the
// gaps-p4 endpoints -- own devices and requests, the policies that apply,
// the notice. Stub them so each block can be asserted without a network.
vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: { myEvents: vi.fn(), myAudit: vi.fn() },
  };
});
vi.mock("../lib/api-p4", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p4")>("../lib/api-p4");
  return {
    ...actual,
    selfServiceApi: {
      mySummary: vi.fn(),
      myPolicies: vi.fn(),
      myNotice: vi.fn(),
      withdrawMyRequest: vi.fn(),
      addMyRequestDetails: vi.fn(),
    },
  };
});

import { api, type ApprovalRequest, type EventRow } from "../lib/api";
import { selfServiceApi, type MyNotice } from "../lib/api-p4";
import { UNVERIFIED_MAILBOX_HINT } from "../components/UnverifiedMailbox";
import { MyActivity } from "./MyActivity";

// Radix measures an open tooltip; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const session = {
  user_id: "u-1",
  tenant_id: "t-1",
  email: "vikram.p@alpha.example",
  role: "analyst",
  may_view_evidence: false,
};
const employeeSession = { ...session, role: "employee" };

const hoursAgo = (h: number) =>
  new Date(Date.now() - h * 3_600_000).toISOString();

const uploadRow: EventRow = {
  id: "1",
  event_id: "e-1",
  device_id: "dev-3",
  occurred_at: hoursAgo(5),
  received_at: hoursAgo(5),
  channel: "browser_upload",
  operation: "upload",
  object_path: "C:\\Users\\vikram\\customer-master.csv",
  destination_kind: "personal",
  destination_detail: "drive.google.com",
  matches: {
    pan: { count: 88, confidence: 0.95 },
    aadhaar: { count: 88, confidence: 0.97 },
  },
  verdict: "justify",
  enforced: true,
  risk_score: 68,
};

const pendingRequest: ApprovalRequest = {
  id: "r-1",
  device_id: "dev-3",
  dedupe_key: "k",
  channel: "browser_upload",
  message:
    "Uploading customer-master.csv to drive.google.com -- needs approval",
  kind: "approval",
  requested_at: hoursAgo(4.9),
  status: "pending",
  details: [],
};

const notice: MyNotice = {
  published: true,
  organisation: "Alpha Bank",
  contact_email: "security@alpha.example",
  updated_at: "2026-10-01T09:00:00Z",
  url: "https://console.example/notice/alpha",
  translations: [
    { lang: "hi", label: "हिन्दी", body: "पहला अनुच्छेद।\n\nदूसरा अनुच्छेद।" },
  ],
};

const auditRow = {
  seq: 42,
  occurred_at: "2026-05-02T10:00:00Z",
  actor: "vikram.p@alpha.example",
  action: "policy.disable",
  target_type: "policy",
  target_id: "p-1",
  detail: { enabled: false, version: 3 },
  row_hash: "ab".repeat(32),
};

function stub({
  events = [uploadRow],
  requests = [pendingRequest],
}: { events?: EventRow[]; requests?: ApprovalRequest[] } = {}) {
  vi.mocked(api.myEvents).mockResolvedValue({ events, nextBefore: undefined });
  vi.mocked(api.myAudit).mockResolvedValue({
    entries: [auditRow],
    nextBefore: undefined,
  });
  vi.mocked(selfServiceApi.mySummary).mockResolvedValue({
    organisation: "Alpha Bank",
    window_days: 30,
    devices: [
      { id: "dev-3", hostname: "ALPHA-DEL-003", last_activity_at: hoursAgo(5) },
    ],
    requests,
  });
  vi.mocked(selfServiceApi.myPolicies).mockResolvedValue({
    window_days: 30,
    policies: [
      {
        id: "p-1",
        name: "Customer records to personal cloud",
        mode: "justify",
        explanation: "Personal accounts are outside the company's control.",
        matched_you: 1,
        applies_to: "you",
      },
      {
        id: "p-2",
        name: "Record regulated identifiers",
        mode: "log",
        matched_you: 0,
        applies_to: "everyone",
      },
    ],
  });
  vi.mocked(selfServiceApi.myNotice).mockResolvedValue(notice);
}

const renderPage = (s = session, employee = false, path = "/my-activity") =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <MyActivity
        session={s}
        onUnauthenticated={() => {}}
        employee={employee}
      />
    </MemoryRouter>,
  );

describe("MyActivity", () => {
  beforeEach(() => stub());
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("writes each event as a plain sentence, linked to the person's own request", async () => {
    renderPage(employeeSession, true);
    expect(
      await screen.findByText(
        "You started uploading customer-master.csv to a personal account on drive.google.com",
      ),
    ).toBeTruthy();
    expect(screen.getByText("PAN ×88")).toBeTruthy();
    expect(screen.getByText("Aadhaar ×88")).toBeTruthy();
    expect(await screen.findByText("Waiting for approval")).toBeTruthy();
    expect(screen.getByText("Nothing to do right now.")).toBeTruthy();
  });

  it("meets the portal's WCAG checks (PRD 40)", async () => {
    const { container } = renderPage(employeeSession, true);
    await screen.findByText("Waiting for approval");
    container.setAttribute("lang", "en");
    const { checkA11y, formatIssues } = await import("../lib/a11y");
    const issues = checkA11y(container);
    expect(issues, formatIssues(issues)).toEqual([]);
  });

  it("counts the strip from the 30-day events and the person's own requests", async () => {
    stub({
      events: [
        uploadRow,
        { ...uploadRow, id: "2", verdict: "log", matches: {} },
        {
          ...uploadRow,
          id: "3",
          verdict: "warn",
          occurred_at: hoursAgo(24 * 40),
        },
      ],
      requests: [
        pendingRequest,
        {
          ...pendingRequest,
          id: "r-2",
          status: "approved",
          decided_at: hoursAgo(30),
        },
      ],
    });
    renderPage(employeeSession, true);
    const strip = await screen.findByTestId("ma-strip");
    await waitFor(() =>
      expect(strip.textContent).toMatch(
        /Warnings1.*Waiting1.*Approved1.*Logged only1/,
      ),
    );
  });

  it("lets the person open their other waiting requests (Detect live test L6)", async () => {
    stub({
      requests: [
        pendingRequest,
        {
          ...pendingRequest,
          id: "r-2",
          message: "Pasting into chat.example -- needs approval",
          requested_at: hoursAgo(2),
        },
      ],
    });
    renderPage(employeeSession, true);
    expect(
      await screen.findByText(/You have 1 other request waiting/),
    ).toBeTruthy();
    const asButton = (title: string) =>
      screen.queryAllByTitle(title).find((el) => el.tagName === "BUTTON");
    const other = asButton("Pasting into chat.example -- needs approval");
    expect(other).toBeTruthy();
    fireEvent.click(other!);
    // The card now shows that request, and offers the first one instead.
    await waitFor(() =>
      expect(
        asButton(
          "Uploading customer-master.csv to drive.google.com -- needs approval",
        ),
      ).toBeTruthy(),
    );
    expect(
      asButton("Pasting into chat.example -- needs approval"),
    ).toBeUndefined();
  });

  it("keeps the logged-only rows behind Show them", async () => {
    stub({
      events: [
        uploadRow,
        { ...uploadRow, id: "2", verdict: "log", policy_id: "p-2" },
      ],
    });
    renderPage(employeeSession, true);
    expect(
      await screen.findByText(
        /1 more event was logged without a warning, by “Record regulated identifiers”/,
      ),
    ).toBeTruthy();
    const list = screen.getByRole("list", { name: "Your events" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Show them" }));
    expect(within(list).getAllByRole("listitem")).toHaveLength(2);
    expect(screen.getByRole("button", { name: "Hide them" })).toBeTruthy();
  });

  it("shows the request's steps and withdraws it only after confirming", async () => {
    vi.mocked(selfServiceApi.withdrawMyRequest).mockResolvedValue({
      id: "r-1",
      status: "withdrawn",
    });
    renderPage(employeeSession, true);
    const card = await screen.findByTestId("ma-request");
    expect(within(card).getByText("You asked")).toBeTruthy();
    expect(within(card).getByText("With the security team")).toBeTruthy();
    // No expiry from this server: no "Decision due by" step.
    expect(within(card).queryByText(/Decision due by/)).toBeNull();
    fireEvent.click(
      within(card).getByRole("button", { name: "Withdraw request" }),
    );
    expect(await screen.findByText("Withdraw this request?")).toBeTruthy();
    expect(selfServiceApi.withdrawMyRequest).not.toHaveBeenCalled();
    fireEvent.click(
      screen.getAllByRole("button", { name: "Withdraw request" }).at(-1)!,
    );
    await waitFor(() =>
      expect(selfServiceApi.withdrawMyRequest).toHaveBeenCalledWith("r-1"),
    );
    await waitFor(() =>
      expect(selfServiceApi.mySummary).toHaveBeenCalledTimes(2),
    );
  });

  it("adds details to the request and refetches it", async () => {
    vi.mocked(selfServiceApi.addMyRequestDetails).mockResolvedValue({
      id: "d-1",
      body: "Auditor is Deloitte",
      created_at: hoursAgo(0),
    });
    renderPage(employeeSession, true);
    const card = await screen.findByTestId("ma-request");
    fireEvent.click(within(card).getByRole("button", { name: "Add details" }));
    fireEvent.change(await screen.findByLabelText("Details"), {
      target: { value: "Auditor is Deloitte" },
    });
    fireEvent.click(
      screen.getAllByRole("button", { name: "Add details" }).at(-1)!,
    );
    await waitFor(() =>
      expect(selfServiceApi.addMyRequestDetails).toHaveBeenCalledWith(
        "r-1",
        "Auditor is Deloitte",
      ),
    );
  });

  it("shows a decided request with its decider and no actions", async () => {
    stub({
      requests: [
        {
          ...pendingRequest,
          status: "approved",
          decided_at: hoursAgo(2),
          decided_by_email: "anita.m@alpha.example",
          note: "Partner is under NDA.",
        },
      ],
    });
    renderPage(employeeSession, true);
    const card = await screen.findByTestId("ma-request");
    expect(within(card).getByText("Approved once by anita.m")).toBeTruthy();
    expect(
      within(card).queryByRole("button", { name: "Withdraw request" }),
    ).toBeNull();
    expect(
      await screen.findByText(
        /anita.m approved it once: "Partner is under NDA."/,
      ),
    ).toBeTruthy();
  });

  it("lists the policies that apply, with the administrator's explanation", async () => {
    renderPage(employeeSession, true);
    expect(
      await screen.findByText("Customer records to personal cloud"),
    ).toBeTruthy();
    expect(screen.getByText("Warn & ask a reason")).toBeTruthy();
    expect(screen.getByText("Logs only")).toBeTruthy();
    expect(
      screen.getByText("Personal accounts are outside the company's control."),
    ).toBeTruthy();
    expect(
      screen.getByText(/hasn.t written an explanation for this policy yet/),
    ).toBeTruthy();
  });

  it("switches the notice to the translation an administrator wrote", async () => {
    renderPage(employeeSession, true);
    const tab = await screen.findByRole("tab", { name: "हिन्दी" });
    expect(
      screen
        .getByRole("tab", { name: "English" })
        .getAttribute("aria-selected"),
    ).toBe("true");
    fireEvent.click(tab);
    const body = await screen.findByTestId("notice-translation");
    expect(body.getAttribute("lang")).toBe("hi");
    expect(within(body).getByText("पहला अनुच्छेद।")).toBeTruthy();
    expect(within(body).getByText("दूसरा अनुच्छेद।")).toBeTruthy();
  });

  it("hides the notice card when the notice is not published, keeps the contact", async () => {
    vi.mocked(selfServiceApi.myNotice).mockResolvedValue({
      ...notice,
      published: false,
      translations: [],
    });
    renderPage(employeeSession, true);
    expect(await screen.findByText("Something looks wrong?")).toBeTruthy();
    await waitFor(() =>
      expect(
        screen.getAllByRole("link", { name: "Contact security" }).length,
      ).toBe(2),
    );
    for (const l of screen.getAllByRole("link", { name: "Contact security" })) {
      expect(l.getAttribute("href")).toBe("mailto:security@alpha.example");
    }
    expect(screen.queryByText("Employee notice")).toBeNull();
  });

  it("names the device the activity was recorded on in the employee head", async () => {
    renderPage(employeeSession, true);
    expect(
      await screen.findByText(
        "Last 30 days on ALPHA-DEL-003. This page shows only your own activity.",
      ),
    ).toBeTruthy();
    expect(screen.queryByText("Your console actions")).toBeNull();
    expect(api.myAudit).not.toHaveBeenCalled();
  });

  it("keeps Your console actions for console roles", async () => {
    renderPage();
    expect(await screen.findByText("Your console actions")).toBeTruthy();
    // The Audit log's words, not the raw key or key=value JSON (live L10).
    const cell = await screen.findByTitle("policy.disable");
    expect(cell.textContent).not.toBe("policy.disable");
    expect(cell.textContent!.length).toBeGreaterThan(0);
    expect(await screen.findByText("Enabled: no · Version: 3")).toBeTruthy();
    expect(screen.queryByText(/enabled=false/)).toBeNull();
    expect(api.myAudit).toHaveBeenCalledTimes(1);
  });

  it("shows the empty state when nothing was noticed in 30 days", async () => {
    stub({ events: [], requests: [] });
    renderPage(employeeSession, true);
    expect(
      await screen.findByText(
        "Nothing was noticed on your devices in the last 30 days.",
      ),
    ).toBeTruthy();
    expect(screen.queryByTestId("ma-request")).toBeNull();
  });

  it("keeps the monitor-mode honesty on an unenforced block", async () => {
    stub({
      events: [
        { ...uploadRow, channel: "usb", verdict: "block", enforced: false },
      ],
      requests: [],
    });
    renderPage();
    expect(
      await screen.findByText("Blocked (monitor mode -- not actually stopped)"),
    ).toBeTruthy();
  });

  it("labels an event claimed under the caller's mailbox as unverified", async () => {
    stub({
      events: [
        {
          ...uploadRow,
          channel: "email",
          verdict: "log",
          actor_user: undefined,
          unverified_mailbox: "vikram.p@alpha.example",
        },
      ],
      requests: [],
    });
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Show them" }));
    const note = await screen.findByText(
      "unverified mailbox: vikram.p@alpha.example",
    );
    await act(async () => {
      fireEvent.focus(note);
    });
    expect(
      (await screen.findAllByText(UNVERIFIED_MAILBOX_HINT)).length,
    ).toBeGreaterThan(0);
  });

  it("loads older events behind Show older", async () => {
    vi.mocked(api.myEvents)
      .mockResolvedValueOnce({
        events: [uploadRow],
        nextBefore: uploadRow.occurred_at,
      })
      .mockResolvedValueOnce({
        events: [
          {
            ...uploadRow,
            id: "9",
            channel: "print",
            occurred_at: hoursAgo(24 * 50),
          },
        ],
        nextBefore: undefined,
      });
    renderPage(employeeSession, true);
    fireEvent.click(await screen.findByRole("button", { name: "Show older" }));
    expect(await screen.findByText("Older than 30 days")).toBeTruthy();
    expect(api.myEvents).toHaveBeenLastCalledWith(uploadRow.occurred_at);
    await waitFor(() =>
      expect(screen.queryByRole("button", { name: "Show older" })).toBeNull(),
    );
  });
});

describe("readableDetail (Detect live test N2)", () => {
  it("words a settings change instead of saying it is in the Audit log", async () => {
    const { readableDetail } = await import("./MyActivity");
    const out = readableDetail({
      from: { expiry_hours: 48, decider_roles: ["owner", "admin", "analyst"] },
      to: { expiry_hours: 24, decider_roles: ["owner", "admin"] },
    });
    expect(out).not.toMatch(/in the Audit log/);
    expect(out).toMatch(
      /From: Expiry hours 48, Decider roles owner, admin, analyst/,
    );
    expect(out).toMatch(/To: Expiry hours 24, Decider roles owner, admin/);
  });
});

describe("readableDetail rings (Detect live test N3 leftover)", () => {
  it("names a ring instead of printing its number", async () => {
    const { readableDetail } = await import("./MyActivity");
    expect(readableDetail({ ring: 0 })).toBe("Ring: pilot");
    expect(readableDetail({ from_ring: 1, to_ring: 3 })).toBe(
      "From ring: canary, To ring: broad",
    );
  });
});

describe("Your console actions read as sentences (I-9)", () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });
  const entries = [
    {
      seq: 50,
      occurred_at: "2026-11-29T05:12:55Z",
      action: "approval.decide",
      target_type: "approval_request",
      target_id: "01a21243-cbb4-7084-99d4-f8fdce3ee168",
      detail: { approve: true },
      row_hash: "a",
    },
    {
      seq: 49,
      occurred_at: "2026-11-29T05:10:00Z",
      action: "fingerprint.delete",
      target_type: "fingerprint",
      target_id: "payroll-template",
      row_hash: "b",
    },
    {
      seq: 48,
      occurred_at: "2026-11-29T05:00:00Z",
      action: "remote.session.request",
      target_type: "device",
      target_id: "0d0e0f10-0000-4000-8000-000000000001",
      detail: {
        params_hash: "65a9470b5688",
        expires_at: "2026-11-30T10:43:33.510284065+05:30",
        health: { avg_cpu_percent: 0, blocking: 0, crashed_devices: 0 },
      },
      row_hash: "c",
    },
  ];

  it("names the target, hides hashes and nested figures, and writes times the console's way", async () => {
    stub();
    vi.mocked(api.myAudit).mockResolvedValue({
      entries,
      nextBefore: undefined,
    } as never);
    renderPage();
    const approved = await screen.findByTitle("approval.decide");
    expect(approved.textContent).toBe("Approved a request · request 01a21243");
    expect(
      within(approved)
        .getByRole("link", { name: "01a21243" })
        .getAttribute("href"),
    ).toBe("/approvals?id=01a21243-cbb4-7084-99d4-f8fdce3ee168");
    expect(screen.queryByText(/Approve: true/)).toBeNull();
    expect(screen.getByTitle("fingerprint.delete").textContent).toMatch(
      /fingerprint payroll-template$/,
    );
    const body = document.body.textContent ?? "";
    expect(body).not.toMatch(/Params hash/);
    expect(body).not.toMatch(/Avg cpu percent/);
    expect(body).not.toMatch(/510284065/);
    expect(body).toMatch(/Expires at: /);
  });

  it("filters the loaded actions by kind and by words", async () => {
    stub();
    vi.mocked(api.myAudit).mockResolvedValue({
      entries,
      nextBefore: undefined,
    } as never);
    renderPage();
    await screen.findByTitle("approval.decide");
    fireEvent.keyDown(screen.getByLabelText("Filter your actions by kind"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: /fingerprint/i }));
    expect(screen.queryByTitle("approval.decide")).toBeNull();
    expect(screen.getByTitle("fingerprint.delete")).toBeTruthy();
    expect(screen.getByText("1 of 3 loaded")).toBeTruthy();
    fireEvent.keyDown(screen.getByLabelText("Filter your actions by kind"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "All kinds" }));
    fireEvent.change(screen.getByLabelText("Search your actions"), {
      target: { value: "approved" },
    });
    expect(screen.getByTitle("approval.decide")).toBeTruthy();
    expect(screen.queryByTitle("fingerprint.delete")).toBeNull();
    fireEvent.change(screen.getByLabelText("Search your actions"), {
      target: { value: "zzz" },
    });
    expect(screen.getByText("None of the loaded actions match.")).toBeTruthy();
  });
});
