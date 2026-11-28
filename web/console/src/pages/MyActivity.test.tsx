// @vitest-environment jsdom
import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";

// The page reads from two fetchers -- myEvents (agent telemetry) and myAudit
// (the caller's own console actions, a new self-scoped endpoint). Stub the
// client so the page renders from both without a network, and each section
// can be asserted on its own.
vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      myEvents: vi.fn(),
      myAudit: vi.fn(),
      notice: vi.fn(),
    },
  };
});

import { api } from "../lib/api";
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
  email: "meera@alpha.example",
  role: "analyst",
  may_view_evidence: false,
};

const eventRow: import("../lib/api").EventRow = {
  id: "1",
  event_id: "e-1",
  device_id: "alpha-1",
  occurred_at: "2026-05-01T09:30:00Z",
  received_at: "2026-05-01T09:30:05Z",
  channel: "usb",
  operation: "file_copy",
  matches: {},
  verdict: "block",
  enforced: true,
  risk_score: 8,
};

// An Outlook add-in event the server found because the caller's own address
// was the claimed (unverified) mailbox: no actor_user, the claim labelled.
const claimedMailboxRow: import("../lib/api").EventRow = {
  ...eventRow,
  id: "2",
  event_id: "e-2",
  channel: "email",
  operation: "mail_send",
  actor_user: undefined,
  unverified_mailbox: "meera@alpha.example",
};

const auditRow = {
  seq: 42,
  occurred_at: "2026-05-02T10:00:00Z",
  actor: "meera@alpha.example",
  action: "policy.disable",
  target_type: "policy",
  target_id: "p-1",
  detail: { enabled: false, version: 3 },
  row_hash: "ab".repeat(32),
};

function stubFetchers() {
  vi.mocked(api.notice).mockRejectedValue(new Error("not readable"));
  vi.mocked(api.myEvents).mockResolvedValue({
    events: [eventRow],
    nextBefore: undefined,
  });
  vi.mocked(api.myAudit).mockResolvedValue({
    entries: [auditRow],
    nextBefore: undefined,
  });
}

describe("MyActivity", () => {
  beforeEach(stubFetchers);
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders the DLP engine section from myEvents", async () => {
    render(<MyActivity session={session} onUnauthenticated={() => {}} />);

    await waitFor(() =>
      expect(screen.getByText("What the DLP engine recorded")).toBeTruthy(),
    );
    // The row's operation text comes from the events fetcher only.
    await waitFor(() => expect(screen.getByText(/file_copy/)).toBeTruthy());
    expect(api.myEvents).toHaveBeenCalledTimes(1);
  });

  it("shows an event claimed under the caller's mailbox, labelled unverified", async () => {
    vi.mocked(api.myEvents).mockResolvedValue({
      events: [claimedMailboxRow],
      nextBefore: undefined,
    });

    render(<MyActivity session={session} onUnauthenticated={() => {}} />);

    // The row appears (the API matched the claimed mailbox to the caller),
    // labelled as a claim -- not rendered as if it were the confirmed user.
    const note = await screen.findByText(
      "unverified mailbox: meera@alpha.example",
    );
    await act(async () => {
      fireEvent.focus(note);
    });
    expect(
      (await screen.findAllByText(UNVERIFIED_MAILBOX_HINT)).length,
    ).toBeGreaterThan(0);
  });

  it("renders the console-actions section from myAudit", async () => {
    render(<MyActivity session={session} onUnauthenticated={() => {}} />);

    await waitFor(() =>
      expect(screen.getByText("Your console actions")).toBeTruthy(),
    );
    // The action name and the detail phrase both come from the audit fetcher.
    await waitFor(() =>
      expect(screen.getByText("policy.disable")).toBeTruthy(),
    );
    expect(await screen.findByText("enabled=false, version=3")).toBeTruthy();
    expect(api.myAudit).toHaveBeenCalledTimes(1);
  });

  it("shows an empty state for both sections when the fetchers return nothing", async () => {
    vi.mocked(api.myEvents).mockResolvedValue({
      events: [],
      nextBefore: undefined,
    });
    vi.mocked(api.myAudit).mockResolvedValue({
      entries: [],
      nextBefore: undefined,
    });

    render(<MyActivity session={session} onUnauthenticated={() => {}} />);

    await waitFor(() =>
      expect(
        screen.getByText(/Nothing recorded for your own account yet/),
      ).toBeTruthy(),
    );
    expect(
      await screen.findByText(
        /No console actions recorded for your account yet/,
      ),
    ).toBeTruthy();
  });
});

describe("MyActivity strip, follow-up and aside", () => {
  beforeEach(stubFetchers);
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  // The strip counts the same rows the list shows, and the figure the
  // server cannot give yet (the person's own requests) is a dash, not 0.
  it("counts warnings, approvals and log-only rows from the listed events", async () => {
    vi.mocked(api.myEvents).mockResolvedValue({
      events: [
        { ...eventRow, id: "a", verdict: "warn", justification: "Quarterly close" },
        { ...eventRow, id: "b", verdict: "justify", justification_declined: true },
        { ...eventRow, id: "c", verdict: "allow", approved: true },
        { ...eventRow, id: "d", verdict: "log" },
      ],
      nextBefore: undefined,
    });
    render(<MyActivity session={session} onUnauthenticated={() => {}} />);

    const strip = await screen.findByRole("group", {
      name: "Your activity, counted",
    });
    await waitFor(() =>
      expect(strip.textContent).toMatch(/Warnings2.*Waiting—.*Approved1.*Logged only1/),
    );
    // The person's own words and the decision show under the event.
    expect(screen.getByText(/Quarterly close/)).toBeTruthy();
    expect(screen.getByText("No reason given.")).toBeTruthy();
    expect(screen.getByText("Approved.")).toBeTruthy();
    // Approved is marked with the circle-check; the reasons keep the bulb.
    const approvedBox = screen.getByText("Approved.").closest("p")!;
    expect(approvedBox.querySelector('[data-icon="approved"]')).not.toBeNull();
    const reasonBox = screen.getByText("No reason given.").closest("p")!;
    expect(reasonBox.querySelector('[data-icon="approved"]')).toBeNull();
  });

  it("keeps the monitor-mode honesty on an unenforced block", async () => {
    vi.mocked(api.myEvents).mockResolvedValue({
      events: [{ ...eventRow, enforced: false }],
      nextBefore: undefined,
    });
    render(<MyActivity session={session} onUnauthenticated={() => {}} />);
    expect(
      await screen.findByText("Blocked (monitor mode -- not actually stopped)"),
    ).toBeTruthy();
  });

  it("offers Contact security and the notice only when the workspace published one", async () => {
    vi.mocked(api.notice).mockResolvedValue({
      published: true,
      contact_email: "security@alpha.example",
      extra_text: "",
      url: "/notice/alpha",
      slug: "alpha",
    });
    render(<MyActivity session={session} onUnauthenticated={() => {}} />);
    expect(await screen.findByText("Employee notice")).toBeTruthy();
    const links = screen.getAllByRole("link", { name: /Contact security/ });
    expect(links.length).toBe(2);
    for (const l of links)
      expect(l.getAttribute("href")).toBe("mailto:security@alpha.example");
  });

  it("loads older events behind Load more and appends them", async () => {
    vi.mocked(api.myEvents)
      .mockResolvedValueOnce({ events: [eventRow], nextBefore: "2026-05-01T09:30:00Z" })
      .mockResolvedValueOnce({
        events: [{ ...eventRow, id: "9", operation: "print_job" }],
        nextBefore: undefined,
      });
    render(<MyActivity session={session} onUnauthenticated={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
    expect(await screen.findByText(/print_job/)).toBeTruthy();
    expect(api.myEvents).toHaveBeenLastCalledWith("2026-05-01T09:30:00Z");
    expect(screen.getByText(/file_copy/)).toBeTruthy();
    await waitFor(() =>
      expect(screen.queryByRole("button", { name: "Load more" })).toBeNull(),
    );
  });
});
