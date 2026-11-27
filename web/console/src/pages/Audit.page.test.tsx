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

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      ...actual.api,
      auditLog: vi.fn(),
      auditActions: vi.fn(async () => ["policy.enable", "device.retire"]),
      verifyAudit: vi.fn(),
    },
  };
});

import { api, type AuditEntry } from "../lib/api";
import { Audit, auditCsv } from "./Audit";

const m = vi.mocked(api);

const session = (role: string) => ({
  user_id: "u",
  tenant_id: "t",
  email: `${role}@acme.example`,
  role,
  may_view_evidence: false,
});

const entry = (seq: number, over: Partial<AuditEntry> = {}): AuditEntry => ({
  seq,
  occurred_at: new Date(Date.now() - seq * 60_000).toISOString(),
  actor: "owner@acme.example",
  action: "policy.enable",
  target_type: "policy",
  target_id: `p-${seq}`,
  detail: { enabled: true, version: seq },
  row_hash: `hash-${seq}`,
  ...over,
});

const page = (role = "owner") =>
  render(
    <MemoryRouter>
      <Audit session={session(role)} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Audit log", () => {
  it("refuses an analyst with the governance note and reads nothing", () => {
    page("analyst");
    expect(
      screen.getByText(/Reading the audit log requires an admin or auditor role/),
    ).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Verify chain/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /Export CSV/ })).toBeNull();
  });

  it("opens on the last 7 days, shows every entry with its detail and the chain statement", async () => {
    m.auditLog.mockResolvedValue({
      entries: [entry(2), entry(1, { actor: undefined, action: "retention.sweep", detail: undefined })],
      nextBefore: undefined,
    });
    m.verifyAudit.mockResolvedValue({ verified: true, rows_checked: 2 });
    page();
    await screen.findByText("enabled=true, version=2");
    expect(m.auditLog.mock.calls[0]![0]!.since).toBeTruthy();
    expect(m.auditLog.mock.calls[0]![0]!.limit).toBe(100);
    expect(screen.getByText("system")).toBeTruthy();
    expect(screen.getByTitle("row hash hash-2")).toBeTruthy();
    expect(
      await screen.findByText(/Hash chain verified — 2 entries/),
    ).toBeTruthy();
    expect(
      (screen.getByLabelText("When") as HTMLSelectElement).value,
    ).toBe(String(24 * 7));
  });

  it("filters by action and who, and Clear goes back to all time with no filters", async () => {
    m.auditLog.mockResolvedValue({ entries: [entry(1)], nextBefore: undefined });
    m.verifyAudit.mockResolvedValue({ verified: true, rows_checked: 1 });
    page();
    await screen.findByText("enabled=true, version=1");
    await screen.findByRole("option", { name: "device.retire" });
    fireEvent.change(screen.getByLabelText("Action"), {
      target: { value: "device.retire" },
    });
    await waitFor(() =>
      expect(m.auditLog.mock.calls.at(-1)![0]!.action).toBe("device.retire"),
    );
    fireEvent.change(screen.getByLabelText("Who"), {
      target: { value: "a@b.c" },
    });
    await waitFor(() =>
      expect(m.auditLog.mock.calls.at(-1)![0]!.actor).toBe("a@b.c"),
    );
    fireEvent.click(screen.getByRole("button", { name: /Clear/ }));
    await waitFor(() => {
      const q = m.auditLog.mock.calls.at(-1)![0]!;
      expect(q.since).toBeUndefined();
      expect(q.action).toBeUndefined();
      expect(q.actor).toBeUndefined();
    });
  });

  it("loads older entries by seq cursor", async () => {
    const full = Array.from({ length: 100 }, (_, i) => entry(200 - i));
    m.auditLog
      .mockResolvedValueOnce({ entries: full, nextBefore: 101 })
      .mockResolvedValueOnce({ entries: [entry(100)], nextBefore: undefined });
    m.verifyAudit.mockResolvedValue({ verified: true, rows_checked: 200 });
    page();
    fireEvent.click(await screen.findByRole("button", { name: /Load older/ }));
    await waitFor(() =>
      expect(m.auditLog.mock.calls.at(-1)![0]!.before).toBe(101),
    );
    expect(await screen.findByText("enabled=true, version=100")).toBeTruthy();
  });

  it("says loudly when the chain is broken", async () => {
    m.auditLog.mockResolvedValue({ entries: [entry(1)], nextBefore: undefined });
    m.verifyAudit.mockResolvedValue({
      verified: false,
      rows_checked: 7,
      detail: "row 8 hash mismatch",
    });
    page();
    expect(
      await screen.findByText(/The hash chain does not verify after 7 entries: row 8 hash mismatch/),
    ).toBeTruthy();
  });

  it("Verify chain re-reads both the list and the chain", async () => {
    m.auditLog.mockResolvedValue({ entries: [entry(1)], nextBefore: undefined });
    m.verifyAudit.mockResolvedValue({ verified: true, rows_checked: 1 });
    page();
    await screen.findByText("enabled=true, version=1");
    fireEvent.click(screen.getByRole("button", { name: /Verify chain/ }));
    await waitFor(() => {
      expect(m.auditLog).toHaveBeenCalledTimes(2);
      expect(m.verifyAudit).toHaveBeenCalledTimes(2);
    });
  });

  it("shows the server's error", async () => {
    m.auditLog.mockRejectedValue(new Error("audit store down"));
    m.verifyAudit.mockResolvedValue({ verified: true, rows_checked: 0 });
    page();
    expect(await screen.findByText("audit store down")).toBeTruthy();
  });

  it("opens a row to its entry, and All for this target filters by it", async () => {
    m.auditLog.mockResolvedValue({ entries: [entry(2), entry(1)], nextBefore: undefined });
    m.verifyAudit.mockResolvedValue({ verified: true, rows_checked: 2 });
    page();
    await screen.findByText("enabled=true, version=2");
    fireEvent.click(screen.getByRole("button", { name: "Show entry #2" }));
    expect(screen.getByText("#2")).toBeTruthy();
    expect(screen.getByText("Links to #1")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "All for this target" }));
    await waitFor(() => {
      const q = m.auditLog.mock.calls.at(-1)![0]!;
      expect(q.target_type).toBe("policy");
      expect(q.target_id).toBe("p-2");
    });
  });
});

describe("Audit log on a phone", () => {
  it("opens an entry from the phone list to its chain, Copy JSON and All for this target", async () => {
    vi.stubGlobal(
      "matchMedia",
      (query: string) =>
        ({
          // Every phone query matches: the list below 768 px.
          matches: /max-width/.test(query),
          media: query,
          addEventListener: () => {},
          removeEventListener: () => {},
          addListener: () => {},
          removeListener: () => {},
        }) as unknown as MediaQueryList,
    );
    m.auditLog.mockResolvedValue({ entries: [entry(2), entry(1)], nextBefore: undefined });
    m.verifyAudit.mockResolvedValue({ verified: true, rows_checked: 2 });
    page();
    const list = await screen.findByRole("list", { name: "Audit entries" });
    expect(screen.queryByRole("table")).toBeNull();
    // No browser bullets or 40 px indent: the lists are the cards' own.
    for (const ul of [list, ...Array.from(list.querySelectorAll("ul"))]) {
      expect(ul.className).toMatch(/\blist-none\b/);
      expect(ul.className).toMatch(/\bp-0\b/);
    }
    const show = screen.getByRole("button", { name: "Show entry #2" });
    expect(show.getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByText("Links to #1")).toBeNull();
    fireEvent.click(show);
    expect(
      screen.getByRole("button", { name: "Hide entry #2" }).getAttribute("aria-expanded"),
    ).toBe("true");
    expect(screen.getByText("Links to #1")).toBeTruthy();
    expect(screen.getByRole("button", { name: /Copy JSON/ })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "All for this target" }));
    await waitFor(() => {
      const q = m.auditLog.mock.calls.at(-1)![0]!;
      expect(q.target_type).toBe("policy");
      expect(q.target_id).toBe("p-2");
    });
    vi.unstubAllGlobals();
  });
});

describe("auditCsv", () => {
  it("writes one row per entry with its hash, quoting what needs it", () => {
    const csv = auditCsv([
      entry(3, { actor: undefined, detail: { note: "a, b" } }),
      entry(4, { action: "=HYPERLINK(1)" }),
    ]);
    const lines = csv.trim().split("\n");
    expect(lines[0]).toBe("seq,occurred_at,actor,action,target_type,target_id,detail,row_hash");
    expect(lines[1]).toContain(',"{""note"":""a, b""}",hash-3');
    expect(lines[2]).toContain(",'=HYPERLINK(1),");
  });
});
