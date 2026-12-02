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
      auditActions: vi.fn(async () => ["policy.enable", "device.retire"]),
    },
  };
});
vi.mock("../lib/api-p8", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p8")>("../lib/api-p8");
  return {
    ...actual,
    auditP8Api: {
      ...actual.auditP8Api,
      list: vi.fn(),
      stats: vi.fn(),
      verify: vi.fn(),
      actors: vi.fn(async () => [] as string[]),
    },
  };
});

import { api, type AuditEntry } from "../lib/api";
import { auditP8Api, type AuditStats } from "../lib/api-p8";

// Radix measures an open popover; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};
import { Audit, auditCsv, clientName, diffLines } from "./Audit";

const m = vi.mocked(auditP8Api);
const ma = vi.mocked(api);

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
  prev_hash: `hash-${seq - 1}`,
  hash_version: 2,
  actor_role: "owner",
  ip: "203.0.113.9",
  user_agent:
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36",
  result: "success",
  sensitive: true,
  ...over,
});

const stats = (over: Partial<AuditStats> = {}): AuditStats => ({
  since: "",
  entries: 1284,
  actors: 2,
  sensitive: 9,
  total: 1284,
  head_seq: 200,
  last_verification: {
    verified_at: new Date().toISOString(),
    verified: true,
    rows_checked: 200,
    head_seq: 200,
    verified_by: "owner@acme.example",
  },
  ...over,
});

const listed = (
  entries: AuditEntry[],
  more: Partial<{ nextBefore: number; nextAfter: number }> = {},
) => ({ entries, nextBefore: undefined, nextAfter: undefined, ...more });

const lastFilter = () => m.list.mock.calls.at(-1)![0]!;
const lastPage = () => m.list.mock.calls.at(-1)![1] ?? {};

const page = (role = "owner", path = "/audit") =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Audit session={session(role)} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Audit log", () => {
  it("names targets, counts the whole range and offers every actor in the log (AUD-2/3/4)", async () => {
    const iid = "01a21243-cb20-7000-8000-000000000002";
    m.actors.mockResolvedValue(["someone.old@acme.example"]);
    m.list.mockResolvedValue({
      ...listed([
        entry(2, {
          action: "incident.assign",
          target_type: "incident",
          target_id: iid,
          detail: {},
        }),
      ]),
      names: { [iid]: "INC-0006" },
      total: 1240,
      totalCapped: false,
    });
    m.stats.mockResolvedValue(stats());
    page();
    expect(await screen.findByText("incident · INC-0006")).toBeTruthy();
    expect(lastPage().count).toBe(true);
    expect(screen.getByText(/of 1,240 entries/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Actor/ }));
    expect(await screen.findByText("someone.old@acme.example")).toBeTruthy();
  });

  it("refuses an analyst with the governance note and reads nothing", () => {
    page("analyst");
    expect(
      screen.getByText(
        /Reading the audit log requires an admin or auditor role/,
      ),
    ).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Verify chain/ })).toBeNull();
    expect(screen.queryByText(/Export CSV/)).toBeNull();
    expect(m.list).not.toHaveBeenCalled();
  });

  it("opens on the last 7 days with the server's stats, role, IP, result and the sensitive marker", async () => {
    m.list.mockResolvedValue(
      listed([
        entry(2),
        entry(1, {
          actor: undefined,
          actor_role: undefined,
          ip: undefined,
          action: "retention.swept",
          detail: undefined,
          sensitive: false,
        }),
      ]),
    );
    m.stats.mockResolvedValue(stats());
    page();
    await screen.findByText("Enabled: yes · Version: 2");
    expect(lastFilter().since).toBeTruthy();
    expect(lastPage().limit).toBe(100);
    expect(screen.getByText("1,284")).toBeTruthy();
    expect(screen.getByText("people active")).toBeTruthy();
    expect(screen.getByText("sensitive changes")).toBeTruthy();
    expect(screen.getByText("Owner")).toBeTruthy();
    expect(screen.getByText("DSS ONE")).toBeTruthy();
    expect(screen.getAllByText("203.0.113.9").length).toBe(1);
    expect(screen.getAllByText("Success").length).toBe(2);
    expect(screen.getAllByText("Sensitive").length).toBe(1);
    expect(await screen.findByText(/Hash chain verified at/)).toBeTruthy();
    // A check from today is shown, not re-run.
    expect(m.verify).not.toHaveBeenCalled();
    expect((screen.getByLabelText("When") as HTMLSelectElement).value).toBe(
      String(24 * 7),
    );
  });

  it("runs and records a chain check when none is recent", async () => {
    m.list.mockResolvedValue(listed([entry(1)]));
    m.stats.mockResolvedValue(stats({ last_verification: undefined }));
    m.verify.mockResolvedValue({
      verified: true,
      rows_checked: 1,
      head_seq: 1,
      verified_at: new Date().toISOString(),
    });
    page();
    await waitFor(() => expect(m.verify).toHaveBeenCalledTimes(1));
  });

  it("sends every filter to the server: several action types, actor, result and search", async () => {
    m.list.mockResolvedValue(listed([entry(1)]));
    m.stats.mockResolvedValue(stats());
    ma.auditActions.mockResolvedValue([
      "device.retire",
      "policy.enable",
      "retention.configure",
    ]);
    page();
    await screen.findByText("Enabled: yes · Version: 1");
    fireEvent.click(screen.getByRole("button", { name: /^Action type/ }));
    fireEvent.click(
      await screen.findByRole("checkbox", { name: "device.retire" }),
    );
    fireEvent.click(
      screen.getByRole("checkbox", { name: "retention.configure" }),
    );
    await waitFor(() =>
      expect(lastFilter().actions).toEqual([
        "device.retire",
        "retention.configure",
      ]),
    );
    fireEvent.keyDown(document.activeElement ?? document.body, {
      key: "Escape",
    });
    await waitFor(() =>
      expect(
        screen.queryByRole("checkbox", { name: "device.retire" }),
      ).toBeNull(),
    );
    fireEvent.click(screen.getByRole("button", { name: /^Actor/ }));
    fireEvent.change(await screen.findByLabelText("Who"), {
      target: { value: "a@b.c" },
    });
    await waitFor(() => expect(lastFilter().actor).toBe("a@b.c"));
    fireEvent.keyDown(document.activeElement ?? document.body, {
      key: "Escape",
    });
    fireEvent.change(screen.getByRole("searchbox", { name: "Search" }), {
      target: { value: "203.0.113" },
    });
    await waitFor(() => expect(lastFilter().q).toBe("203.0.113"), {
      timeout: 2000,
    });
    fireEvent.click(screen.getByRole("button", { name: /^Reset/ }));
    await waitFor(() => {
      const f = lastFilter();
      expect(f.actions).toEqual([]);
      expect(f.actor).toBeUndefined();
      expect(f.q).toBeUndefined();
      expect(f.since).toBeTruthy();
    });
  });

  it("asks the server for oldest first, so the order covers the whole log", async () => {
    m.list.mockResolvedValue(listed([entry(2), entry(1)]));
    m.stats.mockResolvedValue(stats());
    page();
    await screen.findByText("Enabled: yes · Version: 2");
    const cells = () =>
      Array.from(document.querySelectorAll('tbody td[data-col="seq"]')).map(
        (c) => c.textContent,
      );
    expect(cells()).toEqual(["#2", "#1"]);
    fireEvent.click(screen.getByRole("button", { name: /^Time/ }));
    await waitFor(() => expect(lastPage().order).toBe("asc"));
  });

  it("opens on a target given in the address, over all time", async () => {
    m.list.mockResolvedValue(listed([entry(1)]));
    m.stats.mockResolvedValue(stats());
    page("owner", "/audit?target_type=remote_session&target_id=rs-1");
    await screen.findByText("Enabled: yes · Version: 1");
    const f = m.list.mock.calls[0]![0]!;
    expect(f.target_type).toBe("remote_session");
    expect(f.target_id).toBe("rs-1");
    expect(f.since).toBeUndefined();
  });

  it("pages 25 rows at a time and reads older entries by seq cursor on the last page", async () => {
    const full = Array.from({ length: 100 }, (_, i) => entry(200 - i));
    m.list
      .mockResolvedValueOnce(listed(full, { nextBefore: 101 }))
      .mockResolvedValueOnce(listed([entry(100)]));
    m.stats.mockResolvedValue(stats());
    page();
    await screen.findByText(/Showing 1–25 of 100\+/);
    fireEvent.click(screen.getByRole("button", { name: "Last loaded page" }));
    expect(await screen.findByText(/Showing 76–100 of 100\+/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Load older entries" }));
    await waitFor(() => expect(lastPage().before).toBe(101));
    expect(await screen.findByText("Enabled: yes · Version: 100")).toBeTruthy();
  });

  it("says loudly when the chain is broken", async () => {
    m.list.mockResolvedValue(listed([entry(1)]));
    m.stats.mockResolvedValue(
      stats({
        last_verification: {
          verified_at: new Date().toISOString(),
          verified: false,
          rows_checked: 7,
          head_seq: 7,
          detail: "row 8 hash mismatch",
        },
      }),
    );
    page();
    expect(
      await screen.findByText(
        /The hash chain does not verify after #7: row 8 hash mismatch/,
      ),
    ).toBeTruthy();
    expect(screen.getByText("Broken")).toBeTruthy();
  });

  it("Verify chain records a check and re-reads the list and the stats", async () => {
    m.list.mockResolvedValue(listed([entry(1)]));
    m.stats.mockResolvedValue(stats());
    m.verify.mockResolvedValue({
      verified: true,
      rows_checked: 200,
      head_seq: 200,
      verified_at: new Date().toISOString(),
    });
    page();
    await screen.findByText("Enabled: yes · Version: 1");
    fireEvent.click(screen.getByRole("button", { name: /Verify chain/ }));
    await waitFor(() => {
      expect(m.verify).toHaveBeenCalledTimes(1);
      expect(m.list).toHaveBeenCalledTimes(2);
      expect(m.stats).toHaveBeenCalledTimes(2);
    });
  });

  it("exports the current filters from the server", async () => {
    m.list.mockResolvedValue(listed([entry(1)]));
    m.stats.mockResolvedValue(stats());
    page(
      "auditor",
      "/audit?action=policy.enable&action=device.retire&result=denied",
    );
    await screen.findByText("Enabled: yes · Version: 1");
    const link = screen.getByText("Export CSV").closest("a")!;
    const href = link.getAttribute("href")!;
    expect(href).toMatch(/^\/api\/v1\/audit\/export\.csv\?/);
    expect(href).toContain("action=policy.enable&action=device.retire");
    expect(href).toContain("result=denied");
  });

  it("shows the server's error", async () => {
    m.list.mockRejectedValue(new Error("audit store down"));
    m.stats.mockResolvedValue(stats());
    page();
    expect(await screen.findByText("audit store down")).toBeTruthy();
  });

  it("opens a row to before → after, both hashes and the client, and All for this target filters by it", async () => {
    m.list.mockResolvedValue(
      listed([
        entry(2, {
          action: "retention.configure",
          detail: { event_days: { from: 180, to: 400 } },
          before: { event_days: 180, evidence_days: 90 },
          after: { event_days: 400, evidence_days: 90 },
          target_type: "tenant",
          target_id: "t",
        }),
        entry(1),
      ]),
    );
    m.stats.mockResolvedValue(stats());
    page();
    await screen.findByText("180 → 400 days");
    fireEvent.click(screen.getByRole("button", { name: "Show entry #2" }));
    expect(screen.getByText("Before → after")).toBeTruthy();
    expect(screen.getByText("+1")).toBeTruthy();
    expect(screen.getByText("−1")).toBeTruthy();
    expect(document.querySelectorAll('[data-sign="+"]').length).toBe(1);
    expect(screen.getByText("Links to #1")).toBeTruthy();
    expect(screen.getByText("Previous hash")).toBeTruthy();
    expect(screen.getByText("Chrome 131 · Windows")).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", { name: "All for this target" }),
    );
    await waitFor(() => {
      expect(lastFilter().target_type).toBe("tenant");
      expect(lastFilter().target_id).toBe("t");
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
    m.list.mockResolvedValue(
      listed([entry(2), entry(1, { result: "denied" })]),
    );
    m.stats.mockResolvedValue(stats());
    page();
    const list = await screen.findByRole("list", { name: "Audit entries" });
    expect(screen.queryByRole("table")).toBeNull();
    // No browser bullets or 40 px indent: the lists are the cards' own.
    for (const ul of [list, ...Array.from(list.querySelectorAll("ul"))]) {
      expect(ul.className).toMatch(/\blist-none\b/);
      expect(ul.className).toMatch(/\bp-0\b/);
    }
    // A refusal shows its result on the card's first line.
    expect(screen.getByText("Denied")).toBeTruthy();
    const show = screen.getByRole("button", { name: "Show entry #2" });
    expect(show.getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByText("Links to #1")).toBeNull();
    fireEvent.click(show);
    expect(
      screen
        .getByRole("button", { name: "Hide entry #2" })
        .getAttribute("aria-expanded"),
    ).toBe("true");
    expect(screen.getByText("Links to #1")).toBeTruthy();
    expect(screen.getByRole("button", { name: /Copy JSON/ })).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", { name: "All for this target" }),
    );
    await waitFor(() => {
      expect(lastFilter().target_type).toBe("policy");
      expect(lastFilter().target_id).toBe("p-2");
    });
    vi.unstubAllGlobals();
  });
});

describe("diffLines and clientName", () => {
  it("marks removed and added values and keeps unchanged ones as context", () => {
    const lines = diffLines({ a: 1, b: 2 }, { a: 1, b: 3, c: true });
    expect(lines.filter((l) => l.sign === "-").map((l) => l.text)).toEqual([
      '  "b": 2,',
    ]);
    expect(lines.filter((l) => l.sign === "+").map((l) => l.text)).toEqual([
      '  "b": 3,',
      '  "c": true',
    ]);
    expect(lines.filter((l) => l.sign === " ").length).toBe(3);
  });
  it("names common clients and leaves the rest as recorded", () => {
    expect(
      clientName(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_1) AppleWebKit/605 Version/17.1 Safari/605",
      ),
    ).toBe("Safari 17 · macOS");
    expect(clientName("curl/8.4")).toBe("curl/8.4");
    expect(clientName(undefined)).toBe("");
  });
});

describe("auditCsv", () => {
  it("writes one row per entry with its hash, quoting what needs it", () => {
    const csv = auditCsv([
      entry(3, { actor: undefined, detail: { note: "a, b" } }),
      entry(4, { action: "=HYPERLINK(1)" }),
    ]);
    const lines = csv.trim().split("\n");
    expect(lines[0]).toBe(
      "seq,occurred_at,actor,action,target_type,target_id,detail,row_hash",
    );
    expect(lines[1]).toContain(',"{""note"":""a, b""}",hash-3');
    expect(lines[2]).toContain(",'=HYPERLINK(1),");
  });
});
