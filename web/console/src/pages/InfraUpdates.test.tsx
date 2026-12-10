// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SessionInfo } from "../lib/api";
import {
  canDecide,
  infraApi,
  progress,
  waitingFor,
  type InfraChange,
} from "../lib/infraPatch";
import { InfraUpdates } from "./InfraUpdates";

const now = new Date().toISOString();

const change = (over: Partial<InfraChange> = {}): InfraChange => ({
  id: "c1",
  category: "database",
  title: "PostgreSQL 16.3",
  product: "postgresql",
  target_version: "16.3",
  status: "waiting",
  reason: "CVE-2024-4317 fixed in 16.3",
  requested_by: "alice@example.com",
  requested_by_id: "u-alice",
  approved_by: "bob@example.com",
  recovery: {
    method: "Restore from the verified backup",
    limitations: "Writes after the backup are lost",
    automated: false,
  },
  plan: [
    {
      index: 0,
      kind: "script",
      op: "patch",
      title: "Patch pg-r1",
      stage: 0,
      state: "ok",
    },
    {
      index: 1,
      kind: "stage_gate",
      title: "First unit done",
      stage: 0,
      state: "waiting_operator",
    },
    {
      index: 2,
      kind: "script",
      op: "patch",
      title: "Patch pg-primary",
      stage: 1,
      state: "pending",
    },
  ],
  current_step: 1,
  steps_done: 1,
  steps_total: 3,
  window_name: "Sunday night",
  error: "",
  created_at: now,
  ...over,
});

const session = (role: string, user_id = "u-bob") =>
  ({ role, user_id }) as unknown as SessionInfo;

function renderAt(path: string, s: SessionInfo) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route
          path="/infrastructure/:tab"
          element={<InfraUpdates session={s} onUnauthenticated={() => {}} />}
        />
      </Routes>
    </MemoryRouter>,
  );
}

describe("infrastructure update helpers", () => {
  it("never lets the requester decide their own change", () => {
    const c = change({ status: "pending_approval" });
    expect(canDecide(c, "u-alice", "admin")).toBe(false);
    expect(canDecide(c, "u-bob", "admin")).toBe(true);
    expect(canDecide(c, "u-bob", "analyst")).toBe(false);
    expect(canDecide(change(), "u-bob", "admin")).toBe(false);
  });

  it("says what a change waits for and how far it is", () => {
    expect(waitingFor(change())).toMatch(/first unit is done/);
    expect(progress(change())).toBe(33);
    expect(waitingFor(change({ status: "succeeded" }))).toBe("");
  });
});

describe("InfraUpdates page", () => {
  beforeEach(() => {
    vi.spyOn(infraApi, "summary").mockResolvedValue({
      categories: [
        {
          category: "database",
          assets: 3,
          current: 1,
          vulnerable: 2,
          unknown: 0,
          critical: 1,
          active_changes: 1,
        },
      ],
    });
    vi.spyOn(infraApi, "inventory").mockResolvedValue({
      assets: [
        {
          category: "database",
          product: "postgresql",
          host: "pg-r1",
          version: "16.2",
          source: "agent",
          status: "vulnerable",
          fixed_in: "16.3",
          cves: ["CVE-2024-4317"],
          severity: "high",
        },
      ],
    });
    vi.spyOn(infraApi, "targets").mockResolvedValue({ targets: [] });
    vi.spyOn(infraApi, "changes").mockResolvedValue({ changes: [change()] });
  });
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("shows compliance, the change's progress and continues past the gate", async () => {
    const act = vi
      .spyOn(infraApi, "act")
      .mockResolvedValue(change({ status: "running" }));
    renderAt("/infrastructure/database", session("admin"));
    expect(await screen.findByText("PostgreSQL 16.3")).toBeTruthy();
    expect(screen.getByText("CVE-2024-4317")).toBeTruthy();
    expect(screen.getByRole("progressbar").getAttribute("aria-valuenow")).toBe(
      "33",
    );
    expect(screen.getByText(/Restore from the verified backup/)).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", { name: "Continue to the rest" }),
    );
    await waitFor(() => expect(act).toHaveBeenCalledWith("c1", "continue", ""));
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
  });

  it("offers approval to a second person only, and no actions to an analyst", async () => {
    vi.spyOn(infraApi, "changes").mockResolvedValue({
      changes: [
        change({
          status: "pending_approval",
          approved_by: "",
          current_step: 0,
          steps_done: 0,
        }),
      ],
    });
    renderAt("/infrastructure/database", session("admin", "u-alice"));
    await screen.findByText("PostgreSQL 16.3");
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
    cleanup();
    renderAt("/infrastructure/database", session("admin", "u-bob"));
    expect(await screen.findByRole("button", { name: "Approve" })).toBeTruthy();
    cleanup();
    renderAt("/infrastructure/database", session("analyst", "u-carol"));
    await screen.findByText("PostgreSQL 16.3");
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Halt" })).toBeNull();
  });
});
