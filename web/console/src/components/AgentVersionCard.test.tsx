// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

vi.mock("../lib/agentUpdate", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/agentUpdate")>(
      "../lib/agentUpdate",
    );
  return {
    ...actual,
    agentUpdateApi: {
      status: vi.fn(),
      start: vi.fn(),
      promote: vi.fn(),
      halt: vi.fn(),
      rollback: vi.fn(),
      setAuto: vi.fn(),
    },
  };
});

import {
  agentUpdateApi,
  type AgentUpdateRow,
  type AgentUpdateStatus,
} from "../lib/agentUpdate";
import { AgentVersionCard } from "./AgentVersionCard";

const m = vi.mocked(agentUpdateApi);

const rings = [
  {
    ring: 0,
    name: "pilot",
    devices: 10,
    target: "1.2.0",
    versions: [
      { ring: 0, version: "1.2.0", devices: 4 },
      { ring: 0, version: "1.1.0", devices: 6 },
    ],
  },
  {
    ring: 4,
    name: "general",
    devices: 90,
    target: "",
    versions: [{ ring: 4, version: "1.1.0", devices: 90 }],
  },
];

const row: AgentUpdateRow = {
  id: "u-1",
  version: "1.2.0",
  previous_version: "1.1.0",
  rollback: false,
  ring: 0,
  ring_name: "pilot",
  status: "rolling",
  speed: "standard",
  auto_promote: true,
  started_at: "2026-11-24T08:00:00Z",
  ring_entered_at: "2026-11-24T08:00:00Z",
  files: {},
  rollback_to: "1.1.0",
};

const status = (s: Partial<AgentUpdateStatus> = {}): AgentUpdateStatus => ({
  configured: true,
  releases: [
    { version: "1.1.0", platforms: [] },
    { version: "1.2.0", platforms: [] },
  ],
  general_version: "1.1.0",
  recent: [],
  rings,
  states: [],
  ...s,
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Agent version", () => {
  it("shows each ring's versions and progress, and starts an update after one confirmation", async () => {
    m.status.mockResolvedValue(
      status({ rings: rings.map((r) => ({ ...r, target: "" })) }),
    );
    m.start.mockResolvedValue({ ...row });
    render(<AgentVersionCard isAdmin />);

    expect(await screen.findByText("4 on 1.2.0 · 6 on 1.1.0")).toBeTruthy();
    fireEvent.keyDown(screen.getByLabelText("Speed"), { key: "ArrowDown" });
    fireEvent.click(screen.getByRole("option", { name: "Cautious" }));
    fireEvent.click(screen.getByText("Update"));
    expect(m.start).not.toHaveBeenCalled();
    expect(
      screen.getByText(
        /its .deb, .rpm, .msi or .pkg through the system installer/,
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/package repository/)).toBeNull();
    fireEvent.click(screen.getByText("Update to 1.2.0"));
    await waitFor(() =>
      expect(m.start).toHaveBeenCalledWith("1.2.0", "cautious"),
    );
    expect(
      await screen.findByText(/now offered to the pilot ring/),
    ).toBeTruthy();
  });

  it("shows the active update's health, package installs apart, and its controls", async () => {
    m.status.mockResolvedValue(
      status({
        active: {
          ...row,
          assessment: {
            ring: 0,
            health: {
              ring: 0,
              devices: 10,
              on_version: 4,
              updating: 0,
              failed: 0,
              silent: 0,
              refused: 0,
              managed: 6,
              crashed_devices: 0,
              total_crashes: 0,
              verdict_timeouts: 0,
              others: 6,
              others_crashed: 0,
            },
            promote: false,
            unhealthy: false,
            soaked: false,
            soak_ends_at: "2026-11-24T09:00:00Z",
            awaiting_approval: false,
            reason: "soaking for another 40m0s",
          },
        },
        recent: [row],
        states: [{ state: "managed", target: "1.2.0", devices: 6 }],
      }),
    );
    m.promote.mockResolvedValue({ ring: 1, ring_name: "canary" });
    m.rollback.mockResolvedValue({ ...row, version: "1.1.0", rollback: true });
    render(<AgentVersionCard isAdmin />);

    expect(await screen.findByText("Not updating themselves")).toBeTruthy();
    expect(
      screen.getByText(/6 older package agents: install this version once/),
    ).toBeTruthy();
    expect(screen.getByText("4/10 on 1.2.0")).toBeTruthy();
    expect(screen.getByText(/Waiting: soaking/)).toBeTruthy();
    // No start while one is rolling.
    expect(screen.queryByText("Update")).toBeNull();

    // Promote asks first: the ring, the evidence, and a reason for the audit row.
    fireEvent.click(screen.getByText("Promote to the next ring"));
    const dialog = await screen.findByRole("dialog");
    expect(
      within(dialog).getAllByText(/Promote agent 1\.2\.0 to the/).length,
    ).toBeGreaterThan(0);
    expect(within(dialog).getByText(/run 1\.2\.0/)).toBeTruthy();
    expect(m.promote).not.toHaveBeenCalled();
    fireEvent.change(within(dialog).getByLabelText("Reason"), {
      target: { value: "pilot looks fine" },
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: /^Promote to/ }),
    );
    await waitFor(() =>
      expect(m.promote).toHaveBeenCalledWith("u-1", false, "pilot looks fine"),
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    // The on-page trigger is the outlined danger button; only the confirm's
    // own action carries the red Danger tint.
    const trigger = await screen.findByText("Roll back to 1.1.0");
    expect(trigger.className).toContain("border-destructive-border");
    expect(trigger.className).not.toContain("bg-intent-danger ");
    fireEvent.click(trigger);
    expect(m.rollback).not.toHaveBeenCalled();
    expect(screen.getByText(/1.2.0 is withdrawn/)).toBeTruthy();
    const confirm = screen.getAllByText("Roll back to 1.1.0").at(-1)!;
    expect(confirm.className).toContain("bg-intent-danger ");
    fireEvent.click(confirm);
    await waitFor(() => expect(m.rollback).toHaveBeenCalledWith("u-1"));
  });

  it("needs Promote anyway after a failed health check, and halts with a reason", async () => {
    m.status.mockResolvedValue(
      status({
        active: {
          ...row,
          assessment: {
            ring: 0,
            health: {
              ring: 0,
              devices: 10,
              on_version: 1,
              updating: 0,
              failed: 5,
              silent: 0,
              refused: 0,
              crashed_devices: 0,
              total_crashes: 0,
              verdict_timeouts: 0,
              others: 4,
              others_crashed: 0,
            },
            promote: false,
            unhealthy: true,
            soaked: false,
            soak_ends_at: "2026-11-24T09:00:00Z",
            awaiting_approval: false,
            reason:
              "5 of 6 devices that tried this version report the update failed",
          },
        },
        recent: [row],
      }),
    );
    m.halt.mockResolvedValue({ status: "halted", reason: "x" });
    m.promote.mockResolvedValue({ ring: 1, ring_name: "canary" });
    render(<AgentVersionCard isAdmin />);

    expect(await screen.findByText(/Failed its health check/)).toBeTruthy();
    expect(
      (screen.getByText("Promote to the next ring") as HTMLButtonElement)
        .disabled,
    ).toBe(true);
    fireEvent.click(screen.getByText("Promote anyway"));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/recorded as an override/)).toBeTruthy();
    fireEvent.change(within(dialog).getByLabelText("Reason"), {
      target: { value: "the failures are a known proxy issue" },
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Promote anyway" }),
    );
    await waitFor(() =>
      expect(m.promote).toHaveBeenCalledWith(
        "u-1",
        true,
        "the failures are a known proxy issue",
      ),
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    fireEvent.click(screen.getByText("Halt this update"));
    fireEvent.change(screen.getByLabelText("What did you see?"), {
      target: { value: "finance laptops not coming back" },
    });
    fireEvent.click(screen.getByText("Halt"));
    await waitFor(() =>
      expect(m.halt).toHaveBeenCalledWith(
        "u-1",
        "finance laptops not coming back",
      ),
    );
  });

  it("is read-only without an admin role, and says when the server has nothing to offer", async () => {
    m.status.mockResolvedValue(status({ configured: false, releases: [] }));
    render(<AgentVersionCard isAdmin={false} />);
    expect(await screen.findByText(/no agent releases to offer/)).toBeTruthy();
    expect(screen.queryByText("Update")).toBeNull();
  });

  it("turns automatic agent updates on and says what starts next", async () => {
    m.status.mockResolvedValue(
      status({
        auto: { enabled: false },
        auto_next: { version: "1.2.0", starts: false, interval_seconds: 300 },
      }),
    );
    m.setAuto.mockResolvedValue({ enabled: true });
    render(<AgentVersionCard isAdmin />);

    expect(
      await screen.findByText(
        /Automatic agent updates are off. 1.2.0 is available/,
      ),
    ).toBeTruthy();
    const sw = screen.getByRole("switch") as HTMLInputElement;
    expect(sw.checked).toBe(false);
    m.status.mockResolvedValue(
      status({
        auto: { enabled: true },
        auto_next: { version: "1.2.0", starts: true, interval_seconds: 300 },
      }),
    );
    fireEvent.click(sw);
    await waitFor(() => expect(m.setAuto).toHaveBeenCalledWith(true));
    expect(
      await screen.findByText(
        /1.2.0 starts in the pilot ring within 5 minutes/,
      ),
    ).toBeTruthy();
  });

  it("does not let a non-admin change automatic updates", async () => {
    m.status.mockResolvedValue(status({ auto: { enabled: true } }));
    render(<AgentVersionCard isAdmin={false} />);
    const sw = (await screen.findByRole("switch")) as HTMLInputElement;
    expect(sw.disabled).toBe(true);
  });
});
