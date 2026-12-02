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

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      rolloutStatus: vi.fn(),
      deviceGroups: vi.fn(),
      rolloutWindow: vi.fn(),
      agentRollout: vi.fn(),
      agentVersions: vi.fn(),
      promoteRollout: vi.fn(),
      promoteRolloutThroughRings: vi.fn(),
      haltRollout: vi.fn(),
      pauseRollout: vi.fn(),
      resumeRollout: vi.fn(),
      rollbackRollout: vi.fn(),
    },
  };
});
// The agent-version card is its own component with its own tests.
// gaps-p5: no moves recorded yet, so the history is the per-rollout list;
// the device detail and gates read nothing.
vi.mock("../lib/api-p5", () => ({
  rolloutHistory: () =>
    Promise.resolve({ moves: [], total: 0, limit: 6, offset: 0 }),
  rolloutDevices: () => Promise.reject(new Error("not in this test")),
  ringGates: () => Promise.reject(new Error("not in this test")),
  setRingGate: () => Promise.reject(new Error("not in this test")),
}));
vi.mock("../components/AgentVersionCard", () => ({
  AgentVersionCard: () => null,
}));

import { api, type RolloutStatus } from "../lib/api";
import { Rollout } from "./Rollout";

// Radix measures an open tooltip; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

type Mock = ReturnType<typeof vi.fn>;
const mocked = api as unknown as {
  rolloutStatus: Mock;
  deviceGroups: Mock;
  rolloutWindow: Mock;
  promoteRollout: Mock;
  promoteRolloutThroughRings: Mock;
  haltRollout: Mock;
  pauseRollout: Mock;
  resumeRollout: Mock;
  rollbackRollout: Mock;
};

const rings = [
  { ring: 0, name: "pilot", devices: 2, pinned: 2 },
  { ring: 1, name: "canary", devices: 3, pinned: 0 },
  { ring: 2, name: "early", devices: 0, pinned: 0 },
  { ring: 3, name: "broad", devices: 8, pinned: 0 },
  { ring: 4, name: "general", devices: 4, pinned: 0 },
];

const row = {
  id: "r-3",
  bundle_id: "b-3",
  bundle_version: 3,
  ring: 1,
  ring_name: "canary",
  status: "rolling" as const,
  rollback_to: 2,
  started_at: "2026-11-26T08:00:00Z",
  ring_entered_at: "2026-11-26T09:00:00Z",
  auto_promote: true,
};

const health = {
  ring: 1,
  devices: 3,
  reporting: 3,
  on_version: 2,
  total_crashes: 0,
  crashed_devices: 0,
  verdict_timeouts: 0,
  max_rss_bytes: 16 << 20,
  avg_cpu_percent: 0.4,
};

function status(over: Partial<RolloutStatus> = {}): RolloutStatus {
  return {
    active: row,
    rolling: [
      {
        ...row,
        assessment: {
          ring: 1,
          health,
          promote: true,
          reason: "ready",
          soaked: true,
        },
      },
    ],
    rings,
    recent: [
      row,
      {
        ...row,
        id: "r-2",
        bundle_version: 2,
        status: "complete",
        rollback_to: undefined,
      },
    ],
    enforcement: { disabled: false },
    can_promote: true,
    ...over,
  } as RolloutStatus;
}

const owner = {
  user_id: "u",
  tenant_id: "t",
  email: "o@x.example",
  role: "owner",
  may_view_evidence: false,
};

function renderPage(session = owner) {
  return render(
    <MemoryRouter>
      <Rollout session={session} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );
}

beforeEach(() => {
  mocked.rolloutStatus.mockResolvedValue(status());
  mocked.deviceGroups.mockResolvedValue([]);
  mocked.rolloutWindow.mockResolvedValue({
    enabled: false,
    start_minute: 0,
    end_minute: 1440,
    days: 127,
    timezone: "UTC",
    open_now: true,
  });
  mocked.haltRollout.mockResolvedValue({});
  mocked.promoteRollout.mockResolvedValue({ ring_name: "early" });
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Rollout page", () => {
  it("draws the stat band, every ring and the history from the status", async () => {
    renderPage();
    expect(await screen.findByText("Bundle v3 pipeline")).toBeTruthy();
    const band = screen.getByRole("group", { name: "Page summary" });
    expect(within(band).getByText("bundle at the canary ring")).toBeTruthy();
    expect(within(band).getByText("2/3")).toBeTruthy();
    // Devices in early, broad and general: rings it has not reached yet.
    expect(within(band).getByText("devices not offered v3 yet")).toBeTruthy();
    for (const label of [
      "pilot · 2 devices (12%)",
      "canary · 3 devices (18%)",
      "early · 0 devices (0%)",
      "broad · 8 devices (47%)",
      "general · 4 devices (24%)",
    ])
      expect(screen.getByText(label)).toBeTruthy();
    // The current ring carries its health checklist.
    expect(screen.getByText("Agents that crashed")).toBeTruthy();
    expect(await screen.findByText("Rollout history")).toBeTruthy();
    expect(screen.getByText("every ring")).toBeTruthy();
    expect(screen.getByText("complete")).toBeTruthy();
  });

  it("promotes from the header only after a confirm that names the ring, the devices and the rollback, with a reason (FL-5)", async () => {
    renderPage();
    fireEvent.click(
      await screen.findByRole("button", { name: /Promote to early/ }),
    );
    // Nothing moved yet: the confirm says what will happen.
    expect(mocked.promoteRollout).not.toHaveBeenCalled();
    const dialog = await screen.findByRole("dialog");
    expect(dialog.textContent).toContain(
      "Promote bundle v3 to the early ring?",
    );
    expect(dialog.textContent).toContain("No device is in that ring yet");
    expect(dialog.textContent).toContain("You can roll it back");
    const confirm = within(dialog).getByRole("button", {
      name: "Promote to early",
    });
    expect((confirm as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(within(dialog).getByLabelText("Reason"), {
      target: { value: "canary looks clean" },
    });
    fireEvent.click(confirm);
    await waitFor(() =>
      expect(mocked.promoteRollout).toHaveBeenCalledWith(
        "r-3",
        false,
        "canary looks clean",
      ),
    );
    expect(
      await screen.findByText("Bundle v3 is now at the early ring."),
    ).toBeTruthy();
  });

  it("shows a promote held for a second person as a warning, not a success", async () => {
    mocked.promoteRollout.mockResolvedValue({
      approval_id: "a-1",
      status: "pending",
    });
    renderPage();
    fireEvent.click(
      await screen.findByRole("button", { name: /Promote to early/ }),
    );
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText("Reason"), {
      target: { value: "ready" },
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Promote to early" }),
    );
    const held = await screen.findByText(/waits for a second Owner or Admin/);
    expect(held.closest(".bg-tone-warning-bg")).toBeTruthy();
    expect(held.closest(".bg-tone-success-bg")).toBeNull();
    expect(screen.queryByText(/is now at the/)).toBeNull();
  });

  it("halts through the ⋯ menu only with a reason, and says a halt cannot be resumed", async () => {
    renderPage();
    const more = await screen.findByRole("button", {
      name: "More rollout actions",
    });
    await act(async () => {
      fireEvent.pointerDown(more, { button: 0, pointerType: "mouse" });
    });
    fireEvent.click(
      await screen.findByRole("menuitem", { name: /Halt this rollout/ }),
    );
    const field = await screen.findByLabelText(/What did you see\?/);
    const dialog = field.closest("[role=dialog]") as HTMLElement;
    // One-way, and it points at Pause for a temporary stop (round 6).
    expect(dialog.textContent).toMatch(/one-way emergency stop/);
    expect(dialog.textContent).toMatch(/a halt cannot be resumed/);
    expect(dialog.textContent).toMatch(/use Pause instead/);
    const haltBtn = within(dialog).getByRole("button", {
      name: "Halt",
    }) as HTMLButtonElement;
    expect(haltBtn.disabled).toBe(true);
    fireEvent.submit(field.closest("form")!);
    expect(mocked.haltRollout).not.toHaveBeenCalled();
    fireEvent.change(field, { target: { value: "agents restarting" } });
    expect(haltBtn.disabled).toBe(false);
    fireEvent.submit(field.closest("form")!);
    await waitFor(() =>
      expect(mocked.haltRollout).toHaveBeenCalledWith(
        "r-3",
        "agents restarting",
      ),
    );
  });

  it("asks for a reason before rolling back", async () => {
    mocked.rollbackRollout.mockResolvedValue({ version: 4, restored_from: 2 });
    renderPage();
    fireEvent.click(
      await screen.findByRole("button", { name: /Roll back to v2/ }),
    );
    const confirm = await screen.findByRole("button", {
      name: "Roll back to v2",
    });
    expect((confirm as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Reason"), {
      target: { value: "agents restarting" },
    });
    fireEvent.click(confirm);
    await waitFor(() =>
      expect(mocked.rollbackRollout).toHaveBeenCalledWith(
        "r-3",
        "agents restarting",
      ),
    );
  });

  it("keeps one promote button while a ring waits for reporting devices", async () => {
    mocked.rolloutStatus.mockResolvedValue(
      status({
        rolling: [
          {
            ...row,
            assessment: {
              ring: 1,
              health,
              promote: false,
              reason: "waiting",
              soaked: true,
              awaiting_devices: true,
              reporting_needed: 2,
            },
          },
        ],
      }),
    );
    renderPage();
    expect(
      await screen.findByRole("button", { name: /Promote now/ }),
    ).toBeTruthy();
    expect(
      screen.queryByRole("button", { name: /Promote to early/ }),
    ).toBeNull();
  });

  it("says a bundle a newer publish stopped is stopped, not superseded, until the newer one reaches it", async () => {
    mocked.rolloutStatus.mockResolvedValue(
      status({
        recent: [
          row,
          {
            ...row,
            id: "r-2",
            bundle_version: 2,
            ring: 3,
            ring_name: "broad",
            status: "stopped",
            rollback_to: undefined,
          },
        ],
      }),
    );
    renderPage();
    expect(await screen.findByText("stopped widening")).toBeTruthy();
    expect(screen.queryByText("superseded by a newer bundle")).toBeNull();
  });

  it("does not promise automatic promotion from an empty pilot ring (FL-6)", async () => {
    const pilot = {
      ...row,
      ring: 0,
      ring_name: "pilot",
      ring_entered_at: new Date().toISOString(),
    };
    mocked.rolloutStatus.mockResolvedValue(
      status({
        active: pilot,
        rings: [{ ...rings[0]!, devices: 0, pinned: 0 }, ...rings.slice(1)],
        rolling: [
          {
            ...pilot,
            assessment: {
              ring: 0,
              health: {
                ...health,
                ring: 0,
                devices: 0,
                reporting: 0,
                on_version: 0,
              },
              promote: false,
              reason: "soaking for another 18 min",
              soaked: false,
              reporting_needed: 2,
            },
          },
        ],
      }),
    );
    renderPage();
    const card = (await screen.findByText(/Next ring ·/)).closest("section")!;
    expect(card.textContent).toContain("Next ring · By hand");
    expect(card.textContent).not.toContain("Promotes by itself");
    expect(card.textContent).not.toContain("soaking for another");
    expect(card.textContent).toContain(
      "The pilot ring has no devices to report (2 must), so it cannot promote by itself: an owner or admin must promote it.",
    );
    // One promote button, the card's; and the ring gates say the same.
    expect(
      within(card).getByRole("button", { name: /Promote now/ }),
    ).toBeTruthy();
    expect(
      screen.queryByRole("button", { name: /Promote to canary/ }),
    ).toBeNull();
  });

  it("offers Promote anyway when a gate failed after the soak", async () => {
    mocked.rolloutStatus.mockResolvedValue(
      status({
        rolling: [
          {
            ...row,
            assessment: {
              ring: 1,
              health,
              promote: false,
              reason: "health over threshold",
              soaked: true,
            },
          },
        ],
      }),
    );
    renderPage();
    const promote = await screen.findByRole("button", {
      name: /Promote to early/,
    });
    expect((promote as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Promote anyway" }));
    const dialog = await screen.findByRole("dialog");
    expect(dialog.textContent).toContain("recorded as an override");
    fireEvent.change(within(dialog).getByLabelText("Reason"), {
      target: { value: "crash is a known test machine" },
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Promote anyway" }),
    );
    await waitFor(() =>
      expect(mocked.promoteRollout).toHaveBeenCalledWith(
        "r-3",
        true,
        "crash is a known test machine",
      ),
    );
  });

  it("is read-only for an analyst", async () => {
    renderPage({ ...owner, role: "analyst" });
    expect(
      await screen.findByText(
        "Promoting, pausing, halting or rolling back a rollout requires an admin role.",
      ),
    ).toBeTruthy();
    expect(
      screen.queryByRole("button", { name: /Promote to early/ }),
    ).toBeNull();
    expect(
      screen.queryByRole("button", { name: "More rollout actions" }),
    ).toBeNull();
    expect(screen.queryByRole("button", { name: /Pause/ })).toBeNull();
  });

  it("pauses only after a confirm that says nothing moves and the soak stops, with a required reason", async () => {
    mocked.pauseRollout.mockResolvedValue({
      status: "paused",
      ring: 1,
      ring_name: "canary",
      reason: "x",
    });
    mocked.rolloutStatus.mockResolvedValue(
      status({
        rolling: [
          {
            ...row,
            assessment: {
              ring: 1,
              health,
              promote: false,
              reason: "soaking",
              soaked: false,
              soak_remaining_seconds: 1200,
            },
          },
        ],
      }),
    );
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Pause…" }));
    expect(mocked.pauseRollout).not.toHaveBeenCalled();
    const dialog = await screen.findByRole("dialog");
    expect(dialog.textContent).toContain("Pause bundle v3?");
    expect(dialog.textContent).toContain("Nothing is taken back");
    expect(dialog.textContent).toContain("soak clock stops with 20 min left");
    expect(dialog.textContent).toContain(
      "Resume continues from the canary ring",
    );
    const confirm = within(dialog).getByRole("button", {
      name: "Pause",
    }) as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
    fireEvent.change(within(dialog).getByLabelText("Reason"), {
      target: { value: "finance laptops slow" },
    });
    fireEvent.click(confirm);
    await waitFor(() =>
      expect(mocked.pauseRollout).toHaveBeenCalledWith(
        "r-3",
        "finance laptops slow",
      ),
    );
    expect(
      await screen.findByText(/Paused v3 at the canary ring/),
    ).toBeTruthy();
  });

  it("shows a paused rollout as Paused, with Resume from its ring instead of Promote", async () => {
    mocked.resumeRollout.mockResolvedValue({
      status: "rolling",
      ring: 1,
      ring_name: "canary",
    });
    const paused = {
      ...row,
      status: "paused" as const,
      paused_at: "2026-11-26T09:10:00Z",
      pause_reason: "finance laptops slow",
    };
    mocked.rolloutStatus.mockResolvedValue(
      status({
        active: paused,
        rolling: [
          {
            ...paused,
            assessment: {
              ring: 1,
              health,
              promote: false,
              reason: "paused at the canary ring",
              soaked: false,
              paused: true,
              soak_remaining_seconds: 1200,
            },
          },
        ],
        recent: [paused],
      }),
    );
    renderPage();
    expect((await screen.findAllByText("Paused")).length).toBeGreaterThan(0);
    expect(
      screen.queryByRole("button", { name: /Promote to early/ }),
    ).toBeNull();
    expect(screen.queryByRole("button", { name: "Pause…" })).toBeNull();
    expect(
      screen.getByText(/Paused at the canary ring \(finance laptops slow\)/),
    ).toBeTruthy();
    expect(screen.getByText(/stopped while paused, 20 min left/)).toBeTruthy();
    // The history row says paused too.
    expect(screen.getByText("paused")).toBeTruthy();

    fireEvent.click(
      screen.getByRole("button", { name: "Resume from canary…" }),
    );
    const dialog = await screen.findByRole("dialog");
    expect(dialog.textContent).toContain("Resume bundle v3?");
    expect(dialog.textContent).toContain(
      "continues from the canary ring, where it was paused",
    );
    const confirm = within(dialog).getByRole("button", {
      name: "Resume from canary",
    }) as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
    fireEvent.change(within(dialog).getByLabelText("Reason"), {
      target: { value: "vendor patch landed" },
    });
    fireEvent.click(confirm);
    await waitFor(() =>
      expect(mocked.resumeRollout).toHaveBeenCalledWith(
        "r-3",
        "vendor patch landed",
      ),
    );
    expect(
      await screen.findByText(/Resumed v3: it continues from the canary ring/),
    ).toBeTruthy();
  });

  it("shows a resume held for a second person as a warning, not a success", async () => {
    mocked.resumeRollout.mockResolvedValue({
      approval_id: "a-2",
      status: "pending",
    });
    const paused = {
      ...row,
      ring: 0,
      ring_name: "pilot",
      status: "paused" as const,
      paused_at: "2026-11-26T09:10:00Z",
    };
    mocked.rolloutStatus.mockResolvedValue(
      status({
        active: paused,
        rolling: [
          {
            ...paused,
            assessment: {
              ring: 0,
              health,
              promote: false,
              reason: "paused",
              soaked: false,
              paused: true,
            },
          },
        ],
        recent: [paused],
      }),
    );
    renderPage();
    fireEvent.click(
      await screen.findByRole("button", { name: "Resume from pilot…" }),
    );
    const dialog = await screen.findByRole("dialog");
    expect(dialog.textContent).toContain("resuming here waits for one too");
    fireEvent.change(within(dialog).getByLabelText("Reason"), {
      target: { value: "ready" },
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Resume from pilot" }),
    );
    const held = await screen.findByText(/waits for a second Owner or Admin/);
    expect(held.closest(".bg-tone-warning-bg")).toBeTruthy();
    expect(held.closest(".bg-tone-success-bg")).toBeNull();
    expect(screen.queryByText(/Resumed v3/)).toBeNull();
  });

  it("shows the emergency stop when it is engaged", async () => {
    mocked.rolloutStatus.mockResolvedValue(
      status({ enforcement: { disabled: true, reason: "bad rule" } }),
    );
    renderPage();
    expect(await screen.findByText("Emergency stop engaged.")).toBeTruthy();
    expect(screen.getByText("Engaged")).toBeTruthy();
    expect(screen.getByText(/Reason given: bad rule/)).toBeTruthy();
  });

  it("shows the server's message with Retry when the status cannot load", async () => {
    mocked.rolloutStatus.mockRejectedValue(new Error("server unavailable"));
    renderPage();
    expect(await screen.findByText("Couldn't load the rollout")).toBeTruthy();
    expect(screen.getByText("server unavailable")).toBeTruthy();
  });

  it("offers a halted rollout's roll back while nothing newer rolls", async () => {
    mocked.rolloutStatus.mockResolvedValue(
      status({
        active: undefined,
        rolling: [],
        recent: [
          { ...row, status: "halted", halt_reason: "agents restarting" },
        ],
      }),
    );
    renderPage();
    expect(
      await screen.findByText("Bundle v3 · halted at the canary ring"),
    ).toBeTruthy();
    expect(
      screen.getByText(/agents restarting\. Rings it already/),
    ).toBeTruthy();
    expect(
      screen.getByText("No bundle is rolling out right now."),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Roll back to v2/ }));
    expect(await screen.findByText("Roll back v3?")).toBeTruthy();
  });
});
