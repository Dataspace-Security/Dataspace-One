// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { PROMOTE_NOW_HINT, RingAwaitingDevices } from "./RingAwaitingDevices";
import { rolloutSummary } from "../lib/rolloutSummary";

beforeEach(() => {
  // Radix's tooltip measures its trigger; jsdom has no ResizeObserver.
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("a ring waiting for reporting devices", () => {
  it("says why it waits and offers Promote now to a caller who may promote", async () => {
    const onPromote = vi.fn();
    render(
      <RingAwaitingDevices
        ringName="pilot"
        canPromote
        busy={false}
        onPromote={onPromote}
      />,
    );
    expect(
      screen.getByText(
        "Waiting at pilot: needs 2+ reporting devices to advance, or promote it manually.",
      ),
    ).toBeTruthy();
    const button = screen.getByRole("button", { name: "Promote now" });
    await act(async () => {
      fireEvent.focus(button);
    });
    expect(
      (await screen.findAllByText(PROMOTE_NOW_HINT)).length,
    ).toBeGreaterThan(0);
    fireEvent.click(button);
    expect(onPromote).toHaveBeenCalledTimes(1);
  });

  it("shows no button to a caller without the permission", () => {
    render(
      <RingAwaitingDevices
        ringName="canary (1%)"
        canPromote={false}
        busy={false}
        onPromote={() => {}}
      />,
    );
    expect(screen.getByText(/Waiting at canary \(1%\)/)).toBeTruthy();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("is one sentence of tooltip", () => {
    expect(PROMOTE_NOW_HINT.trim().split(/\.\s/).length).toBe(1);
    expect(PROMOTE_NOW_HINT.endsWith(".")).toBe(true);
  });

  it("puts the wait on the Policies page line too", () => {
    const line = rolloutSummary({
      recent: [],
      rolling: [
        {
          id: "r1",
          bundle_id: "b1",
          bundle_version: 7,
          ring: 0,
          ring_name: "pilot",
          status: "rolling",
          started_at: "2026-11-23T10:00:00Z",
          ring_entered_at: "2026-11-23T10:00:00Z",
          auto_promote: true,
          assessment: {
            ring: 0,
            health: {
              ring: 0,
              devices: 0,
              reporting: 0,
              on_version: 0,
              total_crashes: 0,
              crashed_devices: 0,
              verdict_timeouts: 0,
              max_rss_bytes: 0,
              avg_cpu_percent: 0,
            },
            promote: false,
            soaked: true,
            awaiting_devices: true,
            reason: "no devices in the pilot ring",
          },
        },
      ],
    });
    expect(line?.label).toBe("Waiting");
    expect(line?.text).toBe(
      "v7: Waiting at pilot: needs 2+ reporting devices to advance, or promote it manually.",
    );
  });
});
