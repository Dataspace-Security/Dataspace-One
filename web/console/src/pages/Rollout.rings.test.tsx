// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import type { RolloutStatus } from "../lib/api";
import { ringCutoffHint, ringShareLabel } from "../lib/stages";
import { RingLadder } from "./Rollout";

// Radix measures an open tooltip; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

afterEach(cleanup);

/*
 * A ring's 1/10/50% figure is a cutoff on a hash of the device id, not its
 * share of the fleet. The ladder labels each ring with its real share and
 * keeps the cutoff for the Hint.
 */

describe("ringShareLabel", () => {
  it("gives the real share, not the cutoff", () => {
    expect(ringShareLabel({ name: "canary", devices: 3 }, 150)).toBe(
      "canary · 3 devices (2%)",
    );
    expect(ringShareLabel({ name: "early", devices: 1 }, 4)).toBe(
      "early · 1 device (25%)",
    );
    expect(ringShareLabel({ name: "general", devices: 0 }, 4)).toBe(
      "general · 0 devices (0%)",
    );
  });

  it("says <1% rather than 0% for a ring that holds devices", () => {
    expect(ringShareLabel({ name: "canary", devices: 1 }, 400)).toBe(
      "canary · 1 device (<1%)",
    );
  });

  it("gives no share for an empty fleet", () => {
    expect(ringShareLabel({ name: "canary", devices: 0 }, 0)).toBe(
      "canary · 0 devices",
    );
  });

  it("puts the cutoff in the hint", () => {
    expect(ringCutoffHint(1)).toBe(
      "Devices whose id hashes below 1% land here.",
    );
    expect(ringCutoffHint(2)).toBe(
      "Devices whose id hashes between 1% and 10% land here.",
    );
    expect(ringCutoffHint(0)).toMatch(/pins them from the Devices page/);
    expect(ringCutoffHint(9)).toBeUndefined();
  });
});

function status(): RolloutStatus {
  return {
    rings: [
      { ring: 0, name: "pilot", devices: 2, pinned: 2 },
      { ring: 1, name: "canary", devices: 3, pinned: 0 },
      { ring: 2, name: "early", devices: 0, pinned: 0 },
      { ring: 3, name: "broad", devices: 45, pinned: 0 },
      { ring: 4, name: "general", devices: 100, pinned: 0 },
    ],
    recent: [],
    enforcement: { disabled: false },
  } as RolloutStatus;
}

describe("RingLadder", () => {
  it("labels every ring with its device count and real share", () => {
    render(<RingLadder data={status()} />);
    for (const label of [
      "pilot · 2 devices (1%)",
      "canary · 3 devices (2%)",
      "early · 0 devices (0%)",
      "broad · 45 devices (30%)",
      "general · 100 devices (67%)",
    ]) {
      expect(screen.getByText(label)).toBeTruthy();
    }
    // The old fixed-cutoff names are gone.
    expect(
      screen.queryByText(
        /canary \(1%\)|early \(10%\)|broad \(50%\)|general \(100%\)/,
      ),
    ).toBeNull();
  });

  it("explains the cutoff in the ring's Hint, on focus", async () => {
    render(<RingLadder data={status()} />);
    const canary = screen.getByText("canary · 3 devices (2%)");
    expect(canary.getAttribute("tabindex")).toBe("0");
    await act(async () => {
      fireEvent.focus(canary);
    });
    expect(
      (
        await screen.findAllByText(
          "Devices whose id hashes below 1% land here.",
        )
      ).length,
    ).toBeGreaterThan(0);
  });
});
