// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import {
  ADVANCE_PATCH_THROUGH_RINGS_HINT,
  PROMOTE_AGENT_THROUGH_RINGS_HINT,
  PROMOTE_BUNDLE_THROUGH_RINGS_HINT,
  PromoteThroughRingsButton,
  canWalkRings,
  walkNotice,
} from "./PromoteThroughRings";
import { awaitingDevicesText } from "../lib/stages";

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

describe("Promote through all remaining rings", () => {
  it("shows its one-sentence tooltip on focus and asks on click", async () => {
    const onClick = vi.fn();
    render(
      <PromoteThroughRingsButton
        hint={PROMOTE_BUNDLE_THROUGH_RINGS_HINT}
        busy={false}
        disabled={false}
        onClick={onClick}
      />,
    );
    const button = screen.getByRole("button", {
      name: "Promote through all remaining rings",
    });
    await act(async () => {
      fireEvent.focus(button);
    });
    expect(
      (await screen.findAllByText(PROMOTE_BUNDLE_THROUGH_RINGS_HINT)).length,
    ).toBeGreaterThan(0);
    fireEvent.click(button);
    expect(onClick).toHaveBeenCalledTimes(1);
  });

  it("keeps the tooltip reachable while disabled, and does not ask", async () => {
    const onClick = vi.fn();
    render(
      <PromoteThroughRingsButton
        label="Advance through all remaining rings"
        hint={ADVANCE_PATCH_THROUGH_RINGS_HINT}
        busy
        disabled
        onClick={onClick}
      />,
    );
    const button = screen.getByRole("button", { name: "Promoting…" });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    await act(async () => {
      fireEvent.focus(button.parentElement!);
    });
    expect(
      (await screen.findAllByText(ADVANCE_PATCH_THROUGH_RINGS_HINT)).length,
    ).toBeGreaterThan(0);
    fireEvent.click(button);
    expect(onClick).not.toHaveBeenCalled();
  });

  it("is one sentence per system, each naming what stops it", () => {
    for (const hint of [
      PROMOTE_BUNDLE_THROUGH_RINGS_HINT,
      PROMOTE_AGENT_THROUGH_RINGS_HINT,
      ADVANCE_PATCH_THROUGH_RINGS_HINT,
    ]) {
      expect(hint.split(". ").length).toBe(1);
      expect(hint).toMatch(/freeze/);
      expect(hint).toMatch(/audit log/);
    }
  });

  it("is offered only after the pilot ring and while a later ring is left", () => {
    expect(canWalkRings(0, 5)).toBe(false);
    expect(canWalkRings(1, 5)).toBe(true);
    expect(canWalkRings(3, 5)).toBe(true);
    expect(canWalkRings(4, 5)).toBe(false);
  });

  it("says where the walk stopped and why", () => {
    const base = { from_ring: 1, steps: [] };
    expect(
      walkNotice("Bundle v7", {
        ...base,
        ring: 4,
        ring_name: "general (100%)",
        stopped: false,
      }),
    ).toBe("Bundle v7 is now at the general (100%) ring.");
    expect(
      walkNotice("Bundle v7", {
        ...base,
        ring: 2,
        ring_name: "early (10%)",
        stopped: true,
        stop_reason:
          "stopped at the early (10%) ring: promotion is frozen: quarter-end",
      }),
    ).toBe(
      "Bundle v7 is now at the early (10%) ring; it stopped at the early (10%) ring: promotion is frozen: quarter-end.",
    );
  });
});

describe("a later ring's reporting floor", () => {
  it("asks a one-device ring for its one report", () => {
    expect(awaitingDevicesText("canary (1%)", 1)).toBe(
      "Waiting at canary (1%): needs its 1 device to report to advance, or promote it manually.",
    );
    expect(awaitingDevicesText("pilot")).toBe(
      "Waiting at pilot: needs 2+ reporting devices to advance, or promote it manually.",
    );
  });
});
