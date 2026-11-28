// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { InfoTooltip } from "./InfoTooltip";

beforeEach(() => {
  // The Radix tooltip portal measures with a ResizeObserver jsdom doesn't
  // have.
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

describe("InfoTooltip", () => {
  it("shows its sentence on hover, and carries its own provider", async () => {
    // No app-level TooltipProvider around the render — the wrapper brings
    // its own, like ui/hint.
    render(
      <InfoTooltip text="Asks the server for incidents again; nothing else changes.">
        <button type="button">Retry</button>
      </InfoTooltip>,
    );
    const trigger = screen.getByRole("button", { name: "Retry" });
    fireEvent.pointerMove(trigger, { pointerType: "mouse" });
    const text = await screen.findByText(
      "Asks the server for incidents again; nothing else changes.",
    );
    expect(text).toBeTruthy();
  });
});
