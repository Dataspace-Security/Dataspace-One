// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import {
  UNVERIFIED_MAILBOX_HINT,
  UnverifiedMailbox,
} from "./UnverifiedMailbox";

// Radix measures an open tooltip; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

afterEach(cleanup);

describe("UnverifiedMailbox", () => {
  it("shows the add-in's claimed mailbox as a claim, with why on focus", async () => {
    render(<UnverifiedMailbox mailbox="ceo@bank.example" />);
    const note = screen.getByText("unverified mailbox: ceo@bank.example");
    await act(async () => {
      fireEvent.focus(note);
    });
    expect(
      (await screen.findAllByText(UNVERIFIED_MAILBOX_HINT)).length,
    ).toBeGreaterThan(0);
  });

  it("renders nothing for an event with no claimed mailbox", () => {
    const { container } = render(<UnverifiedMailbox />);
    expect(container.textContent).toBe("");
  });
});
