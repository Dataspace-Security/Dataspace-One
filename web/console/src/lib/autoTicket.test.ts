import { describe, expect, it } from "vitest";
import { autoTicketPossible } from "./autoTicket";

describe("autoTicketPossible", () => {
  const on = { enabled: true, auto_file_ticket: true };

  it("needs an enabled destination with auto-file", () => {
    expect(autoTicketPossible([], true)).toBe(false);
    expect(
      autoTicketPossible([{ enabled: true, auto_file_ticket: false }], true),
    ).toBe(false);
    expect(
      autoTicketPossible([{ enabled: false, auto_file_ticket: true }], true),
    ).toBe(false);
    expect(autoTicketPossible([on], true)).toBe(true);
  });

  it("is never possible on a plan without ticketing", () => {
    expect(autoTicketPossible([on], false)).toBe(false);
  });
});
