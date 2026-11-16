import { describe, expect, it } from "vitest";
import { trapTarget } from "./useModalFocus";

describe("trapTarget", () => {
  it("leaves a move that stays inside the dialog to the browser", () => {
    expect(trapTarget(4, 1, false)).toBeUndefined();
    expect(trapTarget(4, 2, true)).toBeUndefined();
  });

  // Regression: the second Shift+Tab in the release notes, and Tab past the
  // last control of the incident dialog, both walked out to the sidebar
  // behind the backdrop.
  it("wraps at both ends instead of leaving the dialog", () => {
    expect(trapTarget(4, 3, false)).toBe(0);
    expect(trapTarget(4, 0, true)).toBe(3);
    expect(trapTarget(1, 0, false)).toBe(0);
    expect(trapTarget(1, 0, true)).toBe(0);
  });

  // Regression: "Show evidence" disables itself while it loads, which drops
  // the focus on <body>; the next Tab has to come back into the dialog.
  it("brings a lost focus back in", () => {
    expect(trapTarget(4, -1, false)).toBe(0);
    expect(trapTarget(4, -1, true)).toBe(3);
  });

  it("has nowhere to send the focus in a dialog with no controls", () => {
    expect(trapTarget(0, -1, false)).toBeUndefined();
  });
});
