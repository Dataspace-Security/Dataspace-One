// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { StateTrack } from "./StateTrack";

afterEach(cleanup);

describe("StateTrack", () => {
  it("fills the steps up to the current State", () => {
    const { container } = render(<StateTrack state="warning" goal="block" />);
    const reached = [...container.querySelectorAll("[data-step]")].map((e) =>
      e.getAttribute("data-reached"),
    );
    expect(reached).toEqual(["true", "true", "false"]);
    expect(screen.getByRole("img").getAttribute("aria-label")).toBe(
      "Warning. Goal: Block. Next: Enforcing.",
    );
  });

  it("gives a Log goal no Warning step", () => {
    const { container } = render(<StateTrack state="monitoring" goal="log" />);
    expect(container.querySelectorAll("[data-step]")).toHaveLength(2);
    expect(screen.getByRole("img").getAttribute("aria-label")).toBe(
      "Monitoring. Goal: Log. Next: Enforcing.",
    );
  });

  it("fills the track for an enforcing Log policy", () => {
    const { container } = render(<StateTrack state="enforcing" goal="log" />);
    const reached = [...container.querySelectorAll("[data-step]")].map((e) =>
      e.getAttribute("data-reached"),
    );
    expect(reached).toEqual(["true", "true"]);
  });

  it("shows an empty track when Off", () => {
    const { container } = render(<StateTrack state="off" goal="block" />);
    const reached = [...container.querySelectorAll("[data-step]")].map((e) =>
      e.getAttribute("data-reached"),
    );
    expect(reached).toEqual(["false", "false", "false"]);
  });
});
