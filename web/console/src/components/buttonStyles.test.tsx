// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { Chip, filterChipClass } from "./ui";

afterEach(cleanup);

describe("filter chips (T-3)", () => {
  it("are the outline button at the sm height with the theme radius, not a pill", () => {
    render(
      <Chip on onClick={() => {}}>
        Active only
      </Chip>,
    );
    const chip = screen.getByRole("button", { name: "Active only" });
    expect(chip.getAttribute("aria-pressed")).toBe("true");
    expect(chip.className).toContain("h-8");
    expect(chip.className).toContain("rounded-md");
    expect(chip.className).not.toContain("rounded-full");
    expect(chip.className).toContain("aria-pressed:bg-tone-info-bg");
    expect(filterChipClass).toBe(chip.className);
  });
});
