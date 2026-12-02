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
    expect(chip.className).toContain("h-[30px]");
    expect(chip.className).toContain("rounded-md");
    expect(chip.className).not.toContain("rounded-full");
    expect(chip.className).toContain("aria-pressed:bg-tone-info-bg");
    expect(filterChipClass).toBe(chip.className);
  });
});

describe("buttonVariants (P-7)", () => {
  it("gives a raw class string identical to the same <Button>, with one radius", async () => {
    const { Button, buttonVariants } = await import("@/components/ui/button");
    const sizes = ["default", "xs", "sm", "lg", "icon-sm"] as const;
    for (const size of sizes) {
      render(
        <Button variant="outline" size={size}>
          {`b-${size}`}
        </Button>,
      );
      const drawn = screen.getByRole("button", { name: `b-${size}` });
      const raw = buttonVariants({ variant: "outline", size });
      expect(drawn.className).toBe(raw);
      expect(raw.match(/(^|\s)rounded-md(\s|$)/g)).toHaveLength(1);
      // A size's own gap replaces the base gap-2 rather than sitting beside it.
      expect(
        raw.match(/(^|\s)gap-[\d.]+(\s|$)/g)?.length ?? 0,
      ).toBeLessThanOrEqual(1);
    }
  });
});
