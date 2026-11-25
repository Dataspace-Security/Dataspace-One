// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { ChoiceCard } from "./choice-card";

afterEach(cleanup);

describe("ChoiceCard", () => {
  it("says which card is chosen and reports a click", () => {
    const onClick = vi.fn();
    render(
      <>
        <ChoiceCard
          icon="1"
          title="One device"
          subtitle="Single-use code · joins live"
          selected
          tooltip="Install on one machine with a single-use code."
        />
        <ChoiceCard
          icon="2"
          tone="emerald"
          title="Many devices"
          onClick={onClick}
        />
      </>,
    );
    const one = screen.getByRole("button", { name: /One device/ });
    const many = screen.getByRole("button", { name: /Many devices/ });
    expect(one.getAttribute("aria-pressed")).toBe("true");
    expect(one.className).toContain("border-primary");
    expect(one.title).toBe("Install on one machine with a single-use code.");
    expect(many.getAttribute("aria-pressed")).toBe("false");
    fireEvent.click(many);
    expect(onClick).toHaveBeenCalledTimes(1);
  });
});
