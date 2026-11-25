// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { SeverityChip, StatusChip, statusToneOf } from "./status-chip";
import { Badge } from "./badge";

afterEach(cleanup);

describe("StatusChip", () => {
  it("renders the tone's soft fill and a leading dot", () => {
    render(<StatusChip tone="success">Live</StatusChip>);
    const chip = screen.getByText("Live");
    expect(chip.dataset.tone).toBe("success");
    expect(chip.className).toContain("bg-tone-success-bg");
    expect(chip.className).toContain("h-5");
    expect(chip.querySelector('[data-slot="chip-dot"]')).not.toBeNull();
  });

  it("maps the console's older tone names onto the five tones", () => {
    expect(statusToneOf("good")).toBe("success");
    expect(statusToneOf("serious")).toBe("warning");
    expect(statusToneOf("critical")).toBe("danger");
    expect(statusToneOf("info")).toBe("info");
    expect(statusToneOf("something new")).toBe("neutral");
  });
});

describe("SeverityChip", () => {
  it("reads the word and the score", () => {
    render(<SeverityChip level="high" score={78} />);
    const chip = screen.getByText("High · 78");
    expect(chip.dataset.level).toBe("high");
    expect(chip.className).toContain("bg-sev-high-bg");
  });

  it("gives medium and high different steps (C4)", () => {
    render(
      <>
        <SeverityChip level="medium" />
        <SeverityChip level="high" />
      </>,
    );
    expect(screen.getByText("Medium").className).not.toBe(
      screen.getByText("High").className,
    );
  });
});

describe("Badge", () => {
  it("is never a solid accent fill (C3)", () => {
    render(<Badge>Plain</Badge>);
    expect(screen.getByText("Plain").className).not.toContain("bg-primary");
  });

  it("follows a legacy data-tone", () => {
    render(
      <Badge className="badge" data-tone="warning">
        no extension
      </Badge>,
    );
    expect(screen.getByText("no extension").className).toContain(
      "bg-tone-warning-bg",
    );
  });
});
