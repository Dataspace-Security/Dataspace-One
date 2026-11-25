// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { StepCard } from "./step-card";

afterEach(cleanup);

describe("StepCard", () => {
  it("names the region by its numbered title and shows the content", () => {
    render(
      <StepCard step={2} title="Run this on the device" hint="in PowerShell">
        <p>body</p>
      </StepCard>,
    );
    const region = screen.getByRole("region", {
      // jsdom joins the hidden prefix and the title without the space.
      name: /^Step 2,\s*Run this on the device$/,
    });
    expect(screen.getByText("in PowerShell")).toBeTruthy();
    expect(region.textContent).toContain("in PowerShell");
    expect(screen.getByText("body")).toBeTruthy();
  });
});
