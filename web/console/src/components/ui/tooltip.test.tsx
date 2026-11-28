// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { Switch } from "./switch";
import { Tabs, TabsList, TabsTrigger } from "./tabs";
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "./tooltip";

afterEach(cleanup);

describe("TooltipTrigger asChild", () => {
  it("leaves a Switch its own checked state", () => {
    render(
      <TooltipProvider>
        <Tooltip>
          <TooltipTrigger asChild>
            <Switch checked aria-label="Allow" onCheckedChange={() => {}} />
          </TooltipTrigger>
          <TooltipContent>What it does.</TooltipContent>
        </Tooltip>
      </TooltipProvider>,
    );
    const sw = screen.getByRole("switch", { name: "Allow" });
    expect(sw.getAttribute("data-state")).toBe("checked");
    expect(sw.getAttribute("data-slot")).toBe("switch");
    expect(sw.getAttribute("data-tooltip-state")).toBe("closed");
  });

  it("leaves an unchecked Switch unchecked", () => {
    render(
      <TooltipProvider>
        <Tooltip>
          <TooltipTrigger asChild>
            <Switch
              checked={false}
              aria-label="Allow"
              onCheckedChange={() => {}}
            />
          </TooltipTrigger>
          <TooltipContent>What it does.</TooltipContent>
        </Tooltip>
      </TooltipProvider>,
    );
    expect(
      screen.getByRole("switch", { name: "Allow" }).getAttribute("data-state"),
    ).toBe("unchecked");
  });

  it("leaves a tab its active state", () => {
    render(
      <TooltipProvider>
        <Tabs value="a">
          <TabsList>
            <Tooltip>
              <TooltipTrigger asChild>
                <TabsTrigger value="a">A</TabsTrigger>
              </TooltipTrigger>
              <TooltipContent>The first tab.</TooltipContent>
            </Tooltip>
          </TabsList>
        </Tabs>
      </TooltipProvider>,
    );
    expect(
      screen.getByRole("tab", { name: "A" }).getAttribute("data-state"),
    ).toBe("active");
  });

  it("still marks a plain trigger as the tooltip's", () => {
    render(
      <TooltipProvider>
        <Tooltip>
          <TooltipTrigger>Why</TooltipTrigger>
          <TooltipContent>Because.</TooltipContent>
        </Tooltip>
      </TooltipProvider>,
    );
    const t = screen.getByRole("button", { name: "Why" });
    expect(t.getAttribute("data-slot")).toBe("tooltip-trigger");
    expect(t.getAttribute("data-state")).toBe("closed");
  });
});

describe("Switch off track", () => {
  it("draws the off track in the design's --input with the lightest boundary that keeps 3:1", () => {
    render(<Switch checked={false} aria-label="Off" />);
    const cls = screen.getByRole("switch", { name: "Off" }).className;
    // The design's neutral off colour…
    expect(cls).toContain("data-[state=unchecked]:bg-input");
    // …and the boundary that keeps a control's 3:1 against a card.
    expect(cls).toContain(
      "data-[state=unchecked]:shadow-[inset_0_0_0_1px_color-mix(in_srgb,var(--muted-foreground)_75%,var(--card))]",
    );
  });
});
