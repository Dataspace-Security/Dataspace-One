// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { ShieldCheck } from "lucide-react";
import { KpiRow, Sparkline } from "./KpiRow";

function viewport(matching: string[]) {
  vi.stubGlobal(
    "matchMedia",
    (query: string) =>
      ({
        matches: matching.includes(query),
        media: query,
        addEventListener: () => {},
        removeEventListener: () => {},
      }) as unknown as MediaQueryList,
  );
}

beforeEach(() => {
  // The delta chip's tooltip (via the app's shared tooltip primitives)
  // measures with a ResizeObserver jsdom doesn't have.
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("Sparkline", () => {
  it("draws the 7 points as one area path and a stroke, no axes", () => {
    const { container } = render(
      <Sparkline points={[2, 4, 1, 6, 3, 5, 7]} ariaLabel="Events trend" />,
    );
    const svg = container.querySelector("svg")!;
    expect(svg.querySelectorAll("path")).toHaveLength(2);
    expect(svg.querySelector("line")).toBeNull();
    // The stroke draws itself on first paint (the CSS keyframe).
    expect(svg.querySelector(".sparkline-draw")).toBeTruthy();
  });

  it("renders nothing for a single point (no fake data)", () => {
    const { container } = render(<Sparkline points={[1]} />);
    expect(container.querySelector("svg")).toBeNull();
  });
});

describe("KpiRow", () => {
  const cells = [
    {
      key: "a",
      icon: <ShieldCheck />,
      label: "Sensitive events",
      value: 218,
      delta: { text: "+12%", tone: "danger" as const },
      foot: "vs last week",
      spark: [2, 4, 1, 6, 3, 5, 7],
    },
    { key: "b", icon: <ShieldCheck />, label: "Open incidents", value: 6 },
    { key: "c", icon: <ShieldCheck />, label: "Median", valueLabel: "18 h" },
    {
      key: "d",
      icon: <ShieldCheck />,
      label: "At risk",
      value: 14,
      unit: "devices",
    },
  ];

  it("renders 4 cells with the delta chip and the sparkline", () => {
    render(<KpiRow cells={cells} />);
    const root = screen.getByRole("group", { name: "Key numbers" });
    // 4 cells + the (absent) loading announcement.
    expect(root.querySelectorAll("[data-slot=block-skeleton]")).toHaveLength(0);
    expect(screen.getByText("vs last week")).toBeTruthy();
    expect(
      screen.getByRole("img", { name: "Sensitive events trend" }),
    ).toBeTruthy();
  });

  it("loading: 4 skeleton cells, no numbers, one polite announcement", () => {
    render(<KpiRow cells={cells} state="loading" />);
    expect(screen.queryByText("218")).toBeNull();
    const root = screen.getByRole("group", { name: "Key numbers" });
    expect(root.querySelectorAll("[data-slot=block-skeleton]")).toHaveLength(4);
    const status = screen.getByRole("status");
    expect(status.textContent).toContain("Loading");
  });

  it("error: em-dash values, never a fake number", () => {
    render(<KpiRow cells={cells} state="error" />);
    const root = screen.getByRole("group", { name: "Key numbers" });
    expect(root.textContent).toContain("—");
    expect(screen.queryByText("218")).toBeNull();
  });

  it("flags a cell that needs attention, as the old stat tile did", () => {
    render(
      <KpiRow
        cells={[
          {
            key: "o",
            icon: <ShieldCheck />,
            label: "Overdue",
            value: 3,
            attention: true,
          },
          { key: "q", icon: <ShieldCheck />, label: "Quarantined", value: 0 },
        ]}
      />,
    );
    expect(screen.getAllByText("Needs attention")).toHaveLength(1);
  });

  it("below 400 px the sparkline hides", () => {
    viewport(["(max-width: 399.98px)"]);
    render(<KpiRow cells={cells} />);
    expect(
      screen.queryByRole("img", { name: "Sensitive events trend" }),
    ).toBeNull();
  });
});
