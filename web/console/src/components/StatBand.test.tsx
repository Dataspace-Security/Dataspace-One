// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { BarChart3 } from "lucide-react";
import { lastCellSpan, StatBand } from "./StatBand";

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
  // Radix (the cell's hint tooltip) measures with a ResizeObserver jsdom
  // doesn't have.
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

describe("StatBand", () => {
  it("draws the joined columns with the icon tile, number and label", () => {
    render(
      <MemoryRouter>
        <StatBand
          cells={[
            {
              key: "a",
              icon: <BarChart3 />,
              value: 218,
              label: "Sensitive events",
            },
            {
              key: "b",
              icon: <BarChart3 />,
              valueLabel: "18 h",
              label: "Median to resolve",
            },
            {
              key: "c",
              icon: <BarChart3 />,
              value: 14,
              unit: "devices",
              label: "At risk",
            },
            {
              key: "d",
              icon: <BarChart3 />,
              valueLabel: "9 / 14",
              label: "Policies live",
            },
          ]}
        />
      </MemoryRouter>,
    );
    const root = screen.getByRole("group", { name: "Page summary" });
    expect(root.children).toHaveLength(4);
    expect(screen.getByText("Sensitive events")).not.toBeNull();
    expect(screen.getByText("18 h")).not.toBeNull();
  });

  it("makes a linked cell a link to its filtered view", () => {
    render(
      <MemoryRouter>
        <StatBand
          cells={[
            {
              key: "a",
              icon: <BarChart3 />,
              value: 218,
              label: "Events",
              to: "/events",
            },
          ]}
        />
      </MemoryRouter>,
    );
    const link = screen.getByRole("link", { name: /Events/ });
    expect(link.getAttribute("href")).toBe("/events");
  });

  it("shows skeleton cells while loading, no fake numbers", () => {
    render(
      <MemoryRouter>
        <StatBand
          loading
          cells={[
            { key: "a", icon: <BarChart3 />, value: 5, label: "Events" },
            { key: "b", icon: <BarChart3 />, value: 6, label: "Devices" },
          ]}
        />
      </MemoryRouter>,
    );
    expect(screen.queryByText("5")).toBeNull();
    expect(screen.queryByText("6")).toBeNull();
  });

  it("becomes a scroll-snap row of 70 %-wide cards on the phone", () => {
    viewport(["(max-width: 639.98px)"]);
    render(
      <MemoryRouter>
        <StatBand
          cells={[
            { key: "a", icon: <BarChart3 />, value: 1, label: "Events" },
            { key: "b", icon: <BarChart3 />, value: 2, label: "Devices" },
          ]}
        />
      </MemoryRouter>,
    );
    const root = screen.getByRole("group", { name: "Page summary" });
    expect(root.className).toContain("snap-x");
    // Each card has its own frame; the row itself draws none (no double frame).
    expect(root.className).not.toMatch(/(^|\s)border(\s|$)/);
    expect(root.className).not.toContain("bg-card");
  });

  it("clips the joined cells to the band's rounded corners", () => {
    viewport([]);
    render(
      <MemoryRouter>
        <StatBand
          cells={[
            { key: "a", icon: <BarChart3 />, value: 1, label: "Events" },
            { key: "b", icon: <BarChart3 />, value: 2, label: "Devices" },
          ]}
        />
      </MemoryRouter>,
    );
    const root = screen.getByRole("group", { name: "Page summary" });
    expect(root.className).toContain("overflow-hidden");
    expect(root.className).toContain("rounded-lg");
  });

  it("draws a custom cell's body in the cell frame", () => {
    viewport([]);
    render(
      <MemoryRouter>
        <StatBand
          cells={[
            { key: "a", icon: <BarChart3 />, value: 1, label: "Events" },
            {
              key: "b",
              icon: null,
              label: "by channel",
              custom: <p>channel bar</p>,
            },
          ]}
        />
      </MemoryRouter>,
    );
    expect(screen.getByText("channel bar")).not.toBeNull();
  });
});

describe("StatBand sizing", () => {
  it("is as many columns as it has stats when there are fewer than four", () => {
    viewport([]);
    render(
      <MemoryRouter>
        <StatBand
          cells={[
            { key: "a", icon: <BarChart3 />, value: 1, label: "One" },
            { key: "b", icon: <BarChart3 />, value: 2, label: "Two" },
            { key: "c", icon: <BarChart3 />, value: 3, label: "Three" },
          ]}
        />
      </MemoryRouter>,
    );
    const root = screen.getByRole("group", { name: "Page summary" });
    expect(root.children).toHaveLength(3);
    expect(root.className).toContain("grid-cols-3");
    expect(root.className).not.toContain("grid-cols-4");
  });

  it("stretches the last of more than four stats over the empty slots", () => {
    expect(lastCellSpan(3)).toBe("");
    expect(lastCellSpan(4)).toBe("");
    expect(lastCellSpan(5)).toBe("col-span-2 lg:col-span-1");
    expect(lastCellSpan(6)).toBe("lg:col-span-3");
    expect(lastCellSpan(7)).toBe("col-span-2 lg:col-span-2");
    expect(lastCellSpan(8)).toBe("lg:col-span-1");
  });

  it("shows a cell's note line only when the cell provides one", () => {
    render(
      <MemoryRouter>
        <StatBand
          cells={[
            {
              key: "a",
              icon: <BarChart3 />,
              value: 4,
              label: "Open",
              note: "2 since yesterday",
            },
            { key: "b", icon: <BarChart3 />, value: 1, label: "Past SLA" },
          ]}
        />
      </MemoryRouter>,
    );
    const notes = document.querySelectorAll('[data-slot="stat-note"]');
    expect(notes).toHaveLength(1);
    expect(notes[0]!.textContent).toBe("2 since yesterday");
  });
});
