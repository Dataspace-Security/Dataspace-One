// @vitest-environment jsdom
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import {
  makeBuckets,
  makeBucketsFromTotals,
  type ActivityBucket,
  type ChannelKey,
} from "@/lib/activityChart";
import { ActivityChart, edgePad } from "./ActivityChart";

// jsdom has no ResizeObserver (recharts skips monitoring and falls back to
// initialDimension) and no reliable rAF; give recharts a timer-backed rAF so
// its own bar/line animations can run to completion without hanging tests.
if (typeof globalThis.requestAnimationFrame !== "function") {
  globalThis.requestAnimationFrame = (cb: FrameRequestCallback) =>
    setTimeout(() => cb(performance.now()), 16) as unknown as number;
  globalThis.cancelAnimationFrame = (id: number) => clearTimeout(id);
}

afterEach(cleanup);

// 23 Nov 2026 is a Monday; 12:00 UTC keeps the local date 23 Nov in every
// timezone, so the label expectations hold wherever the suite runs.
const NOW = new Date("2026-11-23T12:00:00Z");

/** The index-home §4.3 numbers: per-day values for each channel. */
function sevenDayBuckets(): ActivityBucket[] {
  return makeBuckets({
    range: "7d",
    now: NOW,
    channels: {
      browser: [10, 14, 12, 17, 13, 8, 5],
      email: [7, 7, 9, 10, 8, 4, 2],
      usb: [5, 7, 4, 9, 6, 3, 2],
      cloud: [4, 5, 7, 6, 9, 3, 2],
      ai: [3, 3, 3, 5, 4, 1, 1],
    },
    // 194 in total: 218 this period → +12 % ("up 12 percent").
    prevChannels: { browser: [28, 28, 28, 28, 28, 28, 26] },
  });
}

function fallbackBuckets() {
  return makeBucketsFromTotals({
    range: "7d",
    totals: [29, 36, 35, 47, 40, 19, 12],
    now: NOW,
  });
}

describe("ActivityChart — series per type", () => {
  it("stacked bars draw one Bar layer per visible channel", () => {
    const { container } = render(
      <ActivityChart buckets={sevenDayBuckets()} range="7d" type="stacked" />,
    );
    expect(container.querySelectorAll(".recharts-bar")).toHaveLength(5);
  });

  it("grouped bars draw one Bar layer per channel, side by side", () => {
    const { container } = render(
      <ActivityChart buckets={sevenDayBuckets()} range="7d" type="grouped" />,
    );
    expect(container.querySelectorAll(".recharts-bar")).toHaveLength(5);
  });

  it("area draws one Area layer (with its gradient fill) per channel", () => {
    const { container } = render(
      <ActivityChart buckets={sevenDayBuckets()} range="7d" type="area" />,
    );
    expect(container.querySelectorAll(".recharts-area")).toHaveLength(5);
    expect(container.querySelectorAll("linearGradient")).toHaveLength(5);
  });

  it("lines draw one Line layer per channel", () => {
    const { container } = render(
      <ActivityChart buckets={sevenDayBuckets()} range="7d" type="lines" />,
    );
    expect(container.querySelectorAll(".recharts-line")).toHaveLength(5);
  });

  it("a legend toggle removes a channel's layer and keeps at least one", () => {
    const onToggle = vi.fn();
    const { container, rerender } = render(
      <ActivityChart
        buckets={sevenDayBuckets()}
        range="7d"
        type="grouped"
        hidden={new Set()}
        onToggleChannel={onToggle}
      />,
    );
    expect(container.querySelectorAll(".recharts-bar")).toHaveLength(5);

    fireEvent.click(screen.getByRole("button", { name: /Email: shown/ }));
    expect(onToggle).toHaveBeenCalledWith("email");

    rerender(
      <ActivityChart
        buckets={sevenDayBuckets()}
        range="7d"
        type="grouped"
        hidden={new Set<ChannelKey>(["email"])}
        onToggleChannel={onToggle}
      />,
    );
    expect(container.querySelectorAll(".recharts-bar")).toHaveLength(4);

    // Last visible channel: its chip is disabled, the guard keeps ≥1.
    const last = new Set<ChannelKey>(["email", "usb", "cloud", "ai"]);
    rerender(
      <ActivityChart
        buckets={sevenDayBuckets()}
        range="7d"
        type="grouped"
        hidden={last}
        onToggleChannel={onToggle}
      />,
    );
    expect(
      (
        screen.getByRole("button", {
          name: /Browser: shown/,
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
    expect(container.querySelectorAll(".recharts-bar")).toHaveLength(1);
  });
});

describe("ActivityChart — single-series fallback", () => {
  it("exposes only the total series and hides the channel legend", () => {
    const { container, getByText } = render(
      <ActivityChart
        buckets={fallbackBuckets().buckets}
        range="7d"
        type="lines"
        hasChannelSplit={false}
      />,
    );
    expect(container.querySelectorAll(".recharts-line")).toHaveLength(1);
    // No chip row: the hint slot is shown instead.
    expect(screen.queryByRole("button", { name: /Browser/ })).toBeNull();
    getByText("Per-channel split arrives with the next server update");
  });

  it("accepts a custom hint for the fallback slot", () => {
    render(
      <ActivityChart
        buckets={fallbackBuckets().buckets}
        range="7d"
        hasChannelSplit={false}
        hint="Totals only until the server ships per-channel series"
      />,
    );
    expect(
      screen.getByText("Totals only until the server ships per-channel series"),
    ).toBeTruthy();
  });
});

describe("ActivityChart — a11y", () => {
  it("exposes role=img with a total/peak/change summary", () => {
    render(<ActivityChart buckets={sevenDayBuckets()} range="7d" />);
    expect(
      screen.getByRole("img", {
        name: "218 events over 7 days, peak Friday 20 November with 47, up 12 percent",
      }),
    ).toBeTruthy();
  });

  it("renders a hidden data table matching the buckets", () => {
    const { container } = render(
      <ActivityChart buckets={sevenDayBuckets()} range="7d" />,
    );
    const table = screen.getByRole("table", { name: /218 events/ });
    expect(table.querySelectorAll("tbody tr")).toHaveLength(7);
    expect(table.querySelectorAll("thead th")).toHaveLength(7); // period + 5 channels + total
    // The Today row: 5+2+2+2+1 = 12.
    const lastRow = table.querySelectorAll("tbody tr")[6];
    expect(lastRow?.textContent).toContain("Today");
    expect(lastRow?.textContent).toContain("12");
    expect(container.contains(table)).toBe(true);
  });

  it("makes every bucket focusable, moves with the arrows, and shows the tooltip on focus", () => {
    const { container } = render(
      <ActivityChart buckets={sevenDayBuckets()} range="7d" />,
    );
    const buckets = Array.from(
      container.querySelectorAll<HTMLElement>('[data-slot="activity-bucket"]'),
    );
    expect(buckets).toHaveLength(7);
    expect(buckets[0]?.tabIndex).toBe(0);
    expect(buckets[1]?.tabIndex).toBe(-1);

    // Tab lands on the first bucket; the tooltip card shows its numbers.
    // The total renders as "29" + "events" in two spans, so read the card.
    // Native .focus() drives React's onFocus (fireEvent.focus does not);
    // act() flushes the state update that aims the card.
    const card = () =>
      container.querySelector("[data-slot='activity-tooltip-card']")
        ?.textContent ?? "";
    act(() => {
      buckets[0]?.focus();
    });
    expect(document.activeElement).toBe(buckets[0]);
    expect(card()).toContain("29");
    expect(card()).toContain("events");

    // ArrowRight moves the focus to the next bucket and re-aims the card.
    act(() => {
      buckets[0]!.focus();
    });
    fireEvent.keyDown(buckets[0]!, { key: "ArrowRight" });
    expect(document.activeElement).toBe(buckets[1]);
    expect(card()).toContain("36");

    // ArrowLeft back to the first bucket.
    fireEvent.keyDown(buckets[1]!, { key: "ArrowLeft" });
    expect(document.activeElement).toBe(buckets[0]);
    expect(card()).toContain("29");
  });
});

describe("ActivityChart — empty and loading states", () => {
  it("keeps the axes and centres the no-events message (no fake flat line)", () => {
    const { container } = render(
      <ActivityChart
        buckets={sevenDayBuckets()}
        range="7d"
        type="lines"
        empty
      />,
    );
    expect(screen.getByText("No sensitive events in this period")).toBeTruthy();
    // Axes still draw…
    expect(container.querySelector(".recharts-yAxis")).not.toBeNull();
    expect(container.querySelector(".recharts-xAxis")).not.toBeNull();
    // …but no data point is faked: zero curves.
    expect(
      container.querySelectorAll(".recharts-line-curve path"),
    ).toHaveLength(0);
  });

  it("shows a skeleton the size of the chart while loading", () => {
    const { container, queryByRole } = render(
      <ActivityChart
        buckets={sevenDayBuckets()}
        range="7d"
        loading
        height={280}
      />,
    );
    expect(container.querySelector('[data-slot="skeleton"]')).not.toBeNull();
    expect(queryByRole("img")).toBeNull();
  });
});

describe("ActivityChart — plot rules", () => {
  it("draws the dashed avg reference line with its label on 7 days", () => {
    const { container } = render(
      <ActivityChart
        buckets={sevenDayBuckets()}
        range="7d"
        type="stacked"
        avgLine={31}
      />,
    );
    expect(screen.getByText("avg 31/day")).toBeTruthy();
    expect(container.querySelectorAll(".recharts-reference-line")).toHaveLength(
      2,
    ); // baseline + avg line
  });

  it("does not draw the avg line outside 7 days", () => {
    const b30 = makeBuckets({
      range: "30d",
      channels: { browser: [1, 2, 3] },
      now: NOW,
    });
    render(
      <ActivityChart buckets={b30} range="30d" type="stacked" avgLine={31} />,
    );
    expect(screen.queryByText("avg 31/day")).toBeNull();
  });

  it("exposes the View-report slot without hard-routing", () => {
    const onOpen = vi.fn();
    render(
      <MemoryRouter basename="/app" initialEntries={["/app/"]}>
        <ActivityChart
          buckets={sevenDayBuckets()}
          range="7d"
          onOpenReport={onOpen}
          reportHref="/events?range=7d"
        />
      </MemoryRouter>,
    );
    const link = screen.getByRole("link", { name: /View report/ });
    // Through the router, so the console's /app base path is kept: a bare
    // href went to the server's 404.
    expect(link.getAttribute("href")).toBe("/app/events?range=7d");
    fireEvent.click(link);
    expect(onOpen).toHaveBeenCalledTimes(1);
  });
});

// The "no hard-coded colour" pin lives in ActivityChart.source.test.ts
// (node environment): every colour in the module is a CSS variable.

describe("edgePad: the last x-axis label is never cut off", () => {
  it("keeps half a label free past the last point of lines and areas", () => {
    for (const n of [7, 24, 30]) {
      expect(edgePad("lines", n)).toBeGreaterThanOrEqual(20);
      expect(edgePad("area", n)).toBeGreaterThanOrEqual(20);
    }
  });
  it("pads bars only when their bands are narrow (24 hours, 30 days)", () => {
    expect(edgePad("stacked", 7)).toBe(0);
    expect(edgePad("grouped", 7)).toBe(0);
    expect(edgePad("stacked", 30)).toBeGreaterThan(0);
    expect(edgePad("grouped", 24)).toBeGreaterThan(0);
  });
});
