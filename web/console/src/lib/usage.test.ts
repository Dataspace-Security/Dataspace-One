import { describe, expect, it } from "vitest";
import {
  barGap,
  channelStep,
  chartTop,
  compact,
  csvFilename,
  dayLabel,
  formatLimitBytes,
  formatQuotaValue,
  meterAttn,
  meterPct,
  meterTone,
  quotaTone,
  scaleBars,
} from "./usage";

describe("meter thresholds", () => {
  it("turns amber at 80 % and red at 95 %", () => {
    expect(meterTone(0)).toBe("accent");
    expect(meterTone(79)).toBe("accent");
    expect(meterTone(80)).toBe("warn");
    expect(meterTone(94)).toBe("warn");
    expect(meterTone(95)).toBe("crit");
    expect(meterTone(100)).toBe("crit");
  });

  it("flags attention only above the blue band", () => {
    expect(meterAttn(50)).toBe("");
    expect(meterAttn(80)).toBe("warn");
    expect(meterAttn(99)).toBe("crit");
  });

  it("measures against a limit and never past 100", () => {
    expect(meterPct(142, 150)).toBe(95);
    expect(meterPct(312, 365)).toBe(85);
    expect(meterPct(900, 150)).toBe(100);
  });

  it("is zero where there is no limit, so no cap never looks like a full one", () => {
    expect(meterPct(142, null)).toBe(0);
    expect(meterPct(142, 0)).toBe(0);
    expect(meterTone(meterPct(142, null))).toBe("accent");
  });
});

describe("quota badges", () => {
  it("maps the server's state to a badge tone", () => {
    expect(quotaTone("ok")).toBe("good");
    expect(quotaTone("near")).toBe("warning");
    expect(quotaTone("over")).toBe("critical");
  });
});

describe("chart scaling", () => {
  const days = [
    { day: "2026-09-28", total: 1317, would_block: 40 },
    { day: "2026-09-29", total: 0, would_block: 0 },
    { day: "2026-09-30", total: 640, would_block: 700 },
  ];

  it("rounds the axis up to a round number above the busiest day", () => {
    expect(chartTop(days)).toBe(2000);
    expect(chartTop([{ day: "d", total: 500, would_block: 0 }])).toBe(500);
    expect(chartTop([{ day: "d", total: 2300, would_block: 0 }])).toBe(2500);
    expect(chartTop([{ day: "d", total: 7, would_block: 0 }])).toBe(10);
    expect(chartTop([{ day: "d", total: 95_000, would_block: 0 }])).toBe(
      100_000,
    );
  });

  it("gives an empty window an axis so the chart keeps its shape", () => {
    expect(chartTop([])).toBe(10);
    expect(chartTop([{ day: "d", total: 0, would_block: 0 }])).toBe(10);
  });

  it("splits each day into would-block and the rest against one axis", () => {
    const bars = scaleBars(days, 2000);
    expect(bars[0]).toMatchObject({
      day: "2026-09-28",
      total: 1317,
      wouldBlock: 40,
      blockPct: 2,
    });
    expect(bars[0]!.restPct).toBeCloseTo(63.85);
    expect(bars[1]).toMatchObject({ blockPct: 0, restPct: 0 });
    expect(bars[0]!.blockPct + bars[0]!.restPct).toBeCloseTo(
      (100 * 1317) / 2000,
    );
  });

  it("never lets a would-block count exceed the day's total", () => {
    const odd = scaleBars(days, 2000)[2]!;
    expect(odd.wouldBlock).toBe(640);
    expect(odd.restPct).toBe(0);
    expect(odd.blockPct).toBe(32);
  });

  it("narrows the gap as the window grows", () => {
    expect(barGap(7)).toBe(6);
    expect(barGap(30)).toBe(2);
    expect(barGap(90)).toBe(1);
  });
});

describe("channel ramp", () => {
  it("ranks a channel by its share of the busiest one", () => {
    expect(channelStep(14_120, 14_120)).toBe(4);
    expect(channelStep(9_110, 14_120)).toBe(3);
    expect(channelStep(4_210, 14_120)).toBe(2);
    expect(channelStep(1_460, 14_120)).toBe(1);
  });

  it("falls to the first step with nothing to compare against", () => {
    expect(channelStep(0, 0)).toBe(1);
    expect(channelStep(5, 0)).toBe(1);
  });
});

describe("formatting", () => {
  it("compacts thousands and millions", () => {
    expect(compact(312)).toBe("312");
    expect(compact(1_317)).toBe("1.3k");
    expect(compact(14_120)).toBe("14k");
    expect(compact(2_100_000)).toBe("2.1M");
  });

  it("writes byte limits in the binary units the code states them in", () => {
    expect(formatLimitBytes(16 << 10)).toBe("16 KB");
    expect(formatLimitBytes(5 << 20)).toBe("5 MB");
    expect(formatLimitBytes(1_153_434)).toBe("1.1 MB");
    expect(formatLimitBytes(15)).toBe("15 B");
  });

  it("shows a missing limit as no cap and a missing peak as a dash", () => {
    expect(formatQuotaValue(null, "events", "limit")).toBe("no cap");
    expect(formatQuotaValue(null, "deliveries", "peak")).toBe("—");
    expect(formatQuotaValue(16384, "bytes", "limit")).toBe("16 KB");
    expect(formatQuotaValue(250_000, "events", "limit")).toBe(
      (250_000).toLocaleString(),
    );
  });

  it("names the export after its range, as the server does", () => {
    expect(csvFilename(7)).toBe("usage-7d.csv");
    expect(csvFilename(30)).toBe("usage-30d.csv");
    expect(csvFilename(90)).toBe("usage-90d.csv");
  });

  it("labels a day without shifting it into the local zone", () => {
    expect(dayLabel("2026-10-01", "en-GB")).toBe("1 Oct");
    expect(dayLabel("not-a-day")).toBe("not-a-day");
  });
});
