import { describe, expect, it } from "vitest";
// Pure data shaping for the "Sensitive activity" chart. Dates are pinned to
// the 2026 November calendar: 23 Nov 2026 is a Monday.
import {
  ariaLabel,
  CHANNELS,
  chartData,
  formatInt,
  labeledIndexes,
  labelStep,
  makeBuckets,
  makeBucketsFromTotals,
  pickTickStep,
  previousLabel,
  summarize,
  visibleSeries,
  visibleTotalOf,
  yTicks,
  type ActivityBucket,
  type ChannelKey,
} from "./activityChart";

/**
 * 23 Nov 2026 12:00 UTC is noon — the local date stays 23 Nov in every
 * timezone, so the weekday expectations below hold wherever the tests run.
 */
const TODAY = new Date("2026-11-23T12:00:00Z");
/** 23 Nov 2026 15:00 UTC — "now" for the 24h fixtures. */
const NOW_24H = new Date("2026-11-23T15:00:00Z");

const pad = (h: number) => `${String((h + 24) % 24).padStart(2, "0")}:00`;

describe("makeBuckets", () => {
  it("builds 7 daily buckets ending Today, weekdays aligned to the 2026 clock", () => {
    const buckets = makeBuckets({ range: "7d", channels: {}, now: TODAY });
    expect(buckets).toHaveLength(7);
    // 17 Nov (Tue) … 22 Nov (Sun), last is "Today" (Mon 23 Nov).
    expect(buckets.map((b) => b.label[0])).toEqual([
      "Tue",
      "Wed",
      "Thu",
      "Fri",
      "Sat",
      "Sun",
      "Today",
    ]);
    expect(buckets[0]!.label[1]).toBe("17 Nov");
    expect(buckets[5]!.label[1]).toBe("22 Nov");
    expect(buckets[6]!.label[1]).toBe("");
  });

  it("sums channels into total and prevTotal", () => {
    const buckets = makeBuckets({
      range: "7d",
      channels: {
        browser: [1, 2, 3, 4, 5, 6, 7],
        email: [10, 20, 30, 40, 50, 60, 70],
      },
      prevChannels: { browser: [1], email: [2] },
      now: TODAY,
    });
    expect(buckets[0]!.total).toBe(11);
    expect(buckets[6]!.total).toBe(77);
    expect(buckets[0]!.prevTotal).toBe(3);
    expect(buckets[1]!.prevTotal).toBe(0); // missing values read as 0
  });

  it("keeps every bucket count per range", () => {
    expect(
      makeBuckets({ range: "24h", channels: {}, now: NOW_24H }),
    ).toHaveLength(24);
    expect(makeBuckets({ range: "7d", channels: {}, now: TODAY })).toHaveLength(
      7,
    );
    expect(
      makeBuckets({ range: "30d", channels: {}, now: TODAY }),
    ).toHaveLength(30);
  });

  it("labels 24h buckets by the local hour, last reads now", () => {
    const buckets = makeBuckets({ range: "24h", channels: {}, now: NOW_24H });
    const h = NOW_24H.getHours(); // local "current" hour
    expect(buckets[0]!.label[0]).toBe(pad(h - 23));
    expect(buckets[22]!.label[0]).toBe(pad(h - 1));
    expect(buckets[23]!.label[0]).toBe("now");
    expect(buckets[23]!.label[1]).toBe("");
  });

  it("t is the local-midnight ISO start, one day apart", () => {
    const buckets = makeBuckets({ range: "7d", channels: {}, now: TODAY });
    for (const b of buckets) expect(new Date(b.t).getHours()).toBe(0);
    const first = new Date(buckets[0]!.t);
    const last = new Date(buckets[6]!.t);
    expect(last.getFullYear()).toBe(2026);
    expect(last.getMonth()).toBe(10);
    expect(last.getDate() - first.getDate()).toBe(6);
  });
});

describe("makeBucketsFromTotals (single-series fallback)", () => {
  it("carries only the total and flags hasChannelSplit false", () => {
    const fb = makeBucketsFromTotals({
      range: "7d",
      totals: [29, 36, 35, 47, 40, 19, 12],
      prevTotals: [10, 10, 10, 10, 10, 10, 10],
      now: TODAY,
    });
    expect(fb.hasChannelSplit).toBe(false);
    expect(fb.buckets).toHaveLength(7);
    expect(fb.buckets.map((b) => b.total)).toEqual([
      29, 36, 35, 47, 40, 19, 12,
    ]);
    // No fabricated split: the channel fields stay zero.
    for (const b of fb.buckets) for (const c of CHANNELS) expect(b[c]).toBe(0);
    expect(fb.buckets[3]!.prevTotal).toBe(10);
    expect(fb.buckets[6]!.label[0]).toBe("Today");
  });

  it("zero-pads missing totals", () => {
    const fb = makeBucketsFromTotals({ range: "7d", totals: [5], now: TODAY });
    expect(fb.buckets.map((b) => b.total)).toEqual([5, 0, 0, 0, 0, 0, 0]);
  });
});

describe("visibleSeries", () => {
  const buckets = makeBuckets({
    range: "7d",
    channels: {
      browser: [10, 14, 12, 17, 13, 8, 5],
      email: [7, 7, 9, 10, 8, 4, 2],
    },
    now: TODAY,
  });

  it("keeps all channels by default and reports the stacked max", () => {
    const v = visibleSeries(buckets, new Set(), true);
    expect(v.series).toEqual(["browser", "email", "usb", "cloud", "ai"]);
    expect(v.stackedMax).toBe(27); // Fri: 17 + 10
    expect(v.perSeriesMax).toBe(17);
  });

  it("drops hidden channels and recomputes the domain", () => {
    const v = visibleSeries(buckets, new Set<ChannelKey>(["browser"]), true);
    expect(v.series).toEqual(["email", "usb", "cloud", "ai"]);
    expect(v.stackedMax).toBe(10); // email only
  });

  it("forces at least one series through when everything is hidden", () => {
    const v = visibleSeries(
      buckets,
      new Set<ChannelKey>(["browser", "email", "usb", "cloud", "ai"]),
      true,
    );
    expect(v.series).toEqual(["browser"]);
    expect(v.stackedMax).toBe(17);
  });

  it("without a channel split it exposes only the single total series", () => {
    const fb = makeBucketsFromTotals({
      range: "7d",
      totals: [29, 36, 35, 47, 40, 19, 12],
      now: TODAY,
    });
    const v = visibleSeries(fb.buckets, new Set(), false);
    expect(v.series).toEqual(["total"]);
    expect(v.stackedMax).toBe(47);
  });
});

describe("chartData / visibleTotalOf", () => {
  it("attaches the visible total per bucket for the visible keys", () => {
    const fb = makeBucketsFromTotals({
      range: "7d",
      totals: [29, 36, 35, 47, 40, 19, 12],
      now: TODAY,
    });
    const rows = chartData(fb.buckets, ["total"]);
    expect(rows.map((r) => r.visibleTotal)).toEqual([
      29, 36, 35, 47, 40, 19, 12,
    ]);
    expect(rows[3]!.bucket).toBe(fb.buckets[3]);

    const split = makeBuckets({
      range: "7d",
      channels: {
        browser: [10, 14, 12, 17, 13, 8, 5],
        email: [7, 7, 9, 10, 8, 4, 2],
      },
      now: TODAY,
    });
    const vis = chartData(split, ["browser", "email"]);
    expect(vis.map((r) => r.visibleTotal)).toEqual([17, 21, 21, 27, 21, 12, 7]);
    // the hidden channel is still a field on the row, so legend toggling
    // never changes the data array — only which series get drawn
    expect(vis[3]!.usb).toBe(0);
    expect(visibleTotalOf(split[3]!, ["browser", "email"])).toBe(27);
  });
});

describe("previousLabel", () => {
  it("names the comparison per range", () => {
    expect(previousLabel("24h")).toBe("previous 24 h");
    expect(previousLabel("7d")).toBe("previous 7 days");
    expect(previousLabel("30d")).toBe("previous 30 days");
  });
});

describe("pickTickStep / yTicks", () => {
  it("picks the smallest 1/2/5 step with at most six intervals", () => {
    expect(pickTickStep(0)).toBe(1);
    expect(pickTickStep(1)).toBe(1);
    expect(pickTickStep(6)).toBe(1); // 0..6, seven ticks
    expect(pickTickStep(7)).toBe(2);
    expect(pickTickStep(11)).toBe(2); // 0,2,…,12
    expect(pickTickStep(14)).toBe(5);
    expect(pickTickStep(47)).toBe(10); // the mockup case: 0–50 step 10
    expect(pickTickStep(60)).toBe(10);
    expect(pickTickStep(61)).toBe(20); // 61 needs seven tens → step 20
  });

  it("emits integer ticks from 0 to the step-rounded top", () => {
    expect(yTicks(47)).toEqual([0, 10, 20, 30, 40, 50]);
    expect(yTicks(0)).toEqual([0, 1]);
    expect(yTicks(6)).toEqual([0, 1, 2, 3, 4, 5, 6]);
  });
});

describe("labelStep / labeledIndexes", () => {
  it("thins per range and the <640 variant", () => {
    expect(labelStep("7d", false)).toBe(1);
    expect(labelStep("7d", true)).toBe(1); // 7d shows all even on small screens
    expect(labelStep("24h", false)).toBe(3);
    expect(labelStep("24h", true)).toBe(6);
    expect(labelStep("30d", false)).toBe(5);
    expect(labelStep("30d", true)).toBe(10);
  });

  it("labels first and every step-th, and always the last", () => {
    expect(labeledIndexes(7, 1)).toEqual([0, 1, 2, 3, 4, 5, 6]);
    expect(labeledIndexes(30, 5)).toEqual([0, 5, 10, 15, 20, 25, 29]);
    expect(labeledIndexes(24, 3)).toEqual([0, 3, 6, 9, 12, 15, 18, 21, 23]);
    expect(labeledIndexes(30, 10)).toEqual([0, 10, 20, 29]);
    expect(labeledIndexes(1, 5)).toEqual([0]);
    expect(labeledIndexes(0, 5)).toEqual([]);
  });
});

describe("summarize", () => {
  function make(
    channel: ChannelKey,
    values: number[],
    prev: number[],
  ): ActivityBucket[] {
    return makeBuckets({
      range: "7d",
      channels: { [channel]: values },
      prevChannels: { [channel]: prev },
      now: TODAY,
    });
  }

  it("computes total, peak, avg/day and the signed delta", () => {
    const b = make("browser", [10, 14, 12, 17, 13, 8, 5], [190]);
    const s = summarize(b, "7d");
    expect(s.total).toBe(79);
    expect(s.peak?.value).toBe(17);
    expect(s.peak?.label[0]).toBe("Fri");
    expect(s.avgPerDay).toBe(11); // 79/7 rounds to 11
    // 79 vs 190 → -58%
    expect(s.delta?.percent).toBe(-58);
    expect(s.delta?.up).toBe(false);
    expect(s.delta?.signedText).toBe("↓ 58%");
    expect(s.delta?.vsLabel).toBe("previous 7 days");
  });

  it("says up for a gain and names the comparison", () => {
    const b = make("email", [29, 36, 35, 47, 40, 19, 12], [194]);
    const s = summarize(b, "7d");
    expect(s.total).toBe(218);
    expect(s.peak?.value).toBe(47);
    // 218 vs 194 → +12%
    expect(s.delta?.percent).toBe(12);
    expect(s.delta?.signedText).toBe("↑ 12%");
    expect(s.delta?.up).toBe(true);
  });

  it("30-day comparison reads in days", () => {
    const b = makeBuckets({
      range: "30d",
      channels: { browser: [1, 2] },
      prevChannels: { browser: [0, 0] },
      now: TODAY,
    });
    const s = summarize(b, "30d");
    expect(s.delta?.vsLabel).toBe("previous 30 days");
    expect(s.delta?.percent).toBe(100); // from 0
  });

  it("no delta when both periods are zero", () => {
    const b = make("usb", [0, 0, 0, 0, 0, 0, 0], [0, 0, 0, 0, 0, 0, 0]);
    const s = summarize(b, "7d");
    expect(s.total).toBe(0);
    expect(s.peak?.value).toBe(0);
    expect(s.delta).toBeNull();
  });
});

describe("ariaLabel", () => {
  it("sums the period, names the peak in full and the signed change", () => {
    const b = makeBuckets({
      range: "7d",
      channels: {
        browser: [10, 14, 12, 17, 13, 8, 5],
        email: [7, 7, 9, 10, 8, 4, 2],
      },
      prevChannels: { browser: [20, 20, 20, 20, 20, 20, 20] },
      now: TODAY,
    });
    const s = summarize(b, "7d");
    // totals: 17,21,21,27,21,12,7 → 126; prev 140 → down 10%.
    // Peak 27 sits on the Fri 20 Nov bucket.
    expect(ariaLabel(s, "7d")).toBe(
      "126 events over 7 days, peak Friday 20 November with 27, down 10 percent",
    );
  });

  it("reports a quiet period plainly", () => {
    const b = makeBuckets({ range: "7d", channels: {}, now: TODAY });
    expect(ariaLabel(summarize(b, "7d"), "7d")).toBe(
      "0 events over 7 days, no sensitive events",
    );
  });
});

describe("formatInt", () => {
  it("rounds and thousands-separates", () => {
    expect(formatInt(1234567)).toBe("1,234,567");
    expect(formatInt(1.4)).toBe("1");
  });
});

describe("no previous series, no invented change (O1)", () => {
  it("leaves the change out when the server sent no previous period", () => {
    const now = new Date(2026, 10, 25, 12, 0);
    const { buckets } = makeBucketsFromTotals({
      range: "7d",
      totals: [1, 2, 3, 4, 5, 6, 22],
      now,
    });
    const summary = summarize(buckets, "7d");
    expect(summary.delta).toBeNull();
    expect(ariaLabel(summary, "7d")).not.toMatch(/percent|no change/);
  });

  it("names an hour, not a weekday, as the 24 h peak", () => {
    const now = new Date(2026, 10, 25, 12, 0);
    const totals = Array.from({ length: 24 }, (_, i) => (i === 20 ? 9 : 1));
    const { buckets } = makeBucketsFromTotals({ range: "24h", totals, now });
    const label = ariaLabel(summarize(buckets, "24h"), "24h");
    expect(label).toMatch(/peak \d\d:00 with 9/);
  });
});

describe("the server's 'other' channel (G1)", () => {
  it("adds into the bucket total and is drawn only when it carries events", () => {
    const now = new Date(2026, 10, 26, 15, 0, 0);
    const buckets = makeBuckets({
      range: "7d",
      channels: {
        browser: [0, 0, 0, 0, 0, 0, 2],
        other: [0, 0, 0, 0, 0, 0, 1],
      },
      now,
    });
    expect(buckets[6]!.total).toBe(3);
    expect(visibleSeries(buckets, new Set(), true).series).toContain("other");
    const none = makeBuckets({
      range: "7d",
      channels: { browser: [0, 0, 0, 0, 0, 0, 2] },
      now,
    });
    expect(visibleSeries(none, new Set(), true).series).not.toContain("other");
  });
});
