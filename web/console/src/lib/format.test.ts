import { describe, expect, it } from "vitest";
import {
  bandOf,
  describeMatches,
  relativeTime,
  shortPath,
  toneOf,
} from "./format";

describe("bandOf", () => {
  it("matches the server's thresholds", () => {
    // These mirror internal/server/risk.BandOf. If they drift, a score and its
    // badge disagree on screen.
    expect(bandOf(0)).toBe("low");
    expect(bandOf(30)).toBe("low");
    expect(bandOf(31)).toBe("medium");
    expect(bandOf(60)).toBe("medium");
    expect(bandOf(61)).toBe("high");
    expect(bandOf(80)).toBe("high");
    expect(bandOf(81)).toBe("critical");
    expect(bandOf(100)).toBe("critical");
  });
});

describe("toneOf", () => {
  it("gives every band a distinct status tone", () => {
    const tones = new Set(
      (["low", "medium", "high", "critical"] as const).map(toneOf),
    );
    expect(tones.size).toBe(4);
  });
});

describe("relativeTime", () => {
  const at = (offsetMs: number) =>
    new Date(Date.now() + offsetMs).toISOString();

  it("describes the past", () => {
    expect(relativeTime(at(-5 * 60_000))).toBe("5m ago");
    expect(relativeTime(at(-3 * 3_600_000))).toBe("3h ago");
    expect(relativeTime(at(-5 * 86_400_000))).toBe("5d ago");
  });

  // The bug this catches: an expiry seven days out rendered as "just now",
  // so every enrollment token looked like it had already lapsed.
  it("describes the future", () => {
    expect(relativeTime(at(7 * 86_400_000))).toBe("in 7d");
    expect(relativeTime(at(2 * 3_600_000))).toBe("in 2h");
    expect(relativeTime(at(90 * 60_000))).toBe("in 2h");
  });

  it("handles missing and malformed input", () => {
    expect(relativeTime(undefined)).toBe("never");
    expect(relativeTime(null)).toBe("never");
    expect(relativeTime("not a date")).toBe("unknown");
  });
});

describe("shortPath", () => {
  it("keeps the filename, which is the part an analyst recognises", () => {
    const path =
      "C:\\Users\\priya\\Documents\\Archive\\2026\\Customer_KYC.xlsx";
    const short = shortPath(path, 24);
    expect(short.endsWith("Customer_KYC.xlsx")).toBe(true);
    expect(short.length).toBeLessThanOrEqual(24);
  });

  it("leaves short paths alone", () => {
    expect(shortPath("notes.txt")).toBe("notes.txt");
    expect(shortPath(undefined)).toBe("");
  });
});

describe("describeMatches", () => {
  it("orders detectors by count", () => {
    expect(
      describeMatches({
        pan: { count: 3, confidence: 0.7 },
        aadhaar: { count: 412, confidence: 0.95 },
      }),
    ).toBe("aadhaar ×412, pan ×3");
  });

  it("is empty when nothing was detected", () => {
    expect(describeMatches({})).toBe("");
    expect(describeMatches(undefined)).toBe("");
  });
});
