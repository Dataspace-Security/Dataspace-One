import { describe, expect, it } from "vitest";
import {
  countedMatches,
  highlightSegments,
  resultLines,
  toneIndex,
} from "./dataTypesTester";

const text = "Aadhaar: 2345 6789 0124\nCard: 4111 1111 1111 1112";
const findings = [
  {
    id: "aadhaar",
    start: 9,
    end: 23,
    counted: true,
    reason: "Verhoeff checksum passed",
  },
  {
    id: "payment_card",
    start: 30,
    end: 49,
    counted: false,
    reason: "Failed the Luhn check, not counted",
  },
];

describe("the sample tester", () => {
  it("cuts the text into plain runs and spans", () => {
    const segs = highlightSegments(text, findings);
    expect(segs.map((s) => s.text).join("")).toBe(text);
    expect(segs[1]!.text).toBe("2345 6789 0124");
    expect(segs[1]!.finding?.id).toBe("aadhaar");
    expect(segs[3]!.finding?.counted).toBe(false);
  });

  it("drops overlapping and out-of-range spans", () => {
    const segs = highlightSegments("abcdef", [
      { id: "a", start: 0, end: 4, counted: true, reason: "" },
      { id: "b", start: 2, end: 5, counted: true, reason: "" },
      { id: "c", start: 3, end: 99, counted: true, reason: "" },
    ]);
    expect(segs.filter((s) => s.finding).map((s) => s.finding!.id)).toEqual([
      "a",
    ]);
    expect(segs.map((s) => s.text).join("")).toBe("abcdef");
  });

  it("lists counted identifiers first with their counts, refused ones at ×0", () => {
    const lines = resultLines([
      ...findings,
      {
        id: "aadhaar",
        start: 50,
        end: 64,
        counted: true,
        reason: "Verhoeff checksum passed",
      },
    ]);
    expect(lines).toEqual([
      {
        id: "aadhaar",
        counted: true,
        reason: "Verhoeff checksum passed",
        count: 2,
      },
      {
        id: "payment_card",
        counted: false,
        reason: "Failed the Luhn check, not counted",
        count: 0,
      },
    ]);
    expect(countedMatches(findings)).toBe(1);
    expect(toneIndex("aadhaar", lines)).toBe(1);
    expect(toneIndex("payment_card", lines)).toBe(0);
  });
});
