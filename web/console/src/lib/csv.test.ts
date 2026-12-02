import { describe, expect, it } from "vitest";
import { csvCell, csvLine, toCsv } from "./csv";

describe("csvCell", () => {
  it("defuses every formula prefix a spreadsheet acts on, a leading tab and CR included", () => {
    for (const lead of ["=", "+", "-", "@", "\t", "\r"]) {
      // The quote prefix comes first, inside the CSV quotes when there are any.
      expect(csvCell(`${lead}HYPERLINK("x")`)).toMatch(/^"?'/);
    }
    expect(csvCell("=1+1")).toBe("'=1+1");
    expect(csvCell("@SUM(A1)")).toBe("'@SUM(A1)");
    expect(csvCell("\tcmd")).toBe("'\tcmd");
    expect(csvCell("\rcmd")).toBe(`"'\rcmd"`);
  });

  it("quotes commas, quotes and line breaks, doubling quotes", () => {
    expect(csvCell("a, b")).toBe('"a, b"');
    expect(csvCell('say "hi"')).toBe('"say ""hi"""');
    expect(csvCell("two\nlines")).toBe('"two\nlines"');
  });

  it("leaves plain text alone and writes other values as themselves", () => {
    expect(csvCell("LAPTOP-7")).toBe("LAPTOP-7");
    expect(csvCell(12)).toBe("12");
    expect(csvCell(true)).toBe("true");
    expect(csvCell(null)).toBe("");
    expect(csvCell(undefined)).toBe("");
    expect(csvCell({ a: 1 })).toBe('"{""a"":1}"');
  });
});

describe("toCsv", () => {
  it("joins a header and rows, every cell through the guard", () => {
    expect(csvLine(["a", "=b"])).toBe("a,'=b");
    expect(
      toCsv(
        ["host", "note"],
        [
          ["h1", "-rm"],
          ["h2", "ok, fine"],
        ],
      ),
    ).toBe('host,note\nh1,\'-rm\nh2,"ok, fine"');
  });
});
