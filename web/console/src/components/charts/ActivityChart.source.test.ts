// The revamp rule: colours come from CSS variables only. Nothing in the
// Sensitive activity module may hard-code a hex — a test pins that, and the
// channel→token mapping (--chart-1…5 = browser/email/usb/cloud/ai,
// fallback total re-uses the teal --chart-1) stays in place.
import { beforeAll, describe, expect, it } from "vitest";

const MODULE_FILES = [
  "ActivityChart.tsx",
  "ActivityChartTooltip.tsx",
  "ActivityLegend.tsx",
  "ActivityChartTable.tsx",
];

const HEX_COLOR = /#(?:[0-9a-fA-F]{3}\b|[0-9a-fA-F]{6}\b|[0-9a-fA-F]{8}\b)/g;

let sources: Record<string, string>;
beforeAll(async () => {
  const fs = await import("node:" + "fs");
  const path = await import("node:" + "path");
  const dir = new URL(".", import.meta.url).pathname;
  sources = Object.fromEntries(
    MODULE_FILES.map((name) => [
      name,
      fs.readFileSync(path.join(dir, name), "utf8"),
    ]),
  );
});

describe("no hard-coded colour in the module", () => {
  it("contains no hex colour literal (url() gradient ids are not colours)", () => {
    for (const [name, text] of Object.entries(sources)) {
      const hits = text.match(HEX_COLOR);
      expect(
        hits,
        `${name}: ${hits?.join(", ")} — colours come from var(--chart-N)`,
      ).toBeNull();
    }
  });

  it("maps each channel to its fixed --chart-N token, in DESIGN-SYSTEM order", () => {
    const expected = [
      'browser: "var(--chart-1)"',
      'email: "var(--chart-2)"',
      'usb: "var(--chart-3)"',
      'cloud: "var(--chart-4)"',
      'ai: "var(--chart-5)"',
      'total: "var(--chart-1)"',
    ];
    for (const line of expected) {
      expect(
        sources["ActivityChart.tsx"]?.includes(line),
        `ActivityChart.tsx should keep ${line}`,
      ).toBe(true);
    }
  });

  it("the legend chips reuse the same tokens as the series fills", () => {
    expect(sources["ActivityLegend.tsx"]).toContain("seriesColor");
  });
});
