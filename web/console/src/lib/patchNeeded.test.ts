import { describe, expect, it } from "vitest";
import type { PatchNeeded, PatchNeededEndpoint } from "./api";
import {
  filterEndpoints,
  gapSummary,
  noGapsMessage,
  severityCounts,
  severityTone,
} from "./patchNeeded";

const ep = (
  hostname: string,
  severities: string[],
  over: Partial<PatchNeededEndpoint> = {},
): PatchNeededEndpoint => ({
  endpoint_id: hostname,
  hostname,
  os: "windows",
  os_version: "Windows 11",
  build: 26100,
  arch: "x64",
  groups: ["finance"],
  site: "Pune",
  agent_version: "1.0",
  inventory_at: "2026-01-01T00:00:00Z",
  packages: severities.map((s, i) => ({
    package_id: `${hostname}-${i}`,
    title: "t",
    vendor: "v",
    version: "1",
    kb: "KB1",
    severity: s,
    kind: "msu",
  })),
  ...over,
});

const data = (over: Partial<PatchNeeded> = {}): PatchNeeded => ({
  needed: [],
  approved_packages: [],
  total_endpoints: 4,
  total_needed: 0,
  total_approved: 2,
  inventory_unreported: 0,
  ...over,
});

describe("severityCounts", () => {
  it("counts each missing patch on each endpoint once", () => {
    expect(
      severityCounts([
        ep("a", ["critical", "low"]),
        ep("b", ["Critical", "important"]),
      ]),
    ).toEqual({ critical: 2, low: 1, important: 1 });
  });
});

describe("filterEndpoints", () => {
  const all = [
    ep("pune-01", ["low"]),
    ep("blr-02", ["critical"], { site: "Bengaluru", groups: ["eng"] }),
  ];
  it("searches hostname, site and group", () => {
    expect(filterEndpoints(all, "PUNE", "").map((e) => e.hostname)).toEqual([
      "pune-01",
    ]);
    expect(filterEndpoints(all, "eng", "").map((e) => e.hostname)).toEqual([
      "blr-02",
    ]);
    expect(filterEndpoints(all, "", "")).toHaveLength(2);
  });
  it("keeps endpoints missing at least one patch of the severity", () => {
    expect(filterEndpoints(all, "", "critical").map((e) => e.hostname)).toEqual(
      ["blr-02"],
    );
    expect(filterEndpoints(all, "pune", "critical")).toEqual([]);
  });
});

describe("noGapsMessage", () => {
  it("does not call an empty catalogue compliant", () => {
    expect(noGapsMessage(data({ total_approved: 0 }))).toMatch(
      /No packages are approved/,
    );
  });
  it("does not call a fleet compliant that has not reported", () => {
    expect(noGapsMessage(data({ inventory_unreported: 3 }))).toMatch(
      /3 of 4 have not reported an inventory/,
    );
    expect(noGapsMessage(data({ inventory_unreported: 1 }))).toMatch(
      /1 of 4 has not reported/,
    );
  });
  it("says compliant only when something is approved and everyone reported", () => {
    expect(noGapsMessage(data())).toBe(
      "No endpoint is missing an approved patch. The fleet is compliant.",
    );
    expect(noGapsMessage(data({ total_endpoints: 0 }))).toMatch(
      /No endpoint is enrolled/,
    );
  });
});

describe("gapSummary and severityTone", () => {
  it("flags unconfirmed gaps in the heading", () => {
    expect(gapSummary(data({ total_needed: 2, inventory_unreported: 1 }))).toBe(
      "2 of 4 endpoints are missing at least one approved patch. 1 has not reported an inventory, so its gaps are unconfirmed.",
    );
  });
  it("gives every severity a tone", () => {
    expect(severityTone("critical")).toBe("critical");
    expect(severityTone("Important")).toBe("serious");
    expect(severityTone("nonsense")).toBe("info");
  });
});
