import { describe, expect, it } from "vitest";
import type { PatchUpdate } from "./patchLive";
import {
  devicesByPackage,
  patchesDescription,
  sortUpdates,
  vendorCounts,
} from "./patchTable";

const u = (over: Partial<PatchUpdate>) =>
  ({
    title: "t",
    vendor: "",
    severity: "",
    kev: [],
    release_date: "",
    ...over,
  }) as PatchUpdate;

describe("patch table helpers", () => {
  it("sorts known exploited first, then by severity, and by name or date", () => {
    const rows = [
      u({ title: "b", severity: "low", release_date: "2026-11-01" }),
      u({ title: "a", severity: "critical", release_date: "2026-11-20" }),
      u({
        title: "c",
        severity: "low",
        kev: [{ cve: "x" }] as never,
        release_date: "2026-10-01",
      }),
    ];
    expect(sortUpdates(rows, "severity", "desc").map((r) => r.title)).toEqual([
      "c",
      "a",
      "b",
    ]);
    expect(sortUpdates(rows, "package", "asc").map((r) => r.title)).toEqual([
      "a",
      "b",
      "c",
    ]);
    expect(sortUpdates(rows, "released", "desc").map((r) => r.title)).toEqual([
      "a",
      "b",
      "c",
    ]);
    expect(sortUpdates(rows, undefined, "asc")).toBe(rows);
  });

  it("counts vendors and names the devices missing each package", () => {
    expect(
      vendorCounts([
        u({ vendor: "Microsoft" }),
        u({ vendor: "Google" }),
        u({ vendor: "Microsoft" }),
      ]),
    ).toEqual({
      Google: 1,
      Microsoft: 2,
    });
    const m = devicesByPackage({
      needed: [
        { endpoint_id: "d1", hostname: "a", packages: [{ package_id: "p1" }] },
        { endpoint_id: "d2", hostname: "", packages: [{ package_id: "p1" }] },
      ],
    } as never);
    expect(m.get("p1")).toEqual([
      { id: "d1", hostname: "a" },
      { id: "d2", hostname: "d2" },
    ]);
    expect(patchesDescription(14)).toBe(
      "Missing OS and app updates across 14 devices, with known-exploited ones first.",
    );
  });
});
