import { describe, expect, it } from "vitest";
import { crumbsFor, isDetailPath } from "./shellLayout";

describe("detail crumbs", () => {
  it("knows the record pages, not the static Add devices page", () => {
    expect(isDetailPath("/devices/abc")).toBe(true);
    expect(isDetailPath("/incidents/abc")).toBe(true);
    expect(isDetailPath("/devices/add")).toBe(false);
    expect(isDetailPath("/devices")).toBe(false);
    expect(isDetailPath("/incidents")).toBe(false);
  });

  it("names the device or incident as the last crumb once it is known", () => {
    const plain = crumbsFor("/devices/abc", "Acme");
    const named = crumbsFor("/devices/abc", "Acme", "ACME-BLR-005");
    expect(named).toEqual([...plain.slice(0, -1), "ACME-BLR-005"]);
    expect(crumbsFor("/incidents/x", "Acme", "4 events on USB").at(-1)).toBe(
      "4 events on USB",
    );
  });

  it("keeps the usual label until the name is known, and off detail pages", () => {
    expect(crumbsFor("/devices/abc", "Acme", undefined)).toEqual(
      crumbsFor("/devices/abc", "Acme"),
    );
    expect(crumbsFor("/devices/abc", "Acme", "  ")).toEqual(
      crumbsFor("/devices/abc", "Acme"),
    );
    expect(crumbsFor("/devices", "Acme", "ACME-BLR-005")).toEqual(
      crumbsFor("/devices", "Acme"),
    );
  });
});
