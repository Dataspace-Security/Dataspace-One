import { describe, expect, it } from "vitest";
import { deviceActions, nextMenuIndex } from "./deviceActions";

const active = { RetiredAt: null, RolloutRing: 3 };
const pilot = { RetiredAt: null, RolloutRing: 0 };
const retired = { RetiredAt: "2026-09-01T00:00:00Z", RolloutRing: 3 };

const ids = (items: { id: string }[]) => items.map((i) => i.id);

describe("deviceActions", () => {
  it("gives an administrator the full set on a live machine", () => {
    expect(ids(deviceActions(active, "admin"))).toEqual([
      "details",
      "copy-id",
      "query",
      "pilot",
      "revoke",
      "retire",
    ]);
    expect(ids(deviceActions(active, "owner"))).toEqual(
      ids(deviceActions(active, "admin")),
    );
  });

  it("marks the destructive items and separates them", () => {
    const items = deviceActions(active, "admin");
    const retire = items.find((i) => i.id === "retire");
    const revoke = items.find((i) => i.id === "revoke");
    expect(retire?.danger).toBe(true);
    expect(revoke?.dividerBefore).toBe(true);
    expect(items.find((i) => i.id === "query")?.danger).toBeUndefined();
  });

  it("offers only reinstate on a retired machine", () => {
    expect(ids(deviceActions(retired, "admin"))).toEqual([
      "details",
      "copy-id",
      "reinstate",
    ]);
    // Nothing to query and nothing to reinstate for a non-admin.
    expect(ids(deviceActions(retired, "analyst"))).toEqual([
      "details",
      "copy-id",
    ]);
  });

  it("lets an analyst read and query, never retire", () => {
    expect(ids(deviceActions(active, "analyst"))).toEqual([
      "details",
      "copy-id",
      "query",
    ]);
  });

  it("gives an auditor only the read items", () => {
    expect(ids(deviceActions(active, "auditor"))).toEqual([
      "details",
      "copy-id",
    ]);
  });

  it("flips the pilot label with the ring", () => {
    expect(
      deviceActions(active, "admin").find((i) => i.id === "pilot")?.label,
    ).toBe("Make a pilot machine");
    expect(
      deviceActions(pilot, "admin").find((i) => i.id === "pilot")?.label,
    ).toBe("Remove from pilot");
  });
});

describe("nextMenuIndex", () => {
  it("moves with the arrows and wraps", () => {
    expect(nextMenuIndex("ArrowDown", -1, 3)).toBe(0);
    expect(nextMenuIndex("ArrowDown", 2, 3)).toBe(0);
    expect(nextMenuIndex("ArrowUp", 0, 3)).toBe(2);
    expect(nextMenuIndex("ArrowUp", -1, 3)).toBe(2);
    expect(nextMenuIndex("Home", 2, 3)).toBe(0);
    expect(nextMenuIndex("End", 0, 3)).toBe(2);
  });

  it("ignores other keys and an empty menu", () => {
    expect(nextMenuIndex("Enter", 1, 3)).toBeUndefined();
    expect(nextMenuIndex("ArrowDown", 0, 0)).toBeUndefined();
  });
});
