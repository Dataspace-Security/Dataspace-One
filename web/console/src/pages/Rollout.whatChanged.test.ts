import { describe, expect, it } from "vitest";
import { previousInScope } from "./Rollout";

// "What changed" compares the rolling bundle with the one it replaced in
// its own scope: versions count up across every scope, so the previous
// version number may belong to another device group.
const b = (version: number, device_group_id?: string) => ({
  id: `b${version}`,
  version,
  device_group_id,
  policy_count: 1,
  compiled_at: "2026-11-01T00:00:00Z",
});

describe("previousInScope", () => {
  it("finds the newest earlier bundle in the same scope", () => {
    const bundles = [b(1), b(2, "finance"), b(3), b(4, "finance"), b(5)];
    expect(previousInScope(bundles, 5)).toBe(3);
    expect(previousInScope(bundles, 4, "finance")).toBe(2);
  });

  it("has none for the first bundle in a scope", () => {
    expect(previousInScope([b(1), b(2, "finance")], 2, "finance")).toBe(
      undefined,
    );
  });
});
