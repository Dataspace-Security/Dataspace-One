import { describe, expect, it } from "vitest";
import type { ClassifierEntry } from "../lib/api";
import { filterClassifiers } from "./Classifiers";

const c = (over: Partial<ClassifierEntry>): ClassifierEntry => ({
  kind: "fingerprint",
  id: "merger-memo",
  name: "merger-memo",
  status: "live",
  used_by: [],
  ...over,
});

describe("filterClassifiers", () => {
  const all = [
    c({}),
    c({
      kind: "custom_detector",
      id: "custom_emp",
      name: "Employee ID",
      used_by: [{ id: "p1", name: "Block HR exports", enabled: true }],
    }),
    c({ kind: "label", id: "RESTRICTED", name: "RESTRICTED", built_in: true }),
  ];
  it("filters by kind", () => {
    expect(filterClassifiers(all, "label", "", false)).toHaveLength(1);
    expect(filterClassifiers(all, "all", "", false)).toHaveLength(3);
  });
  it("searches names, ids and the policies that use them", () => {
    expect(filterClassifiers(all, "all", "hr exports", false)[0]?.id).toBe(
      "custom_emp",
    );
    expect(filterClassifiers(all, "all", "custom_", false)).toHaveLength(1);
  });
  it("can show only what no policy uses", () => {
    expect(filterClassifiers(all, "all", "", true).map((x) => x.id)).toEqual([
      "merger-memo",
      "RESTRICTED",
    ]);
  });
});
