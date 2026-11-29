import { describe, expect, it } from "vitest";
import type { ClassifierEntry } from "./api";
import { DATA_TYPES_PATH, dataTypeTabCounts } from "./dataTypeCounts";

const e = (kind: ClassifierEntry["kind"], id: string): ClassifierEntry => ({
  kind,
  id,
  name: id,
  status: "live",
  used_by: [],
});

describe("dataTypeTabCounts", () => {
  it("counts each tab's own kind, and every row on All data types", () => {
    expect(
      dataTypeTabCounts([
        e("detector", "aadhaar"),
        e("label", "RESTRICTED"),
        e("fingerprint", "memo"),
        e("custom_detector", "emp"),
        e("custom_detector", "falcon"),
        e("dataset", "customers"),
      ]),
    ).toEqual({
      "/data-types": 6,
      "/data-types/fingerprints": 1,
      "/data-types/detectors": 2,
      "/data-types/datasets": 1,
    });
  });

  it("knows the Data types pages by their old and new addresses", () => {
    for (const p of [
      "/data-types",
      "/data-types/datasets",
      "/classifiers",
      "/fingerprints",
    ])
      expect(DATA_TYPES_PATH.test(p)).toBe(true);
    expect(DATA_TYPES_PATH.test("/destinations")).toBe(false);
    expect(DATA_TYPES_PATH.test("/data-flow")).toBe(false);
  });
});
