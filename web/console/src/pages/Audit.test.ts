import { describe, expect, it } from "vitest";
import { describeDetail } from "./Audit";

// The detail column of the audit table. Two or three scalars, rendered as a
// phrase rather than dumped as JSON, because this sits in a table an auditor
// scans rather than reads.

describe("describeDetail", () => {
  it("renders scalars as a phrase", () => {
    expect(describeDetail({ enabled: false, version: 3 })).toBe(
      "enabled=false, version=3",
    );
  });

  it("is empty when there is no detail", () => {
    expect(describeDetail(undefined)).toBe("");
    expect(describeDetail({})).toBe("");
  });

  // Nested values fall back to JSON rather than being flattened. `[object
  // Object]` next to real values looks like a scalar and is not, and an auditor
  // reading a deletion count has no way to tell it was hiding something.
  it("does not flatten a nested value into something that looks scalar", () => {
    const got = describeDetail({ deleted: { events: 4, findings: 2 } });
    expect(got).not.toContain("[object Object]");
    expect(got).toBe('deleted={"events":4,"findings":2}');
  });

  it("keeps an explicit null visible", () => {
    expect(describeDetail({ assigned_to: null })).toBe("assigned_to=null");
  });
});
