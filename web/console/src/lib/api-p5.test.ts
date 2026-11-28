import { describe, expect, it } from "vitest";
import { directoryGroupDetail } from "./api-p5";

describe("directoryGroupDetail", () => {
  it("counts the people", () => {
    expect(directoryGroupDetail({ id: "g", name: "Finance", members: 1, unmatched: 0 })).toBe("1 person");
    expect(directoryGroupDetail({ id: "g", name: "Finance", members: 3 })).toBe("3 people");
  });

  it("says who a rule on the group cannot reach yet (H4)", () => {
    expect(directoryGroupDetail({ id: "g", name: "Finance", members: 3, unmatched: 2 })).toBe(
      "3 people · 2 not seen signed in to any device under a matching name, so it can't be enforced for them yet",
    );
  });
});
