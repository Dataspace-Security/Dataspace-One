import { describe, expect, it } from "vitest";
import { directoryGroupDetail, directoryGroupWarning } from "./api-p5";

describe("directoryGroupDetail", () => {
  it("counts the people", () => {
    expect(
      directoryGroupDetail({
        id: "g",
        name: "Finance",
        members: 1,
        unmatched: 0,
      }),
    ).toBe("1 person");
    expect(
      directoryGroupDetail({
        id: "g",
        name: "Finance",
        members: 3,
        unmatched: 2,
      }),
    ).toBe("3 people");
  });
});

describe("directoryGroupWarning", () => {
  it("says nothing when everyone has been seen", () => {
    expect(
      directoryGroupWarning({
        id: "g",
        name: "Finance",
        members: 3,
        unmatched: 0,
      }),
    ).toBeUndefined();
    expect(
      directoryGroupWarning({ id: "g", name: "Finance", members: 3 }),
    ).toBeUndefined();
  });

  it("says who a rule on the group cannot reach yet, under the mapped-domain rule (NEW-H2)", () => {
    expect(
      directoryGroupWarning({
        id: "g",
        name: "Finance",
        members: 3,
        unmatched: 2,
      }),
    ).toBe(
      "Finance: 2 people not yet seen signed in to any device as their address or as a mapped Windows domain (DOMAIN\\name), so this rule can't be enforced for them yet.",
    );
    expect(
      directoryGroupWarning(
        { id: "g", name: "Finance", members: 3, unmatched: 1 },
        true,
      ),
    ).toBe(
      "Finance: 1 person not yet seen signed in to any device as their address or as a mapped Windows domain (DOMAIN\\name), so this rule can't exclude them yet.",
    );
  });

  it("never mentions a bare sign-in name as a match", () => {
    expect(
      directoryGroupWarning({ id: "g", name: "F", members: 1, unmatched: 1 }),
    ).not.toMatch(/part before the @|bare/);
  });
});
