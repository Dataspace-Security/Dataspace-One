import { describe, expect, it } from "vitest";
import type { User } from "./api";
import { assignableMembers, memberLabel } from "./assign";

const u = (id: string, role: string, extra: Partial<User> = {}): User => ({
  id,
  email: `${id}@acme.in`,
  role,
  may_view_evidence: false,
  disabled: false,
  ...extra,
});

describe("assignableMembers", () => {
  it("offers active owners, admins and analysts other than yourself", () => {
    const users = [
      u("me", "admin"),
      u("arjun", "analyst", { display_name: "Arjun Mehta" }),
      u("priya", "auditor"),
      u("meera", "admin"),
      u("ravi", "analyst", { disabled: true }),
      u("samiran", "owner"),
    ];
    expect(assignableMembers(users, "me").map((x) => x.id)).toEqual([
      "arjun",
      "meera",
      "samiran",
    ]);
  });
});

describe("memberLabel", () => {
  it("prefers the name and says the role", () => {
    expect(
      memberLabel(u("arjun", "analyst", { display_name: "Arjun Mehta" })),
    ).toBe("Arjun Mehta (analyst)");
    expect(memberLabel(u("meera", "admin"))).toBe("meera@acme.in (admin)");
  });
});
