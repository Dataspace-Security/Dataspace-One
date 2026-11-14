import { describe, expect, it } from "vitest";
import type { RbacPermission, RbacRole } from "./api";
import {
  BUILTIN_ROLES,
  BUILTIN_RANK,
  groupPermissions,
  permissionCount,
  permissionDescription,
  roleNameProblem,
} from "./rbac";

function role(over: Partial<RbacRole> = {}): RbacRole {
  return {
    name: "patch-reviewer",
    description: "Reviews but does not deploy",
    permissions: ["patch.approve"],
    created_at: "2026-09-01T00:00:00Z",
    updated_at: "2026-09-01T00:00:00Z",
    ...over,
  };
}

const CATALOGUE: RbacPermission[] = [
  {
    name: "patch.approve",
    description:
      "Approve, reject or revoke patch packages and patch deployments",
    group: "patch",
  },
  {
    name: "patch.deploy",
    description:
      "Create patch deployments and pause, resume, cancel or advance them",
    group: "patch",
  },
  {
    name: "scim.manage",
    description: "Provision users and groups through SCIM",
    group: "identity",
  },
];

describe("roleNameProblem", () => {
  const existing = [role()];

  it("accepts a fresh valid name", () => {
    expect(roleNameProblem("release-engineer", existing)).toBeUndefined();
  });

  it("refuses a built-in role name", () => {
    expect(roleNameProblem("owner", existing)).toMatch(/built-in/);
  });

  it("refuses a duplicate name", () => {
    expect(roleNameProblem("patch-reviewer", existing)).toMatch(
      /already exists/,
    );
  });

  it("refuses shapes the server would", () => {
    expect(roleNameProblem("Owner", existing)).toBeDefined();
    expect(roleNameProblem("a", existing)).toBeDefined();
    expect(roleNameProblem("-x", existing)).toBeDefined();
    expect(roleNameProblem("a".repeat(41), existing)).toBeDefined();
  });
});

describe("groupPermissions", () => {
  it("keeps the catalogue's group order and each group's order", () => {
    const groups = groupPermissions(CATALOGUE);
    expect(groups.map((g) => g.group)).toEqual(["patch", "identity"]);
    expect(groups[0]!.permissions.map((p) => p.name)).toEqual([
      "patch.approve",
      "patch.deploy",
    ]);
  });
});

describe("permissionDescription", () => {
  it("looks the description up, and falls back to the name", () => {
    expect(permissionDescription(CATALOGUE, "patch.approve")).toMatch(
      /Approve, reject/,
    );
    expect(permissionDescription(CATALOGUE, "unknown.perm")).toBe(
      "unknown.perm",
    );
  });
});

describe("permissionCount", () => {
  it("names a zero count instead of counting it", () => {
    expect(permissionCount(role({ permissions: [] }))).toBe("no permissions");
    expect(permissionCount(role())).toBe("1 permission");
    expect(permissionCount(role({ permissions: ["a", "b"] }))).toBe(
      "2 permissions",
    );
  });
});

describe("BUILTIN_RANK", () => {
  it("is the four built-in roles, rank order, matching the catalogue's matrix", () => {
    expect(BUILTIN_RANK).toEqual(BUILTIN_ROLES);
    expect(BUILTIN_RANK).toEqual(["owner", "admin", "analyst", "auditor"]);
  });
});
