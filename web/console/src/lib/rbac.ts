import type { RbacPermission, RbacRole } from "./api";

/**
 * The Roles page's rules, as plain functions.
 *
 * Kept out of the component the way members.ts and webhooks.ts are: the
 * name the server accepts, how the catalogue groups render, and how a
 * role's permissions read in a cell are decisions the tests can call
 * without rendering. The server enforces every rule again; these only
 * keep the form honest before a request is spent.
 */

/** Mirrors rbacRoleName in internal/server/api/rbac.go. */
export const ROLE_NAME_RE = /^[a-z][a-z0-9_-]{1,39}$/;

/** The four built-in role names the catalogue never redefines. */
export const BUILTIN_ROLES = ["owner", "admin", "analyst", "auditor"];

export function roleNameProblem(
  name: string,
  existing: readonly RbacRole[],
): string | undefined {
  const n = name.trim();
  if (!ROLE_NAME_RE.test(n))
    return "A role name is 2–40 characters: lowercase letters, digits, - and _, starting with a letter.";
  if (BUILTIN_ROLES.includes(n))
    return `${n} is a built-in role and cannot be redefined.`;
  if (existing.some((r) => r.name === n))
    return `A role named ${n} already exists.`;
  return undefined;
}

/** One group of the catalogue, in the catalogue's own order. */
export interface PermissionGroup {
  group: string;
  permissions: RbacPermission[];
}

/**
 * The catalogue's `group` fields in first-seen order, permissions inside
 * each group in the server's order -- so a tenant that edits the catalogue
 * is never re-sorted into a different shape.
 */
export function groupPermissions(
  catalogue: readonly RbacPermission[],
): PermissionGroup[] {
  const byGroup = new Map<string, RbacPermission[]>();
  for (const p of catalogue) {
    const bucket = byGroup.get(p.group);
    if (bucket) bucket.push(p);
    else byGroup.set(p.group, [p]);
  }
  return [...byGroup.entries()].map(([group, permissions]) => ({
    group,
    permissions,
  }));
}

/** A permission's one-line description from the catalogue, or its name. */
export function permissionDescription(
  catalogue: readonly RbacPermission[],
  name: string,
): string {
  return catalogue.find((p) => p.name === name)?.description ?? name;
}

/** "3 permissions" or "no permissions" -- the cell's tail. */
export function permissionCount(role: RbacRole): string {
  const n = role.permissions.length;
  return n === 0 ? "no permissions" : `${n} permission${n === 1 ? "" : "s"}`;
}

/** The built-in matrix's column labels, in the owner→auditor rank order. */
export const BUILTIN_RANK = ["owner", "admin", "analyst", "auditor"];
