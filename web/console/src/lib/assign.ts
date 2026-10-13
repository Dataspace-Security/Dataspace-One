/**
 * Who an incident can be handed to: the same rule the server applies
 * (canTriageRole in internal/server/api/triage.go) -- an active owner, admin
 * or analyst -- minus the person choosing, who has "Assign to me" already.
 */
import type { User } from "./api";

const TRIAGE_ROLES = new Set(["owner", "admin", "analyst"]);

export function assignableMembers(
  users: readonly User[],
  selfId: string,
): User[] {
  return users
    .filter((u) => !u.disabled && TRIAGE_ROLES.has(u.role) && u.id !== selfId)
    .sort((a, b) => memberLabel(a).localeCompare(memberLabel(b)));
}

/** "Arjun Mehta (analyst)", or the email when there is no name. */
export function memberLabel(
  u: Pick<User, "email" | "display_name" | "role">,
): string {
  return `${u.display_name || u.email} (${u.role})`;
}
