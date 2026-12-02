import type { Invitation, Member, PendingRole } from "./api";

/**
 * The Members page's rules, as plain functions.
 *
 * Kept out of the component for the same reason nav.ts is: who may change
 * whose role, which tab a row belongs to, and which invited address looks
 * like it is outside the organisation are decisions the tests can call
 * without rendering anything. The server enforces every permission rule
 * again; these exist so the page never offers a control the server would
 * refuse.
 */

/** "employee" (0170) signs in to My activity only: their own events,
 *  requests and the notice. It holds no console permission. */
export const ROLES = [
  "owner",
  "admin",
  "analyst",
  "auditor",
  "employee",
] as const;
export type Role = (typeof ROLES)[number];

export type MemberTab = "all" | "admins" | "invited" | "suspended";

export const TABS: readonly { value: MemberTab; label: string }[] = [
  { value: "all", label: "All" },
  { value: "admins", label: "Admins" },
  { value: "invited", label: "Invited" },
  { value: "suspended", label: "Suspended" },
];

/** One line of the table: a member, or an invitation not yet accepted. */
export interface MemberRow {
  kind: "member" | "invited";
  id: string;
  email: string;
  display_name?: string;
  role: string;
  /** "sso" or "email_code" for a member; an invitee always signs in by code. */
  auth: string;
  last_seen_at?: string;
  /** Suspended (members only). */
  disabled: boolean;
  /** Past its expiry (invitations only); still listed so it can be resent. */
  expired: boolean;
  /** The signed-in person's own row. */
  isYou: boolean;
  /** May read the masked evidence behind an event (members only). */
  mayViewEvidence: boolean;
  /** An Owner or Admin grant waiting for a second person (members only). */
  pendingRole?: PendingRole;
}

export function toRows(
  members: readonly Member[],
  invitations: readonly Invitation[],
  selfID: string,
): MemberRow[] {
  const rows: MemberRow[] = members
    .filter((m) => !m.removed_at)
    .map((m) => ({
      kind: "member",
      id: m.id,
      email: m.email,
      display_name: m.display_name,
      role: m.role,
      auth: m.auth ?? "email_code",
      last_seen_at: m.last_seen_at,
      disabled: m.disabled,
      expired: false,
      isYou: m.id === selfID,
      mayViewEvidence: m.may_view_evidence,
      pendingRole: m.pending_role,
    }));
  for (const inv of invitations) {
    rows.push({
      kind: "invited",
      id: inv.id,
      email: inv.email,
      role: inv.role,
      auth: "email_code",
      disabled: false,
      expired: inv.expired,
      isYou: false,
      mayViewEvidence: false,
    });
  }
  return rows;
}

/** The board's rule: All hides the suspended; Admins is by role whatever
 *  the status; the other two are the status itself. */
export function inTab(row: MemberRow, tab: MemberTab): boolean {
  switch (tab) {
    case "all":
      return !row.disabled;
    case "admins":
      return row.role === "owner" || row.role === "admin";
    case "invited":
      return row.kind === "invited";
    case "suspended":
      return row.disabled;
  }
}

export function tabCounts(
  rows: readonly MemberRow[],
): Record<MemberTab, number> {
  const counts: Record<MemberTab, number> = {
    all: 0,
    admins: 0,
    invited: 0,
    suspended: 0,
  };
  for (const row of rows) {
    for (const tab of TABS) {
      if (inTab(row, tab.value)) counts[tab.value] += 1;
    }
  }
  return counts;
}

/** Rows in `tab` whose name or address contains `query`, case-insensitively. */
export function filterRows(
  rows: readonly MemberRow[],
  tab: MemberTab,
  query: string,
): MemberRow[] {
  const q = query.trim().toLowerCase();
  return rows.filter(
    (row) =>
      inTab(row, tab) &&
      (!q ||
        row.email.toLowerCase().includes(q) ||
        (row.display_name ?? "").toLowerCase().includes(q)),
  );
}

export type MemberStatus = "active" | "invited" | "expired" | "suspended";

export function statusOf(row: MemberRow): MemberStatus {
  if (row.kind === "invited") return row.expired ? "expired" : "invited";
  return row.disabled ? "suspended" : "active";
}

/** What the row's avatar shows: two letters from the display name when
 *  there is one, otherwise from the address. */
export function initialsOf(email: string, displayName?: string): string {
  const name = (displayName ?? "").trim();
  if (name) {
    const words = name.split(/\s+/).filter(Boolean);
    const first = words[0]?.charAt(0) ?? "";
    const second = words[1]?.charAt(0) ?? "";
    return (first + second || name.slice(0, 2)).toUpperCase();
  }
  const local = email.split("@")[0] ?? email;
  const parts = local.split(/[._-]+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0]!.charAt(0) + parts[1]!.charAt(0)).toUpperCase();
  }
  return local.slice(0, 2).toUpperCase();
}

/* --- Invitations ----------------------------------------------------------- */

const EMAIL_SHAPE = /^[^\s@,;]+@[^\s@,;]+\.[^\s@,;]+$/;

/** Splits a pasted list on commas, semicolons and whitespace; keeps the
 *  tokens that look like addresses, lower-cased and de-duplicated, in the
 *  order first seen. */
export function parseEmails(text: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const token of text.split(/[,;\s]+/)) {
    const email = token.trim().toLowerCase();
    if (!email || !EMAIL_SHAPE.test(email) || seen.has(email)) continue;
    seen.add(email);
    out.push(email);
  }
  return out;
}

export function domainOf(email: string): string {
  const at = email.lastIndexOf("@");
  return at < 0 ? "" : email.slice(at + 1).toLowerCase();
}

/** The addresses whose domain differs from the inviter's own -- the
 *  board's "one address is outside acme.in" warning. The inviter's domain
 *  stands in for the organisation's, since the server has no notion of a
 *  tenant domain unless SSO restricts one. */
export function outsideDomain(
  emails: readonly string[],
  inviterEmail: string,
): string[] {
  const home = domainOf(inviterEmail);
  if (!home) return [];
  return emails.filter((e) => domainOf(e) !== home);
}

/** "Send 3 invites" / "Send 1 invite" / "Send invites" when nothing parses. */
export function sendLabel(count: number): string {
  if (count === 0) return "Send invites";
  return `Send ${count} invite${count === 1 ? "" : "s"}`;
}

/* --- Permissions, mirroring internal/server/api/members.go ------------------ */

export interface Actor {
  id: string;
  role: string;
}

export interface Refusal {
  ok: boolean;
  /** Why not, in the words the control's tooltip shows. */
  reason?: string;
}

const OK: Refusal = { ok: true };

function isAdmin(role: string): boolean {
  return role === "owner" || role === "admin";
}

/** The roles `actor` may set on someone else. An admin never sees "owner"
 *  as a choice; the server refuses it, and offering it would only teach
 *  that. */
export function assignableRoles(actorRole: string): Role[] {
  return actorRole === "owner"
    ? [...ROLES]
    : ROLES.filter((r) => r !== "owner");
}

export function canChangeRole(
  actor: Actor,
  target: MemberRow,
  newRole: string,
): Refusal {
  if (!isAdmin(actor.role)) {
    return { ok: false, reason: "Only an administrator can change roles." };
  }
  if (target.kind === "invited") {
    return {
      ok: false,
      reason: "Revoke the invitation and send a new one to change its role.",
    };
  }
  if (target.isYou) {
    return { ok: false, reason: "You cannot change your own role." };
  }
  if (!ROLES.includes(newRole as Role)) {
    return { ok: false, reason: "Unknown role." };
  }
  if (
    (newRole === "owner" || target.role === "owner") &&
    actor.role !== "owner"
  ) {
    return {
      ok: false,
      reason: "Only an owner can grant or remove the owner role.",
    };
  }
  return OK;
}

/** Whether the role select on this row is interactive at all. */
export function canEditRole(actor: Actor, target: MemberRow): Refusal {
  if (!isAdmin(actor.role)) {
    return { ok: false, reason: "Only an administrator can change roles." };
  }
  if (target.kind === "invited") {
    return {
      ok: false,
      reason: "Revoke the invitation and send a new one to change its role.",
    };
  }
  if (target.isYou) {
    return { ok: false, reason: "You cannot change your own role." };
  }
  if (target.role === "owner" && actor.role !== "owner") {
    return {
      ok: false,
      reason: "Only an owner can change another owner's role.",
    };
  }
  return OK;
}

export function canSuspend(actor: Actor, target: MemberRow): Refusal {
  if (!isAdmin(actor.role)) {
    return { ok: false, reason: "Only an administrator can suspend a member." };
  }
  if (target.kind === "invited") {
    return { ok: false, reason: "An invitation is revoked, not suspended." };
  }
  if (target.isYou) {
    return { ok: false, reason: "You cannot suspend yourself." };
  }
  if (target.role === "owner" && actor.role !== "owner") {
    return { ok: false, reason: "Only an owner can suspend an owner." };
  }
  return OK;
}

export function canRemove(actor: Actor, target: MemberRow): Refusal {
  if (!isAdmin(actor.role)) {
    return { ok: false, reason: "Only an administrator can remove a member." };
  }
  if (target.kind === "invited") return OK; // revokes the invitation
  if (target.isYou) {
    return { ok: false, reason: "You cannot remove yourself." };
  }
  if (target.role === "owner" && actor.role !== "owner") {
    return { ok: false, reason: "Only an owner can remove an owner." };
  }
  return OK;
}

/**
 * Whether `actor` may grant or withdraw `target`'s right to read evidence.
 * Mirrors handleSetEvidenceAccess: administrators only, never on yourself,
 * and only an owner changes an owner's.
 */
export function canChangeEvidenceAccess(
  actor: Actor,
  target: MemberRow,
): Refusal {
  if (!isAdmin(actor.role)) {
    return {
      ok: false,
      reason: "Only an administrator can change evidence access.",
    };
  }
  if (target.kind === "invited") {
    return { ok: false, reason: "They have not joined yet." };
  }
  if (target.isYou) {
    return { ok: false, reason: "You cannot change your own evidence access." };
  }
  if (target.role === "owner" && actor.role !== "owner") {
    return {
      ok: false,
      reason: "Only an owner can change an owner's evidence access.",
    };
  }
  return OK;
}

export function canInviteAs(actorRole: string, role: string): Refusal {
  if (!isAdmin(actorRole)) {
    return { ok: false, reason: "Only an administrator can invite people." };
  }
  if (role === "owner" && actorRole !== "owner") {
    return { ok: false, reason: "Only an owner can invite an owner." };
  }
  return OK;
}

/* --- Static copy from the board --------------------------------------------- */

export interface MatrixRow {
  action: string;
  owner: boolean;
  admin: boolean;
  analyst: boolean;
  auditor: boolean;
}

export const ROLE_MATRIX: readonly MatrixRow[] = [
  {
    action: "Read incidents, events, devices",
    owner: true,
    admin: true,
    analyst: true,
    auditor: true,
  },
  {
    action: "Resolve incidents, note, assign",
    owner: true,
    admin: true,
    analyst: true,
    auditor: false,
  },
  {
    action: "Approve or deny requests",
    owner: true,
    admin: true,
    analyst: true,
    auditor: false,
  },
  {
    action: "Edit policies, bundles, datasets",
    owner: true,
    admin: true,
    analyst: false,
    auditor: false,
  },
  {
    action: "Promote, halt, kill enforcement",
    owner: true,
    admin: true,
    analyst: false,
    auditor: false,
  },
  {
    action: "Members, SSO, integrations, API keys",
    owner: true,
    admin: true,
    analyst: false,
    auditor: false,
  },
  {
    action: "Plan, billing, delete workspace",
    owner: true,
    admin: false,
    analyst: false,
    auditor: false,
  },
];

/* --- The row menu ------------------------------------------------------------ */

export type MemberActionId =
  | "resend"
  | "revoke"
  | "sessions"
  | "evidence"
  | "reinstate"
  | "suspend"
  | "remove"
  /** Remove a member's second factors (gaps-p9, GC4; Members.tsx adds it). */
  | "reset2fa";

export interface MemberActionItem {
  id: MemberActionId;
  label: string;
  danger?: boolean;
  dividerBefore?: boolean;
  disabled?: boolean;
  /** The refusal's reason, for the tooltip, when disabled. */
  title?: string;
}

/**
 * What the ⋯ menu on a member row offers `actor`. An invitation can be
 * re-sent or revoked; a member can have their sessions ended, be suspended
 * or reinstated, and be removed. Refused items stay in the list, disabled,
 * with the refusal as their tooltip -- the same rule the role select
 * follows, so an admin learns why rather than wondering where the item went.
 */
export function memberActions(
  actor: Actor,
  row: MemberRow,
): MemberActionItem[] {
  // The owner's rows are the owner's to act on: the server refuses an admin
  // every one of these, so the menu says so instead of offering an item that
  // can only answer "only an owner can...".
  const ownersOnly =
    row.role === "owner" && actor.role !== "owner"
      ? "Only an owner can do this to an owner."
      : undefined;
  if (row.kind === "invited") {
    return [
      {
        id: "resend",
        label: "Resend invite",
        disabled: !!ownersOnly,
        title: ownersOnly,
      },
      {
        id: "revoke",
        label: "Revoke invitation",
        danger: true,
        dividerBefore: true,
        disabled: !!ownersOnly,
        title: ownersOnly,
      },
    ];
  }
  const suspendable = canSuspend(actor, row);
  const removable = canRemove(actor, row);
  const evidence = canChangeEvidenceAccess(actor, row);
  return [
    {
      id: "sessions",
      label: "End all sessions",
      disabled: !!ownersOnly,
      title: ownersOnly,
    },
    {
      id: "evidence",
      label: row.mayViewEvidence
        ? "Remove evidence access…"
        : "Allow evidence access…",
      disabled: !evidence.ok,
      title: evidence.reason,
    },
    row.disabled
      ? {
          id: "reinstate",
          label: "Reinstate",
          dividerBefore: true,
          disabled: !suspendable.ok,
          title: suspendable.reason,
        }
      : {
          id: "suspend",
          label: "Suspend…",
          danger: true,
          dividerBefore: true,
          disabled: !suspendable.ok,
          title: suspendable.reason,
        },
    {
      id: "remove",
      label: "Remove from workspace…",
      danger: true,
      disabled: !removable.ok,
      title: removable.reason,
    },
  ];
}

const VIA_LABEL: Record<string, string> = {
  oidc: "SSO",
  saml: "SAML",
  scim: "SCIM",
};
const GRANT_LABEL: Record<string, string> = { owner: "Owner", admin: "Admin" };

/** The chip a waiting Owner or Admin grant shows beside the role: short,
 *  because the table cell is narrow. */
export function pendingRoleChip(p: PendingRole): string {
  return `${GRANT_LABEL[p.role ?? ""] ?? "Role change"} pending`;
}

/**
 * The chip's tooltip: what is waiting, where it came from, and what the
 * person can do meanwhile. Only what the server sent.
 */
export function pendingRoleText(p: PendingRole, currentRole: string): string {
  const grant = GRANT_LABEL[p.role ?? ""];
  const what = grant
    ? `Making them ${grant === "Admin" ? "an Admin" : "an Owner"}`
    : "A role change";
  const from = p.via ? ` (from ${VIA_LABEL[p.via] ?? p.via})` : "";
  const now = currentRole
    ? `the ${currentRole.charAt(0).toUpperCase()}${currentRole.slice(1)} role`
    : "their current role";
  return `${what}${from} is waiting for another member of this workspace to approve it in Change approvals. Until then they have ${now}.`;
}
