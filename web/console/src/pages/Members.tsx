import { useEffect, useRef, useState, type ReactNode } from "react";
import { toast } from "sonner";
import { resultTone, waitingForApproval } from "../lib/api-p8";
import { Link, useSearchParams } from "react-router-dom";
import type { LegacyColumnDef } from "@tanstack/react-table/legacy";
import {
  Check,
  ChevronDown,
  ChevronsUpDown,
  Crown,
  Download,
  KeyRound,
  Mail,
  MoreHorizontal,
  Send,
  ShieldUser,
  UserPlus,
  UserRoundCheck,
  Users,
  X,
} from "lucide-react";
import {
  ApiError,
  api,
  type Invitation,
  type PendingInvitation,
  type SessionInfo,
} from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { identityApi, type MfaCoverageRow } from "../lib/identity";
import { twoStepLabel } from "../lib/api-p9";
import { directorySync } from "../lib/apiKeys";
import { ConfirmReason, Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { DataTable, type DataTableFacet } from "../components/DataTable";
import { InfoTooltip } from "../components/InfoTooltip";
import { ErrorState } from "../components/ErrorState";
import { StatusChip, type StatusTone } from "@/components/ui/status-chip";
import { Textarea } from "@/components/ui/textarea";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetTitle,
} from "@/components/ui/sheet";
import { cn } from "@/lib/utils";
import {
  ROLES,
  ROLE_MATRIX,
  assignableRoles,
  canEditRole,
  canInviteAs,
  initialsOf,
  memberActions,
  outsideDomain,
  parseEmails,
  pendingRoleChip,
  pendingRoleText,
  sendLabel,
  statusOf,
  tabCounts,
  toRows,
  type MemberActionId,
  type MemberActionItem,
  type MemberRow,
  type MemberStatus,
} from "../lib/members";
import { csvCell } from "../lib/csv";

type Message = { tone: "success" | "warning" | "error"; text: string };

const ROLE_LABEL: Record<string, string> = {
  owner: "Owner",
  admin: "Admin",
  analyst: "Analyst",
  auditor: "Auditor",
  employee: "Employee",
};

const STATUS_LABEL: Record<MemberStatus, string> = {
  active: "Active",
  invited: "Invited",
  expired: "Invite expired",
  suspended: "Suspended",
};

const AUTH_LABEL: Record<string, string> = {
  sso: "SSO",
  email_code: "Email code",
};

/** What the page opens with: the old "All" tab -- everyone but the
 *  suspended. The Status facet starts on exactly that. */
const DEFAULT_STATUS: MemberStatus[] = ["active", "invited", "expired"];

/** The Invitations tab (`?tab=invited`, Settings' page tabs): the same
 *  table opened on the open invitations, expired ones included. */
const INVITED_STATUS: MemberStatus[] = ["invited", "expired"];

/** Table headers in sentence case and the text face (the legacy sheet sets
 *  every <th> in uppercase mono; this page follows the mockup). */
const SENTENCE_TH =
  " [&_th]:font-sans [&_th]:text-xs [&_th]:font-medium [&_th]:text-muted-foreground [&_th_button]:font-medium [&_th_button]:text-muted-foreground [&_th]:whitespace-nowrap";

/**
 * Members and roles: who can open this workspace and what each may change.
 *
 * The rules the controls follow -- who may grant owner, who may be
 * suspended, which status a row has -- live in lib/members.ts and are
 * enforced again by the server; the page only refuses to offer what the
 * server would refuse. Every destructive action takes an inline reason
 * (ConfirmReason), never a modal, and every message names what was written
 * to the audit log.
 *
 * The old All / Admins / Invited / Suspended tabs are the table's facets:
 * Status opens on Active + Invited + Invite expired (the old "All", which
 * hid the suspended), and Role → Owner + Admin is the old "Admins".
 */
export function Members({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const isAdmin = session.role === "owner" || session.role === "admin";
  const members = useAsync(() => api.members(), [], { onUnauthenticated });
  // Invitations and the SSO state are administrator-only reads; everyone
  // else sees the member list alone, the same as GET /api/v1/users allows.
  const invitationsRead = useAsync(
    () =>
      isAdmin
        ? api.invitationsAndPending()
        : Promise.resolve({
            invitations: [],
            pending: [] as PendingInvitation[],
          }),
    [isAdmin],
    { onUnauthenticated },
  );
  const invitations = {
    data: invitationsRead.data?.invitations,
    reload: invitationsRead.reload,
  };
  // Owner or Admin invitations held for a second person: not invitations
  // yet, so not rows, but listed so nobody files them again.
  const heldInvites = invitationsRead.data?.pending ?? [];
  const sso = useAsync(
    () => (isAdmin ? api.oidcConfig() : Promise.resolve(undefined)),
    [isAdmin],
    { onUnauthenticated },
  );
  // Whether SSO is required (not just set up), as Settings home reads it;
  // a failed read leaves the cell and the sheet note unsaid, never guessed.
  const identity = useAsync(
    () =>
      isAdmin
        ? identityApi.securityIdentity().catch(() => undefined)
        : Promise.resolve(undefined),
    [isAdmin],
    { onUnauthenticated },
  );
  const ssoRequired = identity.data?.sso_required;
  // M-4: whether making someone an Owner or Admin waits for a second
  // person (role.grant_admin; on unless the owner switched it off). A failed
  // read is "unknown", and the confirm then says it may wait.
  const gate = useAsync(
    () =>
      isAdmin
        ? api.changeSettings().catch(() => undefined)
        : Promise.resolve(undefined),
    [isAdmin],
    { onUnauthenticated },
  );
  const grantGate = gate.data?.settings["role.grant_admin"];

  // A key scoped "scim" means an identity provider creates and suspends
  // accounts; the sign-in panel says so rather than claiming nothing syncs.
  const keys = useAsync(
    () => (isAdmin ? api.apiKeys() : Promise.resolve(undefined)),
    [isAdmin],
    { onUnauthenticated },
  );
  const syncedBy = directorySync(keys.data?.keys ?? []);
  // Who has a second factor (GC4): the coverage read owners and admins
  // already have; a failed read leaves the column as it was.
  const coverage = useAsync(
    () =>
      isAdmin
        ? identityApi.mfaCoverage().catch(() => undefined)
        : Promise.resolve(undefined),
    [isAdmin],
    { onUnauthenticated },
  );
  const twoStep = new Map<string, MfaCoverageRow>(
    (coverage.data ?? []).map((c) => [c.user_id, c]),
  );

  // The filter, the facets and the sort are kept in the URL (q, role, auth,
  // status, sort), so a reload or a shared link shows the same list.
  const [params, setParams] = useSearchParams();
  const listParam = (k: string) =>
    (params.get(k) ?? "").split(",").filter(Boolean);
  const [query, setQuery] = useState(() => params.get("q") ?? "");
  // The table's own order (its sort), so the export matches the screen.
  const [sortedRows, setSortedRows] = useState<MemberRow[] | undefined>();
  const invitedTab = params.get("tab") === "invited";
  const tabStatus = invitedTab ? INVITED_STATUS : DEFAULT_STATUS;
  const [statusF, setStatusF] = useState<string[]>(() =>
    params.has("status") ? listParam("status") : tabStatus,
  );
  // Moving between the Members and Invitations tabs keeps this page
  // mounted (same path, new query): the Status facet follows the tab.
  const [shownTab, setShownTab] = useState(invitedTab);
  if (shownTab !== invitedTab) {
    setShownTab(invitedTab);
    setStatusF(tabStatus);
  }
  const [roleF, setRoleF] = useState<string[]>(() => listParam("role"));
  const [authF, setAuthF] = useState<string[]>(() => listParam("auth"));
  const [sort] = useState(() => {
    const raw = params.get("sort") ?? "";
    const id = raw.replace(/^-/, "");
    return id ? [{ id, desc: raw.startsWith("-") }] : undefined;
  });
  const [sortParam, setSortParam] = useState(() => params.get("sort") ?? "");
  const latestParams = useRef(params);
  latestParams.current = params;
  useEffect(() => {
    const next = new URLSearchParams(latestParams.current);
    const put = (k: string, v: string) => (v ? next.set(k, v) : next.delete(k));
    put("q", query.trim());
    put("role", roleF.join(","));
    put("auth", authF.join(","));
    const sameAsTab =
      statusF.length === tabStatus.length &&
      statusF.every((v) => (tabStatus as readonly string[]).includes(v));
    if (sameAsTab) next.delete("status");
    else next.set("status", statusF.join(","));
    put("sort", sortParam);
    if (next.toString() !== latestParams.current.toString())
      setParams(next, { replace: true });
    // tabStatus follows the tab, which is itself in the URL.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query, roleF, authF, statusF, sortParam]);
  const [inviting, setInviting] = useState(false);
  const [message, setMessage] = useState<Message | undefined>();
  const [pending, setPending] = useState<
    | {
        kind: "remove" | "suspend" | "evidence" | "reset2fa" | "revoke";
        row: MemberRow;
      }
    | undefined
  >();
  const [busy, setBusy] = useState<string | undefined>();
  // Bulk actions on the selected members: change role (not to Owner or
  // Admin, which keep their own confirm one at a time), end sessions, suspend.
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [selectionReset, setSelectionReset] = useState(0);
  const [bulk, setBulk] = useState<
    | { kind: "role"; role: string }
    | { kind: "sessions" }
    | { kind: "suspend" }
    | undefined
  >();
  const [bulkBusy, setBulkBusy] = useState(false);
  // A demotion waits for a confirm; a role change's outcome is also a toast,
  // because the notice sits above the table, often scrolled out of view.
  const [roleConfirm, setRoleConfirm] = useState<
    { row: MemberRow; role: string } | undefined
  >();
  const roleToast = useRef(false);
  useEffect(() => {
    if (!roleToast.current || !message) return;
    roleToast.current = false;
    if (message.tone === "error") toast.error(message.text);
    else if (message.tone === "warning") toast.warning(message.text);
    else toast.success(message.text);
  }, [message]);
  const requestRoleChange = (row: MemberRow, role: string) => {
    // Picking the role they already have changes nothing: send nothing.
    if (role === row.role) return;
    // A demotion, and (M-4) a grant of Owner or Admin -- the highest-privilege
    // change in the console -- wait for a confirm.
    if (isDemotion(row.role, role) || isAdminGrant(row.role, role)) {
      setRoleConfirm({ row, role });
      return;
    }
    roleToast.current = true;
    void changeRole(row, role);
  };

  const rows = toRows(
    members.data ?? [],
    invitations.data ?? [],
    session.user_id,
  );
  const counts = tabCounts(rows);
  const actor = { id: session.user_id, role: session.role };
  const invitationById = new Map<string, Invitation>(
    (invitations.data ?? []).map((i) => [i.id, i]),
  );

  const q = query.trim().toLowerCase();
  const visible = rows.filter(
    (row) =>
      (statusF.length === 0 || statusF.includes(statusOf(row))) &&
      (roleF.length === 0 || roleF.includes(row.role)) &&
      (authF.length === 0 || authF.includes(authOf(row))) &&
      (!q ||
        row.email.toLowerCase().includes(q) ||
        (row.display_name ?? "").toLowerCase().includes(q)),
  );

  const countBy = (key: (r: MemberRow) => string, order: readonly string[]) => {
    const out: Record<string, number> = {};
    for (const k of order) out[k] = 0;
    for (const r of rows) {
      const k = key(r);
      out[k] = (out[k] ?? 0) + 1;
    }
    return out;
  };
  const toggle =
    (set: (f: (cur: string[]) => string[]) => void) => (v: string) =>
      set((cur) =>
        cur.includes(v) ? cur.filter((x) => x !== v) : [...cur, v],
      );

  const facets: DataTableFacet[] = [
    {
      id: "role",
      label: "Role",
      counts: countBy((r) => r.role, ROLES),
      valueLabels: ROLE_LABEL,
      appliedValues: roleF,
      onToggle: toggle(setRoleF),
      onClear: () => setRoleF([]),
    },
    {
      id: "auth",
      label: "Sign-in method",
      counts: countBy(authOf, ["sso", "email_code", "partner", "invited"]),
      valueLabels: {
        ...AUTH_LABEL,
        partner: "Through partner",
        invited: "Not signed in yet",
      },
      appliedValues: authF,
      onToggle: toggle(setAuthF),
      onClear: () => setAuthF([]),
    },
    {
      id: "status",
      label: "Status",
      counts: countBy(statusOf, ["active", "invited", "expired", "suspended"]),
      valueLabels: STATUS_LABEL,
      appliedValues: statusF,
      onToggle: toggle(setStatusF),
      onClear: () => setStatusF([]),
    },
  ];

  const reload = () => {
    members.reload();
    invitations.reload();
  };

  /** Runs one action against one row, reporting the outcome in the notice. */
  const run = async (
    row: MemberRow,
    tone: Message["tone"],
    action: () => Promise<string>,
  ) => {
    setBusy(row.id);
    try {
      const text = await action();
      // A change held for a second person is a warning, never a success
      // check (resultTone), whatever the action expected.
      setMessage({ tone: tone === "success" ? resultTone(text) : tone, text });
      setPending(undefined);
      reload();
    } catch (err) {
      if (err instanceof ApiError && err.isUnauthenticated) {
        onUnauthenticated();
        return;
      }
      setMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Something went wrong",
      });
    } finally {
      setBusy(undefined);
    }
  };

  const changeRole = (row: MemberRow, role: string) =>
    run(row, "success", async () => {
      const r = await api.changeRole(row.id, role);
      return (
        waitingForApproval(r) ??
        `${row.email} is now ${ROLE_LABEL[role] ?? role}. Takes effect at their next request.`
      );
    });

  const resend = (row: MemberRow) =>
    run(row, "success", async () => {
      const r = await api.resendInvitation(row.id);
      return r.mail === "sent"
        ? `Invite re-sent to ${row.email}. It now expires in 7 days.`
        : `Invitation for ${row.email} extended by 7 days. Email is not configured on this deployment, so nothing was sent, and they can't accept it yet: accepting needs a sign-in code sent by email.`;
    });

  const revokeInvite = (row: MemberRow) =>
    run(row, "warning", async () => {
      await api.revokeInvitation(row.id);
      return `Revoked the invitation for ${row.email}. Written to the audit log.`;
    });

  const endSessions = (row: MemberRow) =>
    run(row, "success", async () => {
      const r = await api.revokeUserSessions(row.id);
      return `Ended ${r.sessions_ended} session${r.sessions_ended === 1 ? "" : "s"} for ${row.email}. Written to the audit log.`;
    });

  const reinstate = (row: MemberRow) =>
    run(row, "success", async () => {
      await api.reinstateUser(row.id);
      return `Reinstated ${row.email}. They can sign in again.`;
    });

  const suspend = (row: MemberRow, reason: string) =>
    run(row, "warning", async () => {
      const r = await api.suspendUser(row.id, reason);
      return `Suspended ${row.email}; ${r.sessions_ended ?? 0} session${r.sessions_ended === 1 ? "" : "s"} ended. Written to the audit log.`;
    });

  const changeEvidence = (row: MemberRow, reason: string) =>
    run(row, "success", async () => {
      const allow = !row.mayViewEvidence;
      await api.setEvidenceAccess(row.id, allow, reason);
      return allow
        ? `${row.email} can now read evidence. Written to the audit log with your reason.`
        : `${row.email} can no longer read evidence. Written to the audit log.`;
    });

  // Step-up (a fresh second factor and a typed reason) is asked by the
  // global prompt when the server answers step_up_required.
  const resetTwoStep = (row: MemberRow) =>
    run(row, "warning", async () => {
      const r = await identityApi.resetUserMfa(row.id);
      coverage.reload();
      return `Reset ${row.email}'s 2-step; ${r.sessions_ended} session${r.sessions_ended === 1 ? "" : "s"} ended. Their next sign-in asks them to set up a second factor again. Written to the audit log.`;
    });

  const remove = (row: MemberRow, reason: string) =>
    run(row, "warning", async () => {
      await api.removeUser(row.id, reason);
      return `Removed ${row.email} (${reason}). Audit rows kept.`;
    });

  // One place that turns a menu item into a call. The two destructive ones
  // open the inline confirmation instead of acting; it asks for the reason.
  const act = (row: MemberRow, id: MemberActionId) => {
    switch (id) {
      case "resend":
        return resend(row);
      case "revoke":
        return setPending({ kind: "revoke", row });
      case "sessions":
        return endSessions(row);
      case "evidence":
        return setPending({ kind: "evidence", row });
      case "reinstate":
        return reinstate(row);
      case "suspend":
        return setPending({ kind: "suspend", row });
      case "remove":
        return setPending({ kind: "remove", row });
      case "reset2fa":
        return setPending({ kind: "reset2fa", row });
    }
  };

  // The selected rows the reader can see now: a selection a later filter
  // has hidden is not acted on.
  const selectedMembers = visible.filter(
    (r) => r.kind === "member" && selectedIds.includes(`${r.kind}:${r.id}`),
  );
  const allowedBy = (row: MemberRow, id: MemberActionId) =>
    memberActions(actor, row).some((a) => a.id === id && !a.disabled);
  const bulkTargets = (b: NonNullable<typeof bulk>): MemberRow[] =>
    selectedMembers.filter((r) =>
      b.kind === "role"
        ? canEditRole(actor, r).ok &&
          r.role !== b.role &&
          assignableRoles(actor.role).includes(b.role as never)
        : b.kind === "sessions"
          ? allowedBy(r, "sessions")
          : !r.disabled && allowedBy(r, "suspend"),
    );
  const runBulk = async (b: NonNullable<typeof bulk>, reason?: string) => {
    const targets = bulkTargets(b);
    if (targets.length === 0 || bulkBusy) return;
    setBulkBusy(true);
    const failed: string[] = [];
    let held = 0;
    for (const row of targets) {
      try {
        if (b.kind === "role") {
          const r = await api.changeRole(row.id, b.role);
          if (waitingForApproval(r)) held++;
        } else if (b.kind === "sessions") await api.revokeUserSessions(row.id);
        else await api.suspendUser(row.id, reason ?? "");
      } catch (err) {
        if (err instanceof ApiError && err.isUnauthenticated) {
          onUnauthenticated();
          return;
        }
        failed.push(
          `${row.email} (${err instanceof Error ? err.message : "failed"})`,
        );
      }
    }
    const done = targets.length - failed.length;
    const what =
      b.kind === "role"
        ? `Changed ${done} ${done === 1 ? "person" : "people"} to ${ROLE_LABEL[b.role] ?? b.role}`
        : b.kind === "sessions"
          ? `Ended every session for ${done} ${done === 1 ? "person" : "people"}`
          : `Suspended ${done} ${done === 1 ? "person" : "people"}`;
    const parts = [`${what}. Written to the audit log.`];
    if (held > 0)
      parts.push(`${held} of them wait for another member's approval.`);
    if (failed.length > 0) parts.push(`Not done: ${failed.join(", ")}.`);
    setMessage({
      tone: failed.length > 0 || held > 0 ? "warning" : "success",
      text: parts.join(" "),
    });
    setBulkBusy(false);
    setBulk(undefined);
    setSelectedIds([]);
    setSelectionReset((n) => n + 1);
    reload();
  };
  const bulkSkipped = bulk
    ? selectedMembers.length - bulkTargets(bulk).length
    : 0;
  const BULK_ROLES = assignableRoles(actor.role).filter(
    (r) => r !== "owner" && r !== "admin",
  );

  const activeMembers = rows.filter(
    (r) => r.kind === "member" && !r.disabled,
  ).length;
  const memberCount = rows.filter((r) => r.kind === "member").length;
  const expiredInvites = rows.filter(
    (r) => r.kind === "invited" && r.expired,
  ).length;
  const ssoOn = !!sso.data?.issuer;

  // Every figure is a count of the rows on this page or a setting the page
  // already reads; nothing the API does not send.
  const cells: StatCell[] = [
    {
      key: "members",
      icon: <Users aria-hidden="true" />,
      tileTone: "c1",
      value: memberCount,
      label: `members · ${activeMembers} active`,
      hint: "Every account in this workspace, suspended ones included; active ones can sign in now.",
    },
    {
      key: "admins",
      icon: <ShieldUser aria-hidden="true" />,
      tileTone: "c2",
      value: counts.admins,
      label: "admins incl. owners",
      hint: "Everyone with the Owner or Admin role, invitations and suspended accounts included.",
    },
    isAdmin
      ? {
          key: "invited",
          icon: <MailForward />,
          tileTone: "c6",
          value: counts.invited,
          label:
            expiredInvites > 0
              ? `pending invite${counts.invited === 1 ? "" : "s"} · ${expiredInvites} expired`
              : `pending invite${counts.invited === 1 ? "" : "s"}`,
          hint: "Invitations not yet accepted; the row menu resends or revokes them.",
        }
      : {
          key: "invited",
          icon: <MailForward />,
          tileTone: "c6",
          valueLabel: "—",
          label: "pending invites",
          hint: "Only owners and admins can see invitations.",
        },
    // The mockup's "Off · SSO required": whether members must use the
    // identity provider, with whether one is set up in the hint.
    isAdmin && ssoRequired !== undefined
      ? {
          key: "sso",
          icon: <KeyRound aria-hidden="true" />,
          tileTone: ssoRequired ? "ok" : "warn",
          valueLabel: ssoRequired ? "On" : "Off",
          label: "SSO required",
          hint: ssoRequired
            ? "Members must sign in through the identity provider; the emailed code is refused for them. Change it under Security controls, Sign-in security."
            : ssoOn
              ? "An identity provider is set up but not required, so members can still sign in with an emailed code; turn on Require SSO under Security controls, Sign-in security, to stop that."
              : "No identity provider is set up, so every member signs in with an emailed code. Set one up under Sign-in & SSO first.",
          // M-2: Require SSO lives on Security controls; with no identity
          // provider the first step is setting one up on Sign-in & SSO.
          to:
            ssoOn || ssoRequired
              ? "/settings/security#sign-in-security"
              : "/settings/sign-in",
        }
      : {
          key: "sso",
          icon: <KeyRound aria-hidden="true" />,
          tileTone: "warn",
          valueLabel: "—",
          label: "SSO required",
          hint: isAdmin
            ? "The sign-in settings have not loaded."
            : "Only owners and admins can see the sign-in settings.",
        },
  ];

  const columns: LegacyColumnDef<MemberRow>[] = [
    {
      id: "member",
      header: "Member",
      meta: { label: "Member" },
      accessorFn: (r) => (r.display_name || r.email).toLowerCase(),
      cell: ({ row }) => (
        <MemberCell
          row={row.original}
          invitation={invitationById.get(row.original.id)}
        />
      ),
    },
    {
      id: "role",
      header: "Role",
      meta: { label: "Role" },
      accessorFn: (r) => ROLES.indexOf(r.role as (typeof ROLES)[number]),
      cell: ({ row }) => (
        <RoleCell
          row={row.original}
          actor={actor}
          busy={busy === row.original.id}
          onChange={(role) => requestRoleChange(row.original, role)}
        />
      ),
    },
    {
      id: "auth",
      header: "Sign-in method",
      meta: { label: "Sign-in method" },
      enableSorting: false,
      cell: ({ row }) => (
        <AuthCell row={row.original} twoStep={twoStepOf(row.original)} />
      ),
    },
    {
      id: "last",
      header: "Last active",
      meta: { label: "Last active" },
      accessorFn: (r) => (r.last_seen_at ? Date.parse(r.last_seen_at) : 0),
      sortDescFirst: true,
      cell: ({ row }) => {
        const r = row.original;
        return (
          <span
            className="text-[13px] whitespace-nowrap text-foreground-secondary tabular-nums"
            title={r.last_seen_at ? absoluteTime(r.last_seen_at) : undefined}
          >
            {r.last_seen_at ? relativeTime(r.last_seen_at) : "never"}
          </span>
        );
      },
    },
    {
      id: "status",
      header: "Status",
      meta: { label: "Status" },
      enableSorting: false,
      cell: ({ row }) => <StatusPill status={statusOf(row.original)} />,
    },
  ];

  function twoStepOf(row: MemberRow) {
    return row.kind === "member" && coverage.data
      ? twoStepLabel(twoStep.get(row.id))
      : undefined;
  }
  // "Reset 2-step…" (GC4): never on yourself (your own factors are under
  // Sign-in & SSO), an owner's only by an owner, and only when there is a
  // factor to reset. The server enforces the same and asks for step-up.
  const resetItem = (row: MemberRow): MemberActionItem[] => {
    if (row.kind !== "member" || !coverage.data) return [];
    const has = twoStep.get(row.id);
    const why =
      row.id === session.user_id
        ? "Change your own second factors under Sign-in & SSO."
        : row.role === "owner" && session.role !== "owner"
          ? "Only an owner can do this to an owner."
          : !has || (!has.totp && has.passkeys === 0)
            ? "No second factor is enrolled."
            : undefined;
    return [
      {
        id: "reset2fa",
        label: "Reset 2-step…",
        danger: true,
        disabled: !!why,
        title: why,
      },
    ];
  };
  const menuFor = (row: MemberRow) => (
    <MemberMenu
      row={row}
      items={[...memberActions(actor, row), ...resetItem(row)]}
      busy={busy === row.id}
      onAction={(id) => act(row, id)}
    />
  );
  // The ⋯ column, for administrators only (the server refuses the rest).
  // Its trigger names the row ("Actions for …"), as the old menu did.
  if (isAdmin)
    columns.push({
      id: "actions",
      header: () => <span className="sr-only">Actions</span>,
      enableSorting: false,
      enableHiding: false,
      cell: ({ row }) => (
        <span className="row-menu flex justify-end">
          {menuFor(row.original)}
        </span>
      ),
    });

  return (
    <div className="flex flex-col gap-5">
      <PageHeader
        title="Members & roles"
        description="Who can sign in to this workspace's console and what each person may do."
        actions={
          <>
            <InfoTooltip text="Downloads the people listed below as CSV: name, email, role, sign-in method, 2-step, last activity and status.">
              <Button
                type="button"
                intent="export"
                disabled={visible.length === 0}
                onClick={() =>
                  downloadMembersCsv(
                    sortedRows ?? visible,
                    coverage.data ? twoStep : undefined,
                  )
                }
              >
                <Download aria-hidden="true" />
                Export
              </Button>
            </InfoTooltip>
            {isAdmin ? (
              <InfoTooltip text="Opens the invite form; each invitation is emailed and expires after 7 days.">
                <Button
                  type="button"
                  aria-haspopup="dialog"
                  aria-expanded={inviting}
                  onClick={() => {
                    setInviting((v) => !v);
                    setMessage(undefined);
                  }}
                >
                  <UserPlus aria-hidden="true" />
                  Invite people
                </Button>
              </InfoTooltip>
            ) : null}
          </>
        }
      />

      <StatBand cells={cells} loading={members.loading && !members.data} />

      {!isAdmin ? (
        <Notice tone="warning">Only an administrator can change this.</Notice>
      ) : null}

      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}

      {heldInvites.length > 0 ? (
        <section
          aria-label="Invitations waiting for approval"
          className="rounded-lg border border-tone-warning-dot/40 bg-tone-warning-bg px-4 py-3 text-[13px] text-tone-warning-fg"
        >
          <strong className="font-semibold">
            {heldInvites.length === 1
              ? "1 invitation is waiting for approval"
              : `${heldInvites.length} invitations are waiting for approval`}
          </strong>
          <ul className="mt-1 flex list-disc flex-col gap-0.5 pl-5">
            {heldInvites.map((h) => (
              <li key={h.approval_id}>
                {h.emails.length > 0
                  ? h.emails.join(", ")
                  : "Addresses not recorded"}
                {h.role ? ` as ${ROLE_LABEL[h.role] ?? h.role}` : ""}. Nothing
                is sent until another member of this workspace approves it in{" "}
                <InfoTooltip text="Opens the queue where another member approves or refuses it; the requester can cancel it there.">
                  <Link
                    to="/change-approvals"
                    className="font-medium text-link hover:underline"
                  >
                    Change approvals
                  </Link>
                </InfoTooltip>
                ; the request ends{" "}
                <span title={absoluteTime(h.expires_at)}>
                  {relativeTime(h.expires_at)}
                </span>
                .
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      {members.error ? (
        <section className="rounded-lg border border-border bg-card shadow-sm">
          <ErrorState
            what="members"
            hint={members.error}
            onRetry={members.reload}
            retrying={members.loading}
          />
        </section>
      ) : (
        <div
          className={cn(
            SENTENCE_TH,
            // 54 px rows and the mockup's 280 px search.
            "[&_td]:py-2 sm:[&_input[aria-label=Search]]:w-[280px]",
          )}
        >
          {isAdmin && selectedMembers.length > 0 ? (
            <div
              role="region"
              aria-label="Bulk member actions"
              className="mb-3 flex flex-wrap items-center gap-2"
            >
              <span
                aria-live="polite"
                className="text-[13px] tabular-nums text-foreground-secondary"
              >
                {selectedMembers.length} selected
              </span>
              <InfoTooltip text="Changes every selected member to this role, after a confirm; Owner and Admin are granted one at a time from the row.">
                <span className="relative inline-flex">
                  <select
                    aria-label="Change role of the selected members"
                    className="h-8 appearance-none rounded-md border border-input bg-card py-0 pr-7 pl-2.5 text-[13px] font-medium text-foreground hover:bg-muted disabled:opacity-60"
                    value=""
                    disabled={bulkBusy}
                    onChange={(e) =>
                      e.target.value &&
                      setBulk({ kind: "role", role: e.target.value })
                    }
                  >
                    <option value="">Change role to…</option>
                    {BULK_ROLES.map((r) => (
                      <option key={r} value={r}>
                        {ROLE_LABEL[r] ?? r}
                      </option>
                    ))}
                  </select>
                  <ChevronDown
                    aria-hidden="true"
                    className="pointer-events-none absolute top-1/2 right-2 size-3.5 -translate-y-1/2 text-foreground-secondary"
                  />
                </span>
              </InfoTooltip>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={bulkBusy}
                onClick={() => setBulk({ kind: "sessions" })}
              >
                End sessions…
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                intent="danger"
                disabled={bulkBusy}
                onClick={() => setBulk({ kind: "suspend" })}
              >
                Suspend…
              </Button>
            </div>
          ) : null}

          {bulk && bulk.kind === "suspend" ? (
            <section
              className="mb-3 rounded-lg border border-border bg-card p-4 shadow-sm"
              aria-label="Confirm the bulk action"
            >
              <ConfirmReason
                title={`Suspend ${bulkTargets(bulk).length} ${bulkTargets(bulk).length === 1 ? "person" : "people"}?`}
                body={`Their sessions end now and they cannot sign in until reinstated. Roles and grants are kept. The reason goes in the audit log for each.${bulkSkipped > 0 ? ` ${bulkSkipped} selected can't be suspended by you (yourself, an owner, or already suspended) and are left as they are.` : ""}`}
                confirmLabel="Suspend"
                busy={bulkBusy}
                onCancel={() => setBulk(undefined)}
                onConfirm={(reason) => void runBulk(bulk, reason)}
              />
            </section>
          ) : bulk ? (
            <section
              className="mb-3 rounded-lg border border-border bg-card p-4 shadow-sm"
              aria-label="Confirm the bulk action"
            >
              <strong className="text-sm">
                {bulk.kind === "role"
                  ? `Change ${bulkTargets(bulk).length} ${bulkTargets(bulk).length === 1 ? "person" : "people"} to ${ROLE_LABEL[bulk.role] ?? bulk.role}?`
                  : `End every session for ${bulkTargets(bulk).length} ${bulkTargets(bulk).length === 1 ? "person" : "people"}?`}
              </strong>
              <p className="mt-0.5 text-sm text-muted-foreground">
                {bulk.kind === "role"
                  ? "Anyone moving down loses what their old role could do. It takes effect at their next request and is written to the audit log for each."
                  : "They are signed out everywhere and can sign straight back in. Written to the audit log for each."}
                {bulkSkipped > 0
                  ? ` ${bulkSkipped} selected ${bulkSkipped === 1 ? "is" : "are"} left as ${bulkSkipped === 1 ? "is" : "they are"}: already that role, or not yours to change.`
                  : ""}
              </p>
              <div className="mt-3 flex flex-wrap gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant={bulk.kind === "role" ? "default" : "destructive"}
                  disabled={bulkBusy || bulkTargets(bulk).length === 0}
                  onClick={() => void runBulk(bulk)}
                >
                  {bulkBusy
                    ? "Working…"
                    : bulk.kind === "role"
                      ? `Change to ${ROLE_LABEL[bulk.role] ?? bulk.role}`
                      : "End sessions"}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => setBulk(undefined)}
                >
                  Cancel
                </Button>
              </div>
            </section>
          ) : null}

          <DataTable<MemberRow>
            columns={columns}
            data={visible}
            onSortedData={setSortedRows}
            selectable={isAdmin}
            onSelected={setSelectedIds}
            selectionResetKey={selectionReset}
            defaultSorting={sort}
            onSortingChange={(x) =>
              setSortParam(x[0] ? `${x[0].desc ? "-" : ""}${x[0].id}` : "")
            }
            getRowId={(r) => `${r.kind}:${r.id}`}
            totalRows={visible.length}
            search={{
              value: query,
              placeholder: "Filter by name or email…",
              onSearch: setQuery,
            }}
            facets={facets}
            onReset={() => {
              setQuery("");
              setRoleF([]);
              setAuthF([]);
              setStatusF(tabStatus);
            }}
            renderRowCard={(row) => (
              <MemberCard
                row={row}
                invitation={invitationById.get(row.id)}
                actor={actor}
                busy={busy === row.id}
                onChange={(role) => requestRoleChange(row, role)}
                menu={isAdmin ? menuFor(row) : null}
                twoStep={twoStepOf(row)}
              />
            )}
            loading={members.loading && !members.data}
            emptyTitle="No members match."
            allPageSize
          />
        </div>
      )}

      {roleConfirm ? (
        <AlertDialog open onOpenChange={(o) => !o && setRoleConfirm(undefined)}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>
                Change {roleConfirm.row.email} to{" "}
                {ROLE_LABEL[roleConfirm.role] ?? roleConfirm.role}?
              </AlertDialogTitle>
              <AlertDialogDescription>
                {isAdminGrant(roleConfirm.row.role, roleConfirm.role) ? (
                  <>
                    {grantText(roleConfirm.role)}{" "}
                    {grantGate === "direct"
                      ? "It takes effect at their next request and is written to the audit log."
                      : grantGate === "two_person"
                        ? "This waits for another member of this workspace to approve it in Change approvals; nothing changes until they do."
                        : "If this workspace asks for a second person, it waits for another member to approve it in Change approvals."}
                  </>
                ) : (
                  <>
                    {demotionText(roleConfirm.row.role, roleConfirm.role)} It
                    takes effect at their next request and is written to the
                    audit log; you can change it back here.
                  </>
                )}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>
                Keep {ROLE_LABEL[roleConfirm.row.role] ?? roleConfirm.row.role}
              </AlertDialogCancel>
              <AlertDialogAction
                onClick={() => {
                  const { row, role } = roleConfirm;
                  setRoleConfirm(undefined);
                  roleToast.current = true;
                  void changeRole(row, role);
                }}
              >
                {isAdminGrant(roleConfirm.row.role, roleConfirm.role) &&
                grantGate === "two_person"
                  ? "Ask for approval"
                  : `Change to ${ROLE_LABEL[roleConfirm.role] ?? roleConfirm.role}`}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      ) : null}

      {pending?.kind === "revoke" ? (
        <section
          className="rounded-lg border border-border bg-card p-4 shadow-sm"
          aria-label="Confirm revoking the invitation"
        >
          <strong className="text-sm">
            Revoke the invitation for {pending.row.email}?
          </strong>
          <p className="mt-0.5 text-sm text-muted-foreground">
            Its link stops working at once. To let them in later, invite them
            again. The revoke is written to the audit log.
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button
              type="button"
              size="sm"
              variant="destructive"
              disabled={busy === pending.row.id}
              onClick={() => {
                const row = pending.row;
                setPending(undefined);
                void revokeInvite(row);
              }}
            >
              {busy === pending.row.id ? "Working…" : "Revoke invitation"}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => setPending(undefined)}
            >
              Keep it
            </Button>
          </div>
        </section>
      ) : pending?.kind === "reset2fa" ? (
        <section
          className="rounded-lg border border-destructive/40 bg-destructive/10 p-4 shadow-sm"
          aria-label="Confirm resetting 2-step"
        >
          <strong className="text-sm">
            Reset {pending.row.email}'s 2-step?
          </strong>
          <p className="mt-0.5 text-sm text-muted-foreground">
            Removes their authenticator app and passkeys and ends their sessions
            now; their next sign-in asks them to set up a second factor again.
            You'll confirm it's you and say why first, and it goes in the audit
            log.
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button
              type="button"
              size="sm"
              variant="destructive"
              disabled={busy === pending.row.id}
              onClick={() => {
                const row = pending.row;
                setPending(undefined);
                void resetTwoStep(row);
              }}
            >
              {busy === pending.row.id ? "Working…" : "Reset 2-step"}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => setPending(undefined)}
            >
              Cancel
            </Button>
          </div>
        </section>
      ) : pending ? (
        <section className="rounded-lg border border-border bg-card p-4 shadow-sm">
          <ConfirmReason
            title={
              pending.kind === "remove"
                ? `Remove ${pending.row.email}?`
                : pending.kind === "evidence"
                  ? pending.row.mayViewEvidence
                    ? `Remove ${pending.row.email}'s evidence access?`
                    : `Let ${pending.row.email} read evidence?`
                  : `Suspend ${pending.row.email}?`
            }
            body={
              pending.kind === "remove"
                ? "Their sessions end now. Their audit rows stay. They can only come back by being invited again."
                : pending.kind === "evidence"
                  ? pending.row.mayViewEvidence
                    ? "They stop being able to open the masked fragments behind an event. Their other access is unchanged."
                    : "Evidence is the masked fragments of the data that triggered an event. It is separate from their role, every read is audited, and you can withdraw it later."
                  : "Their sessions end now and they cannot sign in until reinstated. Role and grants are kept."
            }
            confirmLabel={
              pending.kind === "remove"
                ? "Remove"
                : pending.kind === "evidence"
                  ? pending.row.mayViewEvidence
                    ? "Remove access"
                    : "Allow access"
                  : "Suspend"
            }
            busy={busy === pending.row.id}
            onCancel={() => setPending(undefined)}
            onConfirm={(reason) =>
              pending.kind === "remove"
                ? remove(pending.row, reason)
                : pending.kind === "evidence"
                  ? changeEvidence(pending.row, reason)
                  : suspend(pending.row, reason)
            }
          />
        </section>
      ) : null}

      <div className="grid items-start gap-5 lg:grid-cols-2">
        <section className="rounded-lg border border-border bg-card p-5 shadow-sm">
          <h2 className="text-[15px] font-semibold tracking-tight text-foreground">
            What each role can do
          </h2>
          <p className="mt-1 text-[13px] text-foreground-secondary">
            Five built-in roles: the four below run the console, and Employee
            signs in to My activity only. Custom roles, on{" "}
            <Link to="/roles" className="text-link hover:underline">
              Roles
            </Link>
            , add permissions to them.
          </p>
          <div className={cn("mt-3 overflow-x-auto", SENTENCE_TH)}>
            <table className="w-full border-collapse text-[13px]">
              <thead>
                <tr className="bg-head">
                  <th
                    scope="col"
                    className="h-9 px-3 text-left text-foreground-secondary"
                  >
                    Action
                  </th>
                  <MatrixHead title="Owner">Own</MatrixHead>
                  <MatrixHead title="Admin">Adm</MatrixHead>
                  <MatrixHead title="Analyst">Ana</MatrixHead>
                  <MatrixHead title="Auditor">Aud</MatrixHead>
                </tr>
              </thead>
              <tbody>
                {ROLE_MATRIX.map((r) => (
                  <tr key={r.action}>
                    <td className="px-3 py-2 text-foreground">{r.action}</td>
                    <Mark on={r.owner} />
                    <Mark on={r.admin} />
                    <Mark on={r.analyst} />
                    <Mark on={r.auditor} />
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-3 text-[12.5px] text-foreground-secondary">
            Auditors see everything and can change nothing. Owners are the only
            role that can grant or remove the owner role. Employees can do none
            of these: they see only their own events, their own requests and the
            employee notice.
          </p>
        </section>

        {isAdmin && sso.data ? (
          <section className="rounded-lg border border-border bg-card p-5 shadow-sm">
            <div className="mb-3 flex items-center justify-between gap-2">
              <h2 className="text-[15px] font-semibold tracking-tight text-foreground">
                Sign-in
              </h2>
              {sso.data.issuer ? (
                <StatusChip tone="success">SSO on</StatusChip>
              ) : (
                <StatusChip tone="neutral">Email code</StatusChip>
              )}
            </div>
            <dl className="flex flex-col gap-2 text-[13px]">
              <KV term="Identity provider">
                <span className="font-mono break-all">
                  {sso.data.issuer
                    ? sso.data.issuer.replace(/^https?:\/\//, "")
                    : "none configured"}
                </span>
              </KV>
              <KV term="Allowed domains">
                {sso.data.allowed_domains.length
                  ? sso.data.allowed_domains.join(", ")
                  : "any"}
              </KV>
              <KV term="New accounts">
                {syncedBy.length
                  ? "provisioned by your identity provider (SCIM)"
                  : sso.data.issuer && sso.data.provision_users
                    ? `created at first sign-in as ${sso.data.default_role}`
                    : "by invitation only"}
              </KV>
              <KV term="Directory sync">
                {syncedBy.length ? (
                  <>
                    SCIM, key{" "}
                    <span className="font-mono">{syncedBy.join(", ")}</span>
                  </>
                ) : (
                  "off"
                )}
              </KV>
            </dl>
            <p className="mt-3 text-[12.5px] text-foreground-secondary">
              {sso.data.issuer
                ? "Members sign in through the identity provider; an invitee with no account yet signs in with an emailed code the first time."
                : "Every member signs in with a one-time code emailed to their address."}
              {syncedBy.length
                ? " Your identity provider creates and suspends accounts; a change made here to a synced person may be undone at its next sync, so make it there."
                : " Nothing syncs from a directory; removals here are the only removals."}
            </p>
            <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1">
              <InfoTooltip text="The identity provider (OIDC or SAML), allowed domains and sessions.">
                <Link
                  to="/settings/sign-in"
                  className="inline-block text-[12.5px] font-semibold text-link hover:underline"
                >
                  Sign-in settings →
                </Link>
              </InfoTooltip>
              <InfoTooltip text="Require SSO and the two-step policy for members are on Security controls, under Sign-in security.">
                <Link
                  to="/settings/security#sign-in-security"
                  className="inline-block text-[12.5px] font-semibold text-link hover:underline"
                >
                  Require SSO and two-step →
                </Link>
              </InfoTooltip>
            </div>
          </section>
        ) : null}
      </div>

      {isAdmin ? (
        <InviteSheet
          open={inviting}
          session={session}
          ssoRequired={ssoRequired}
          ssoSetUp={ssoOn}
          onClose={() => setInviting(false)}
          onSent={(text, tone) => {
            setInviting(false);
            setMessage({ tone, text });
            reload();
          }}
          onUnauthenticated={onUnauthenticated}
        />
      ) : null}
    </div>
  );
}

/** The Sign-in method facet's value for a row: an invitee has not signed
 *  in yet, whatever method they will use. */
function authOf(row: MemberRow): string {
  return row.kind === "invited"
    ? "invited"
    : row.auth === "sso"
      ? "sso"
      : row.auth === "partner"
        ? "partner"
        : "email_code";
}

function Avatar({ row }: { row: MemberRow }) {
  if (row.kind === "invited") {
    return (
      <span
        aria-hidden="true"
        className="inline-flex size-8 shrink-0 items-center justify-center rounded-full border border-dashed border-input text-foreground-secondary"
      >
        <Mail className="size-4" />
      </span>
    );
  }
  return (
    <span
      aria-hidden="true"
      className={cn(
        "inline-flex size-8 shrink-0 items-center justify-center rounded-full text-xs font-semibold",
        row.disabled
          ? "bg-muted text-foreground-secondary"
          : // --link, not --primary: the brand teal is 3.9:1 as text on
            // its own 13 % tint; --link is the text-safe depth of it.
            "bg-[color-mix(in_srgb,var(--primary)_13%,var(--card))] text-link",
      )}
    >
      {initialsOf(row.email, row.display_name)}
    </span>
  );
}

function MemberCell({
  row,
  invitation,
}: {
  row: MemberRow;
  invitation?: Invitation;
}) {
  const dim = row.disabled;
  return (
    <div className="flex min-w-0 items-center gap-2.5">
      <Avatar row={row} />
      <span className="min-w-0">
        <span
          className={cn(
            "flex items-center gap-1.5 font-semibold",
            dim ? "text-foreground-secondary" : "text-foreground",
          )}
        >
          <span className="truncate">{row.display_name || row.email}</span>
          {row.isYou ? (
            <span className="inline-flex h-[18px] items-center rounded-[5px] bg-muted px-1.5 text-[11px] font-medium text-foreground-secondary">
              you
            </span>
          ) : null}
          {row.auth === "partner" ? (
            <span
              className="inline-flex h-[18px] items-center rounded-[5px] bg-muted px-1.5 text-[11px] font-medium text-foreground-secondary"
              title="Signed in through your managed service provider. Manage or revoke under Settings, Partner access."
            >
              partner
            </span>
          ) : null}
        </span>
        {row.kind === "invited" ? (
          <span
            className="block truncate text-[12.5px] text-foreground-secondary"
            title={invitation ? absoluteTime(invitation.created_at) : undefined}
          >
            {invitation
              ? `Invited ${relativeTime(invitation.created_at)}${invitation.invited_by_email ? ` by ${invitation.invited_by_email}` : ""}`
              : "Invited"}
          </span>
        ) : row.display_name ? (
          <span className="block truncate text-[12.5px] text-foreground-secondary">
            {row.email}
          </span>
        ) : null}
      </span>
    </div>
  );
}

/** Built-in roles from most to least access; a move down needs a confirm. */
const ROLE_RANK = ["owner", "admin", "analyst", "auditor", "employee"];

function isDemotion(from: string, to: string): boolean {
  const a = ROLE_RANK.indexOf(from);
  const b = ROLE_RANK.indexOf(to);
  return a >= 0 && b > a;
}

/** M-4: a move up to Owner or Admin. */
function isAdminGrant(from: string, to: string): boolean {
  return (
    (to === "owner" || to === "admin") &&
    ROLE_RANK.indexOf(to) < ROLE_RANK.indexOf(from)
  );
}

/** What an Owner or Admin grant hands over, in a sentence. */
function grantText(to: string): string {
  return to === "owner"
    ? "Owners can do everything in this workspace: everything an Admin can, plus billing, the owner-only security switches, and making or removing other Owners."
    : "Admins can change policies, members, roles, integrations and settings, and approve other people's changes.";
}

/** What a demotion takes away, in a sentence. */
function demotionText(from: string, to: string): string {
  const was = ROLE_LABEL[from] ?? from;
  if (to === "employee")
    return `They lose every console page and keep only My activity: their own events, their own requests and the employee notice.`;
  return `They lose what ${was} can do and ${ROLE_LABEL[to] ?? to} can't (see What each role can do).`;
}

/** The role control, and beside it any Owner or Admin grant waiting for a
 *  second person (from this page, SSO, SAML or SCIM), said as it is. */
function RoleCell(props: {
  row: MemberRow;
  actor: { id: string; role: string };
  busy: boolean;
  onChange: (role: string) => void;
}) {
  const pending = props.row.pendingRole;
  if (!pending) return <RoleControl {...props} />;
  return (
    <span className="inline-flex items-center gap-1.5">
      <RoleControl {...props} />
      <InfoTooltip text={pendingRoleText(pending, props.row.role)}>
        <Link
          to="/change-approvals"
          className="no-underline"
          aria-label={pendingRoleText(pending, props.row.role)}
        >
          <StatusChip tone="warning">{pendingRoleChip(pending)}</StatusChip>
        </Link>
      </InfoTooltip>
    </span>
  );
}

function RoleControl({
  row,
  actor,
  busy,
  onChange,
}: {
  row: MemberRow;
  actor: { id: string; role: string };
  busy: boolean;
  onChange: (role: string) => void;
}) {
  const roleEdit = canEditRole(actor, row);
  if (!roleEdit.ok) {
    // Not changeable by this person: a fixed pill, with the refusal as the
    // tooltip (it was the disabled select's title).
    const pill = (
      <span
        tabIndex={roleEdit.reason ? 0 : undefined}
        aria-label={`Role: ${ROLE_LABEL[row.role] ?? row.role}`}
        className="inline-flex h-[30px] items-center gap-1.5 rounded-md bg-muted px-2.5 text-[13px] font-medium whitespace-nowrap text-foreground"
      >
        {row.role === "owner" ? (
          <Crown
            className="size-3.5 text-tone-warning-dot"
            aria-hidden="true"
          />
        ) : null}
        {ROLE_LABEL[row.role] ?? row.role}
      </span>
    );
    return roleEdit.reason ? (
      <InfoTooltip text={roleEdit.reason}>{pill}</InfoTooltip>
    ) : (
      pill
    );
  }
  return (
    <span className="relative inline-flex">
      <select
        className="h-[30px] appearance-none rounded-md border border-input bg-card py-0 pr-7 pl-2.5 text-[13px] font-medium text-foreground hover:bg-muted disabled:opacity-60"
        aria-label="Role"
        value={row.role}
        disabled={busy}
        onChange={(e) => onChange(e.target.value)}
      >
        {/* The current role is always an option so the select can show it,
            even when the actor could not assign it. */}
        {Array.from(new Set([row.role, ...assignableRoles(actor.role)])).map(
          (r) => (
            <option key={r} value={r}>
              {ROLE_LABEL[r] ?? r}
            </option>
          ),
        )}
      </select>
      <ChevronDown
        aria-hidden="true"
        className="pointer-events-none absolute top-1/2 right-2 size-3.5 -translate-y-1/2 text-foreground-secondary"
      />
    </span>
  );
}

function AuthCell({
  row,
  twoStep,
}: {
  row: MemberRow;
  twoStep?: ReturnType<typeof twoStepLabel>;
}) {
  if (row.kind === "invited") {
    return (
      <span
        className="text-[13px] whitespace-nowrap text-foreground-secondary"
        title="An invitee signs in with an emailed code the first time."
      >
        Not signed in yet
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-[13px] whitespace-nowrap text-foreground-secondary">
      {row.auth === "sso" ? (
        <KeyRound className="size-4" aria-hidden="true" />
      ) : (
        <Mail className="size-4" aria-hidden="true" />
      )}
      {row.auth === "sso"
        ? "SSO"
        : row.auth === "partner"
          ? "Through partner"
          : "Email code"}
      {twoStep ? (
        <span
          title={twoStep.detail}
          className={cn(
            twoStep.enrolled
              ? "text-foreground-secondary"
              : "text-muted-foreground",
          )}
        >
          · {twoStep.label}
        </span>
      ) : null}
    </span>
  );
}

/** The row's ⋯ menu: every item memberActions offers, the refused ones
 *  disabled with their reason written under the label. */
function MemberMenu({
  row,
  items,
  busy,
  onAction,
}: {
  row: MemberRow;
  items: readonly MemberActionItem[];
  busy: boolean;
  onAction: (id: MemberActionId) => void;
}) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label={`Actions for ${row.email}`}
          disabled={busy}
          className="text-muted-foreground"
        >
          <MoreHorizontal aria-hidden="true" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-60">
        {items.map((item) => (
          <MenuEntry
            key={item.id}
            item={item}
            busy={busy}
            onAction={onAction}
          />
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function MenuEntry({
  item,
  busy,
  onAction,
}: {
  item: MemberActionItem;
  busy: boolean;
  onAction: (id: MemberActionId) => void;
}) {
  return (
    <>
      {item.dividerBefore ? <DropdownMenuSeparator /> : null}
      <DropdownMenuItem
        disabled={item.disabled || busy}
        variant={item.danger ? "destructive" : "default"}
        onSelect={() => onAction(item.id)}
        className="flex-col items-start gap-0.5"
      >
        <span>{item.label}</span>
        {item.disabled && item.title ? (
          <span className="text-[11.5px] text-foreground-secondary">
            {item.title}
          </span>
        ) : null}
      </DropdownMenuItem>
    </>
  );
}

/** A row as a card, below 768: avatar, name and status; the email and the
 *  role; the method and last activity; the row's ⋯ menu. */
function MemberCard({
  row,
  invitation,
  actor,
  busy,
  onChange,
  menu,
  twoStep,
}: {
  row: MemberRow;
  invitation?: Invitation;
  actor: { id: string; role: string };
  busy: boolean;
  onChange: (role: string) => void;
  menu: ReactNode;
  twoStep?: ReturnType<typeof twoStepLabel>;
}) {
  return (
    <div className="flex flex-col gap-2 py-1">
      <div className="flex items-start justify-between gap-2">
        <MemberCell row={row} invitation={invitation} />
        <div className="flex items-center gap-1">
          <StatusPill status={statusOf(row)} />
          {menu}
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-3 pl-[42px]">
        <RoleCell row={row} actor={actor} busy={busy} onChange={onChange} />
        <AuthCell row={row} twoStep={twoStep} />
        <span className="text-[13px] text-foreground-secondary">
          {row.last_seen_at ? relativeTime(row.last_seen_at) : "never"}
        </span>
      </div>
    </div>
  );
}

function MatrixHead({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <th
      scope="col"
      title={title}
      className="h-9 w-12 px-1 text-center text-foreground-secondary"
    >
      {children}
    </th>
  );
}

function KV({ term, children }: { term: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[130px_minmax(0,1fr)] gap-2">
      <dt className="text-foreground-secondary">{term}</dt>
      <dd className="m-0 min-w-0 text-foreground">{children}</dd>
    </div>
  );
}

function Mark({ on }: { on: boolean }) {
  return (
    <td className="py-2 text-center" aria-label={on ? "yes" : "no"}>
      {on ? (
        <Check
          className="mx-auto size-4 text-tone-success-dot"
          aria-hidden="true"
        />
      ) : (
        <span aria-hidden="true" className="text-foreground-secondary/60">
          —
        </span>
      )}
    </td>
  );
}

function StatusPill({ status }: { status: MemberStatus }) {
  const tone: StatusTone =
    status === "active"
      ? "success"
      : status === "invited"
        ? "info"
        : status === "expired"
          ? "warning"
          : "neutral";
  return <StatusChip tone={tone}>{STATUS_LABEL[status]}</StatusChip>;
}

/**
 * The invite sheet. A pasted list -- commas, semicolons, newlines -- and one
 * role for all of it. The send button counts what parsed, and an address
 * outside the inviting person's own domain gets a warning before anything
 * is sent: the server has no notion of an organisation domain unless SSO
 * restricts one, so the inviter's is the best proxy.
 */
/** The mockup's Tabler mail-forward glyph, drawn like a lucide icon. */
function MailForward() {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M12 18h-7a2 2 0 0 1 -2 -2v-10a2 2 0 0 1 2 -2h14a2 2 0 0 1 2 2v7.5" />
      <path d="M3 6l9 6l9 -6" />
      <path d="M15 18h6" />
      <path d="M18 15l3 3l-3 3" />
    </svg>
  );
}

/** How an invited person can sign in, as far as this deployment can tell:
 *  an emailed code only where it can send email, the identity provider
 *  where one is set up. */
export function inviteSignInWords(
  emailOTP: boolean | undefined,
  ssoSetUp: boolean,
): string {
  if (emailOTP === true)
    return `They can sign in with a code emailed to them${ssoSetUp ? ", or through your identity provider" : ""}.`;
  if (ssoSetUp) return "They can sign in through your identity provider.";
  if (emailOTP === false)
    return "This deployment does not send email, so set up single sign-on or a passkey for them to sign in.";
  return "They sign in with the methods this workspace allows.";
}

function InviteSheet({
  open,
  session,
  ssoRequired,
  ssoSetUp,
  onClose,
  onSent,
  onUnauthenticated,
}: {
  open: boolean;
  session: SessionInfo;
  /** Whether SSO is required; undefined when it could not be read. */
  ssoRequired?: boolean;
  ssoSetUp: boolean;
  onClose: () => void;
  onSent: (text: string, tone: Message["tone"]) => void;
  onUnauthenticated: () => void;
}) {
  // Whether this deployment can email a sign-in code at all: the invite
  // must not promise one it cannot send (Govern/Admin live test).
  const mail = useAsync(
    () =>
      open
        ? api.authMethods().catch(() => undefined)
        : Promise.resolve(undefined),
    [open],
    { onUnauthenticated },
  );
  const [text, setText] = useState("");
  const [role, setRole] = useState("analyst");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | undefined>();
  // Closing with addresses typed asks first; the addresses are cleared only
  // on Discard (or once sent), so nothing typed is lost by a stray Esc.
  const [askDiscard, setAskDiscard] = useState(false);
  const discard = () => {
    setText("");
    setError(undefined);
    setAskDiscard(false);
    onClose();
  };
  const tryClose = () => {
    if (sending) return;
    if (text.trim()) setAskDiscard(true);
    else onClose();
  };

  const emails = parseEmails(text);
  // What was typed but is not an address; listed rather than dropped, so
  // "not-an-email, qa1@" never quietly becomes "0 addresses".
  const invalid = invalidEntries(text);
  const outside = outsideDomain(emails, session.email);
  const allowed = canInviteAs(session.role, role);
  const homeDomain = session.email.split("@")[1] ?? "";
  const can = ROLE_MATRIX.map((r) => ({
    action: r.action,
    on: !!(r as unknown as Record<string, boolean>)[role],
  }));

  const send = async () => {
    setSending(true);
    setError(undefined);
    try {
      const r = await api.createInvitations(emails, role);
      const waiting = waitingForApproval(r);
      setText("");
      setAskDiscard(false);
      if (waiting) {
        onSent(waiting, "warning");
        return;
      }
      const n = r.invitations.length;
      const parts = [
        n > 0
          ? `${r.mail === "sent" ? "Sent" : "Created"} ${n} invite${n === 1 ? "" : "s"} as ${ROLE_LABEL[role] ?? role}. They expire in 7 days.`
          : "Nothing to send.",
      ];
      if (r.skipped.length) {
        parts.push(`Already members: ${r.skipped.join(", ")}.`);
      }
      if (n > 0 && r.mail === "not configured") {
        parts.push(
          "Email is not configured on this deployment, so no invite was emailed, and they can't accept it yet: accepting needs a sign-in code sent by email. Ask whoever runs this deployment to set up email.",
        );
      }
      onSent(
        parts.join(" "),
        n > 0 && r.mail === "sent" ? "success" : "warning",
      );
    } catch (err) {
      if (err instanceof ApiError && err.isUnauthenticated) {
        onUnauthenticated();
        return;
      }
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setSending(false);
    }
  };

  return (
    <Sheet open={open} onOpenChange={(o) => (o ? undefined : tryClose())}>
      <SheetContent
        side="right"
        showCloseButton={false}
        // Start in the address box, not on the close button (whose tooltip
        // would otherwise open on the focus it gets first).
        onOpenAutoFocus={(e) => {
          e.preventDefault();
          document.getElementById("invite-emails")?.focus();
        }}
        className="inset-y-2 right-2 h-auto w-[440px] max-w-[calc(100vw-16px)] gap-0 overflow-hidden rounded-[14px] border border-border bg-card p-0 sm:max-w-[440px]"
      >
        <div className="flex items-start gap-3 border-t-[3px] border-b border-t-primary border-b-border bg-[color-mix(in_srgb,var(--primary)_7%,var(--card))] px-[22px] pt-5 pb-[18px]">
          <div className="min-w-0">
            <SheetTitle className="text-lg font-semibold tracking-tight">
              Invite people
            </SheetTitle>
            <SheetDescription className="mt-0.5 text-[13.5px] text-foreground-secondary">
              Invites expire after 7 days.
            </SheetDescription>
          </div>
          <InfoTooltip text="Closes the form without sending anything.">
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              className="ml-auto text-foreground-secondary"
              aria-label="Close"
              onClick={tryClose}
            >
              <X aria-hidden="true" />
            </Button>
          </InfoTooltip>
        </div>

        <form
          id="invite-form"
          className="flex flex-1 flex-col gap-5 overflow-auto px-[22px] py-5"
          onSubmit={(e) => {
            e.preventDefault();
            if (emails.length && !invalid.length && allowed.ok && !sending)
              void send();
          }}
        >
          <div>
            <label
              htmlFor="invite-emails"
              className="mb-1.5 flex justify-between text-[13px] font-medium text-foreground"
            >
              Email addresses
              <span className="font-normal text-foreground-secondary">
                {emails.length} address{emails.length === 1 ? "" : "es"}
              </span>
            </label>
            <Textarea
              id="invite-emails"
              className="min-h-24 text-[13.5px]"
              value={text}
              onChange={(e) => setText(e.target.value)}
              aria-invalid={invalid.length ? true : undefined}
              aria-describedby={
                invalid.length ? "invite-emails-invalid" : undefined
              }
              placeholder={`name@${homeDomain || "example.com"}, name@${homeDomain || "example.com"}`}
            />
            {invalid.length ? (
              <span
                id="invite-emails-invalid"
                role="alert"
                className="mt-1.5 block text-xs font-medium text-tone-danger-fg"
              >
                {invalid.length === 1
                  ? "Not an email address: "
                  : "Not email addresses: "}
                {invalid.join(", ")}. Fix or remove{" "}
                {invalid.length === 1 ? "it" : "them"} to send.
              </span>
            ) : (
              <span className="mt-1.5 block text-xs text-foreground-secondary">
                Separate addresses with commas, spaces or new lines.
              </span>
            )}
          </div>

          <div>
            <label
              htmlFor="invite-role"
              className="mb-1.5 block text-[13px] font-medium text-foreground"
            >
              Role
            </label>
            <span className="relative flex">
              <UserRoundCheck
                aria-hidden="true"
                className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-primary"
              />
              <select
                id="invite-role"
                className="h-[38px] w-full appearance-none rounded-[9px] border border-input bg-card pr-8 pl-9 text-[13.5px] font-medium text-foreground"
                value={role}
                onChange={(e) => setRole(e.target.value)}
              >
                {assignableRoles(session.role).map((r) => (
                  <option key={r} value={r}>
                    {ROLE_LABEL[r]}
                  </option>
                ))}
              </select>
              <ChevronsUpDown
                aria-hidden="true"
                className="pointer-events-none absolute top-1/2 right-3 size-4 -translate-y-1/2 text-foreground-secondary"
              />
            </span>
            <ul
              aria-label={`What ${ROLE_LABEL[role] ?? role} can do`}
              className="mt-2.5 grid gap-1.5 rounded-[10px] border border-border bg-head px-3 py-2.5 text-[13px]"
            >
              {can.map((c) => (
                <li
                  key={c.action}
                  className="flex items-center gap-2 text-foreground-secondary"
                >
                  {c.on ? (
                    <Check
                      className="size-4 shrink-0 text-tone-success-dot"
                      aria-label="can"
                    />
                  ) : (
                    <X
                      className="size-4 shrink-0 text-foreground-secondary/70"
                      aria-label="cannot"
                    />
                  )}
                  {c.action}
                </li>
              ))}
            </ul>
          </div>

          {role === "employee" ? (
            <p className="m-0 rounded-[10px] bg-tone-info-bg px-3 py-2.5 text-[13px] text-tone-info-fg">
              Employees sign in to My activity only: what DSS ONE noticed on
              their own devices, their own requests and the employee notice.
              They see nothing about anyone else and no console page.
            </p>
          ) : null}

          {outside.length ? (
            <Notice tone="warning">
              {outside.length === 1
                ? `One address is outside ${homeDomain}: ${outside[0]}.`
                : `${outside.length} addresses are outside ${homeDomain}: ${outside.join(", ")}.`}{" "}
              Anyone who can read that mailbox can accept the invitation and
              sign in as {ROLE_LABEL[role] ?? role}.
            </Notice>
          ) : null}

          {ssoRequired === false ? (
            <div className="flex items-start gap-2.5 rounded-[10px] bg-tone-warning-bg px-3 py-2.5 text-[13px] text-tone-warning-fg">
              <KeyRound className="mt-px size-4 shrink-0" aria-hidden="true" />
              <span>
                <b>SSO isn&apos;t required yet.</b>{" "}
                {inviteSignInWords(mail.data?.email_otp, ssoSetUp)}
              </span>
            </div>
          ) : null}

          <div className="flex items-start gap-2.5 rounded-[10px] bg-tone-info-bg px-3 py-2.5 text-[13px] text-tone-info-fg">
            <Mail className="mt-px size-4 shrink-0" aria-hidden="true" />
            <span>
              Until they sign in, they show here as <b>Invited</b>; resend or
              revoke an invitation from its row menu.
            </span>
          </div>

          {error ? <Notice>{error}</Notice> : null}
        </form>

        {askDiscard ? (
          <div
            role="alertdialog"
            aria-label="Discard these invites?"
            className="flex flex-wrap items-center gap-2 border-t border-border bg-tone-warning-bg px-[22px] py-3 text-[13px] text-tone-warning-fg"
          >
            <span className="min-w-0 flex-1">
              Discard these invites? The {emails.length || "typed"}{" "}
              {emails.length === 1 ? "address" : "addresses"} you typed will be
              cleared; nothing was sent.
            </span>
            <Button
              type="button"
              size="sm"
              intent="neutral"
              autoFocus
              onClick={() => setAskDiscard(false)}
            >
              Keep editing
            </Button>
            <Button
              type="button"
              size="sm"
              variant="destructive"
              onClick={discard}
            >
              Discard
            </Button>
          </div>
        ) : null}

        <div className="flex justify-end gap-2 border-t border-border bg-head px-[22px] py-3.5">
          <Button type="button" intent="neutral" onClick={tryClose}>
            Cancel
          </Button>
          <InfoTooltip text="Emails an invitation to each address; each link stops working after 7 days.">
            <Button
              type="submit"
              form="invite-form"
              disabled={
                emails.length === 0 ||
                invalid.length > 0 ||
                !allowed.ok ||
                sending
              }
              title={allowed.reason}
            >
              <Send aria-hidden="true" />
              {sending ? "Sending…" : sendLabel(emails.length)}
            </Button>
          </InfoTooltip>
        </div>
      </SheetContent>
    </Sheet>
  );
}

/** The rows on screen as CSV, built in the browser from data already
 *  loaded; nothing new is fetched. */
export function membersCsv(
  rows: readonly MemberRow[],
  twoStep?: ReadonlyMap<string, { totp: boolean; passkeys: number }>,
): string {
  const head = [
    "Name",
    "Email",
    "Role",
    "Sign-in method",
    ...(twoStep ? ["2-step"] : []),
    "Last active",
    "Status",
  ];
  const lines = rows.map((r) =>
    [
      r.display_name ?? "",
      r.email,
      r.role,
      r.kind === "invited"
        ? "Not signed in yet"
        : r.auth === "sso"
          ? "SSO"
          : r.auth === "partner"
            ? "Through partner"
            : "Email code",
      ...(twoStep
        ? [
            r.kind === "invited"
              ? ""
              : (twoStepLabel(twoStep.get(r.id))?.detail ??
                "Unknown (suspended)"),
          ]
        : []),
      r.last_seen_at ?? "",
      r.kind === "invited"
        ? r.expired
          ? "Invite expired"
          : "Invited"
        : r.disabled
          ? "Suspended"
          : "Active",
    ]
      .map(csvCell)
      .join(","),
  );
  return [head.join(","), ...lines].join("\r\n") + "\r\n";
}

function downloadMembersCsv(
  rows: readonly MemberRow[],
  twoStep?: ReadonlyMap<string, { totp: boolean; passkeys: number }>,
) {
  const blob = new Blob([membersCsv(rows, twoStep)], {
    type: "text/csv;charset=utf-8",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "members.csv";
  a.click();
  URL.revokeObjectURL(url);
}

/** The entries of a pasted list that parseEmails would drop for not being
 *  an address, as typed and de-duplicated. */
export function invalidEntries(text: string): string[] {
  const out: string[] = [];
  for (const token of text.split(/[,;\s]+/)) {
    const t = token.trim();
    if (!t || parseEmails(t).length > 0 || out.includes(t)) continue;
    out.push(t);
  }
  return out;
}
