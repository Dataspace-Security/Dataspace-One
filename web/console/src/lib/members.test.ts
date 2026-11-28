import { describe, expect, it } from "vitest";
import type { Invitation, Member } from "./api";
import {
  assignableRoles,
  canChangeEvidenceAccess,
  canChangeRole,
  canEditRole,
  canInviteAs,
  canRemove,
  canSuspend,
  filterRows,
  inTab,
  initialsOf,
  memberActions,
  outsideDomain,
  parseEmails,
  sendLabel,
  statusOf,
  tabCounts,
  toRows,
  type MemberRow,
} from "./members";

function member(over: Partial<Member> = {}): Member {
  return {
    id: "u-" + (over.email ?? "x"),
    email: "x@acme.in",
    role: "analyst",
    may_view_evidence: false,
    disabled: false,
    auth: "sso",
    ...over,
  };
}

function invitation(over: Partial<Invitation> = {}): Invitation {
  return {
    id: "i-" + (over.email ?? "x"),
    email: "new@acme.in",
    role: "analyst",
    invited_by: "u-samiran@acme.in",
    created_at: "2026-09-30T10:00:00Z",
    expires_at: "2026-10-07T10:00:00Z",
    expired: false,
    ...over,
  };
}

const you = member({ email: "samiran@acme.in", role: "owner", id: "me" });
const priya = member({ email: "priya.n@acme.in", role: "admin" });
const arjun = member({ email: "arjun.m@acme.in", role: "analyst" });
const neha = member({ email: "neha.s@acme.in", role: "admin", disabled: true });
const gone = member({
  email: "gone@acme.in",
  removed_at: "2026-09-01T00:00:00Z",
  disabled: true,
});
const rahul = invitation({ email: "rahul.k@acme.in" });
const ey = invitation({
  email: "dlp-audit@ey.example",
  role: "auditor",
  expired: true,
});

const rows = toRows([you, priya, arjun, neha, gone], [rahul, ey], "me");

describe("toRows", () => {
  it("marks the signed-in person and leaves removed accounts out", () => {
    expect(rows.find((r) => r.email === "samiran@acme.in")?.isYou).toBe(true);
    expect(rows.find((r) => r.email === "priya.n@acme.in")?.isYou).toBe(false);
    expect(rows.some((r) => r.email === "gone@acme.in")).toBe(false);
  });

  it("appends invitations as their own kind, signing in by code", () => {
    const inv = rows.find((r) => r.email === "rahul.k@acme.in");
    expect(inv?.kind).toBe("invited");
    expect(inv?.auth).toBe("email_code");
    expect(inv?.role).toBe("analyst");
  });
});

describe("tabs", () => {
  it("follow the board: All hides the suspended, Admins is by role", () => {
    expect(tabCounts(rows)).toEqual({
      all: 5, // you, priya, arjun, rahul, ey -- not neha
      admins: 3, // you, priya, neha (suspended but still an admin)
      invited: 2,
      suspended: 1,
    });
    const nehaRow = rows.find((r) => r.email === "neha.s@acme.in")!;
    expect(inTab(nehaRow, "all")).toBe(false);
    expect(inTab(nehaRow, "admins")).toBe(true);
    expect(inTab(nehaRow, "suspended")).toBe(true);
  });

  it("search matches address or display name within the tab", () => {
    const named = toRows(
      [member({ email: "k.bose@acme.in", display_name: "Kiran Bose" })],
      [],
      "me",
    );
    expect(filterRows(named, "all", "kiran").length).toBe(1);
    expect(filterRows(named, "all", "BOSE@").length).toBe(1);
    expect(filterRows(named, "all", "priya").length).toBe(0);
    expect(
      filterRows(rows, "invited", "ey.example").map((r) => r.email),
    ).toEqual(["dlp-audit@ey.example"]);
  });
});

describe("statusOf", () => {
  it("distinguishes active, suspended, invited and expired", () => {
    const by = (email: string) =>
      statusOf(rows.find((r) => r.email === email)!);
    expect(by("priya.n@acme.in")).toBe("active");
    expect(by("neha.s@acme.in")).toBe("suspended");
    expect(by("rahul.k@acme.in")).toBe("invited");
    expect(by("dlp-audit@ey.example")).toBe("expired");
  });
});

describe("initialsOf", () => {
  it("prefers the display name, then the address's local part", () => {
    expect(initialsOf("k.bose@acme.in", "Kiran Bose")).toBe("KB");
    expect(initialsOf("priya.n@acme.in")).toBe("PN");
    expect(initialsOf("samiran@acme.in")).toBe("SA");
    expect(initialsOf("dlp-audit@ey.example", "Ernst & Young")).toBe("E&");
  });
});

describe("parseEmails", () => {
  it("splits on commas, semicolons and whitespace and keeps only addresses", () => {
    expect(
      parseEmails(
        "A@acme.in, b@acme.in;  c@acme.in\nnot-an-email d@acme.in a@acme.in",
      ),
    ).toEqual(["a@acme.in", "b@acme.in", "c@acme.in", "d@acme.in"]);
    expect(parseEmails("")).toEqual([]);
    expect(parseEmails("nobody@localhost")).toEqual([]);
  });
});

describe("outsideDomain", () => {
  it("names the addresses whose domain is not the inviter's", () => {
    expect(
      outsideDomain(
        ["x@acme.in", "y@ACME.in", "dlp-audit@ey.example"],
        "samiran@acme.in",
      ),
    ).toEqual(["dlp-audit@ey.example"]);
    expect(outsideDomain(["x@acme.in"], "")).toEqual([]);
  });
});

describe("sendLabel", () => {
  it("counts the invites", () => {
    expect(sendLabel(0)).toBe("Send invites");
    expect(sendLabel(1)).toBe("Send 1 invite");
    expect(sendLabel(3)).toBe("Send 3 invites");
  });
});

describe("permissions mirror members.go", () => {
  const owner = { id: "me", role: "owner" };
  const admin = { id: "u-priya.n@acme.in", role: "admin" };
  const analyst = { id: "u-arjun.m@acme.in", role: "analyst" };
  const row = (email: string): MemberRow =>
    rows.find((r) => r.email === email)!;

  it("an admin never sees owner as a choice; an owner sees all five", () => {
    expect(assignableRoles("owner")).toEqual([
      "owner",
      "admin",
      "analyst",
      "auditor",
      "employee",
    ]);
    expect(assignableRoles("admin")).toEqual([
      "admin",
      "analyst",
      "auditor",
      "employee",
    ]);
  });

  it("nobody changes their own role", () => {
    expect(canChangeRole(owner, row("samiran@acme.in"), "admin").ok).toBe(
      false,
    );
    expect(canEditRole(owner, row("samiran@acme.in")).ok).toBe(false);
  });

  it("only an owner grants or removes owner", () => {
    expect(canChangeRole(admin, row("arjun.m@acme.in"), "owner").ok).toBe(
      false,
    );
    expect(canChangeRole(admin, row("arjun.m@acme.in"), "auditor").ok).toBe(
      true,
    );
    expect(canChangeRole(owner, row("arjun.m@acme.in"), "owner").ok).toBe(true);
    // An admin cannot touch an owner's role at all.
    const otherOwner = { ...row("priya.n@acme.in"), role: "owner" };
    expect(canEditRole(admin, otherOwner).ok).toBe(false);
    expect(canEditRole(owner, otherOwner).ok).toBe(true);
  });

  it("analysts and auditors change nothing", () => {
    expect(canChangeRole(analyst, row("priya.n@acme.in"), "auditor").ok).toBe(
      false,
    );
    expect(canSuspend(analyst, row("priya.n@acme.in")).ok).toBe(false);
    expect(canRemove(analyst, row("priya.n@acme.in")).ok).toBe(false);
    expect(canInviteAs("auditor", "analyst").ok).toBe(false);
  });

  it("invitations are revoked, not suspended or re-roled", () => {
    expect(canEditRole(owner, row("rahul.k@acme.in")).ok).toBe(false);
    expect(canSuspend(owner, row("rahul.k@acme.in")).ok).toBe(false);
    expect(canRemove(owner, row("rahul.k@acme.in")).ok).toBe(true);
  });

  it("self-suspension and self-removal are refused; owners protect owners", () => {
    expect(canSuspend(owner, row("samiran@acme.in")).ok).toBe(false);
    expect(canRemove(owner, row("samiran@acme.in")).ok).toBe(false);
    expect(canSuspend(admin, row("samiran@acme.in")).ok).toBe(false);
    expect(canRemove(admin, row("samiran@acme.in")).ok).toBe(false);
    expect(canSuspend(admin, row("arjun.m@acme.in")).ok).toBe(true);
    expect(canRemove(admin, row("arjun.m@acme.in")).ok).toBe(true);
  });

  it("only an owner invites an owner", () => {
    expect(canInviteAs("admin", "owner").ok).toBe(false);
    expect(canInviteAs("admin", "admin").ok).toBe(true);
    expect(canInviteAs("owner", "owner").ok).toBe(true);
  });
});

describe("memberActions", () => {
  const owner = { id: "me", role: "owner" };
  const admin = { id: "u-priya.n@acme.in", role: "admin" };
  const row = (email: string) => rows.find((r) => r.email === email)!;
  const ids = (items: { id: string }[]) => items.map((i) => i.id);

  it("offers an invitation resend and revoke, with the rule between them", () => {
    const items = memberActions(owner, row("rahul.k@acme.in"));
    expect(ids(items)).toEqual(["resend", "revoke"]);
    expect(items[1]).toMatchObject({ danger: true, dividerBefore: true });
  });

  it("offers a member sessions, suspend and remove", () => {
    const items = memberActions(owner, row("arjun.m@acme.in"));
    expect(ids(items)).toEqual(["sessions", "evidence", "suspend", "remove"]);
    expect(items.every((i) => !i.disabled)).toBe(true);
  });

  it("swaps suspend for reinstate on a suspended member", () => {
    expect(ids(memberActions(owner, row("neha.s@acme.in")))).toEqual([
      "sessions",
      "evidence",
      "reinstate",
      "remove",
    ]);
  });

  it("keeps a refused item in the list, disabled, with the reason", () => {
    const items = memberActions(owner, row("samiran@acme.in"));
    const suspend = items.find((i) => i.id === "suspend")!;
    expect(suspend.disabled).toBe(true);
    expect(suspend.title).toBe("You cannot suspend yourself.");
    const remove = items.find((i) => i.id === "remove")!;
    expect(remove.disabled).toBe(true);
    expect(remove.title).toBe("You cannot remove yourself.");
    // Nothing is dimmed for an admin acting on someone who is not an owner.
    const byAdmin = memberActions(admin, row("priya.n@acme.in"));
    expect(byAdmin.every((i) => !i.disabled)).toBe(true);
  });

  // Regression: an admin's menu on the owner's row offered "End all
  // sessions", and on an owner's invitation offered Resend and Revoke -- all
  // three enabled, all three refused by the server with "only an owner
  // can...". The page's promise is to offer only what the server allows.
  it("dims every action on an owner for an admin, with the reason", () => {
    const onOwner = memberActions(admin, row("samiran@acme.in"));
    expect(onOwner.every((i) => i.disabled)).toBe(true);
    expect(onOwner.find((i) => i.id === "sessions")!.title).toMatch(
      /Only an owner/,
    );

    const ownerInvite: MemberRow = {
      kind: "invited",
      id: "inv-1",
      email: "new.owner@acme.in",
      role: "owner",
      auth: "email_code",
      disabled: false,
      expired: false,
      isYou: false,
      mayViewEvidence: false,
    };
    const onInvite = memberActions(admin, ownerInvite);
    expect(ids(onInvite)).toEqual(["resend", "revoke"]);
    expect(onInvite.every((i) => i.disabled)).toBe(true);
    expect(onInvite[0]!.title).toMatch(/Only an owner/);

    // The owner is refused none of them.
    expect(memberActions(owner, ownerInvite).every((i) => !i.disabled)).toBe(
      true,
    );
    const otherOwner: MemberRow = { ...ownerInvite, kind: "member", id: "o2" };
    expect(
      memberActions(owner, otherOwner).find((i) => i.id === "sessions")!
        .disabled,
    ).toBe(false);
  });
});

describe("evidence access", () => {
  const owner = { id: "me", role: "owner" };
  const admin = { id: "u-priya.n@acme.in", role: "admin" };
  const analyst = { id: "x", role: "analyst" };
  const target = (over: Partial<MemberRow> = {}): MemberRow => ({
    kind: "member",
    id: "u-1",
    email: "arjun.m@acme.in",
    role: "analyst",
    auth: "email_code",
    disabled: false,
    expired: false,
    isYou: false,
    mayViewEvidence: false,
    ...over,
  });

  it("is an administrator's to change, never on yourself", () => {
    expect(canChangeEvidenceAccess(admin, target()).ok).toBe(true);
    expect(canChangeEvidenceAccess(analyst, target()).ok).toBe(false);
    expect(canChangeEvidenceAccess(admin, target({ isYou: true })).ok).toBe(
      false,
    );
  });
  it("leaves an owner's grant to an owner", () => {
    expect(canChangeEvidenceAccess(admin, target({ role: "owner" })).ok).toBe(
      false,
    );
    expect(canChangeEvidenceAccess(owner, target({ role: "owner" })).ok).toBe(
      true,
    );
  });
  it("offers to allow, or to remove, by the current state", () => {
    const label = (granted: boolean) =>
      memberActions(owner, target({ mayViewEvidence: granted })).find(
        (i) => i.id === "evidence",
      )!.label;
    expect(label(false)).toBe("Allow evidence access…");
    expect(label(true)).toBe("Remove evidence access…");
  });
});
