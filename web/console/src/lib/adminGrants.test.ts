import { describe, expect, it } from "vitest";
import type { ChangeApproval, Member } from "./api";
import { heldAccountMessage, heldPartMessage } from "./api-p8";
import { autoElevationLine, paramsLine } from "./changeApprovals";
import { pendingRoleChip, pendingRoleText, toRows } from "./members";

/*
 * M1: nobody becomes an Owner or Admin without a second person, on any path.
 * What the console says while such a grant waits.
 */

function grant(over: Partial<ChangeApproval> = {}): ChangeApproval {
  return {
    id: "a-1",
    action: "role.grant_admin",
    params: {
      route: "user.role",
      path_values: { id: "u-2" },
      summary: "make neha@acme.in an Admin (from SAML)",
      role: "admin",
      via: "saml",
    },
    reason: "Their SAML sign-in would make neha@acme.in an Admin.",
    requested_by: "u-2",
    requested_by_email: "neha@acme.in",
    requested_at: "2026-11-28T09:00:00Z",
    expires_at: "2026-11-29T09:00:00Z",
    status: "pending",
    ...over,
  };
}

describe("the Members page's waiting grant", () => {
  const member: Member = {
    id: "u-2",
    email: "neha@acme.in",
    role: "analyst",
    may_view_evidence: false,
    disabled: false,
    pending_role: {
      approval_id: "a-1",
      role: "admin",
      via: "saml",
      expires_at: "2026-11-29T09:00:00Z",
    },
  };

  it("carries the waiting grant onto the row", () => {
    const [row] = toRows([member], [], "u-1");
    expect(row?.pendingRole?.approval_id).toBe("a-1");
    expect(
      toRows([{ ...member, pending_role: undefined }], [], "u-1")[0]
        ?.pendingRole,
    ).toBeUndefined();
  });

  it("says what waits, where it came from, and the role they have meanwhile", () => {
    expect(pendingRoleChip(member.pending_role!)).toBe("Admin pending");
    const text = pendingRoleText(member.pending_role!, "analyst");
    expect(text).toContain("Making them an Admin (from SAML)");
    expect(text).toContain(
      "another member of this workspace to approve it in Change approvals",
    );
    expect(text).toContain("Analyst role");
  });

  it("names SSO and SCIM, and a console grant with no source at all", () => {
    expect(
      pendingRoleText(
        { approval_id: "x", role: "admin", via: "oidc", expires_at: "" },
        "analyst",
      ),
    ).toContain("(from SSO)");
    expect(
      pendingRoleText(
        { approval_id: "x", role: "owner", via: "scim", expires_at: "" },
        "admin",
      ),
    ).toContain("Making them an Owner (from SCIM)");
    const console = pendingRoleText(
      { approval_id: "x", role: "admin", expires_at: "" },
      "auditor",
    );
    expect(console).not.toContain("(from");
    expect(console).toContain("Auditor role");
  });
});

describe("the Change approvals row for an automatic grant", () => {
  it("does not say the person asked for it", () => {
    const line = autoElevationLine(grant())!;
    expect(line).toMatch(/^would become an Admin through their SAML sign-in\./);
    expect(line).toContain("they keep a lower role");
    expect(autoElevationLine(grant(), true)).toContain("you keep a lower role");
    expect(paramsLine(grant())).toBe("make neha@acme.in an Admin (from SAML)");
  });

  it("names a SCIM push, and leaves a console grant alone", () => {
    const scim = grant({
      params: { route: "user.role", role: "admin", via: "scim", summary: "s" },
    });
    expect(autoElevationLine(scim)).toContain(
      "the identity provider's SCIM push",
    );
    const typed = grant({
      params: { route: "user.role", role: "admin", summary: "make x an Admin" },
    });
    expect(autoElevationLine(typed)).toBeUndefined();
    expect(
      autoElevationLine(grant({ action: "retention.change" })),
    ).toBeUndefined();
  });
});

describe("saves whose Owner or Admin part waits", () => {
  it("shows the server's sentence for a held SSO or SAML mapping", () => {
    const msg =
      "Saved. Making Admin the default role waits for a second Owner or Admin to approve it in Change approvals; until then new SSO accounts get the Analyst role.";
    expect(
      heldPartMessage({
        configured: true,
        pending_approval: { approval_id: "a", message: msg },
      }),
    ).toBe(msg);
    expect(
      heldPartMessage({
        pending_approval: { error: "Saved, but not sent for approval." },
      }),
    ).toBe("Saved, but not sent for approval.");
    expect(heldPartMessage({ configured: true })).toBeUndefined();
    expect(heldPartMessage(undefined)).toBeUndefined();
  });

  it("shows the server's sentence for an Admin key or service account, and nothing for a created one", () => {
    const msg =
      "Nothing was created. Once they approve it in Change approvals, create the key again to get its token.";
    expect(
      heldAccountMessage({ approval_id: "a", status: "pending", message: msg }),
    ).toBe(msg);
    expect(heldAccountMessage({ approval_id: "a", status: "pending" })).toMatch(
      /another member of this workspace/,
    );
    expect(heldAccountMessage({ token: "dss_x", key: {} })).toBeUndefined();
    expect(
      heldAccountMessage({ id: "sa-1", email: "bot@acme.in" }),
    ).toBeUndefined();
  });
});
