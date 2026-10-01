import { describe, expect, it } from "vitest";
import {
  accountStepBlocked,
  groupInvitesByRole,
  inviteSendLabel,
  isPersonalMailbox,
  isWorkEmail,
  planPrice,
  planUnit,
  slugValid,
  slugify,
  trialEndLabel,
  validInvites,
  workspaceStepBlocked,
} from "./signup";

describe("isPersonalMailbox", () => {
  it("catches the consumer providers by their registrable label", () => {
    for (const email of [
      "me@gmail.com",
      "me@Yahoo.co.in",
      "me@outlook.com",
      "me@hotmail.co.uk",
      "me@icloud.com",
      "me@proton.me",
    ]) {
      expect(isPersonalMailbox(email), email).toBe(true);
    }
  });

  it("lets a company domain through, even one that mentions a provider", () => {
    expect(isPersonalMailbox("samiran@acme.in")).toBe(false);
    expect(isPersonalMailbox("ops@gmail-reseller.example")).toBe(false);
    expect(isPersonalMailbox("not-an-address")).toBe(false);
  });
});

describe("isWorkEmail", () => {
  it("needs a well-formed address at a company domain", () => {
    expect(isWorkEmail("samiran@acme.in")).toBe(true);
    expect(isWorkEmail("samiran@gmail.com")).toBe(false);
    expect(isWorkEmail("samiran@acme")).toBe(false);
    expect(isWorkEmail("")).toBe(false);
  });
});

describe("slugify", () => {
  it("turns an organisation name into its address", () => {
    expect(slugify("Acme India")).toBe("acme-india");
    expect(slugify("  Acme -- India! ")).toBe("acme-india");
    expect(slugify("Ünïcode Bank")).toBe("n-code-bank");
    expect(slugify("---")).toBe("");
  });

  it("accepts what the server accepts", () => {
    expect(slugValid("acme")).toBe(true);
    expect(slugValid("acme-india")).toBe(true);
    expect(slugValid("x")).toBe(false);
    expect(slugValid("-acme")).toBe(false);
    expect(slugValid("a".repeat(41))).toBe(false);
    expect(slugValid("a".repeat(40))).toBe(true);
  });
});

describe("plan pricing", () => {
  it("shows the yearly per-month equivalent and Custom for enterprise", () => {
    expect(planPrice("starter", "monthly")).toBe("₹60");
    expect(planPrice("starter", "yearly")).toBe("₹50");
    expect(planPrice("team", "yearly")).toBe("₹92");
    expect(planPrice("enterprise", "monthly")).toBe("Custom");
    expect(planUnit("team")).toBe(" / device / month");
    expect(planUnit("enterprise")).toBe("");
  });
});

describe("step gating", () => {
  it("holds step 1 until there is a name and a work email", () => {
    expect(accountStepBlocked({ name: "", email: "s@acme.in" })).toBe(true);
    expect(accountStepBlocked({ name: "S", email: "s@gmail.com" })).toBe(true);
    expect(accountStepBlocked({ name: "S", email: "s@acme.in" })).toBe(false);
  });

  it("holds step 2 until the address is known to be free", () => {
    const base = { org: "Acme", slug: "acme" };
    expect(workspaceStepBlocked({ ...base, availability: "unknown" })).toBe(
      true,
    );
    expect(workspaceStepBlocked({ ...base, availability: "checking" })).toBe(
      true,
    );
    expect(workspaceStepBlocked({ ...base, availability: "taken" })).toBe(true);
    expect(workspaceStepBlocked({ ...base, availability: "available" })).toBe(
      false,
    );
    expect(
      workspaceStepBlocked({
        org: "",
        slug: "acme",
        availability: "available",
      }),
    ).toBe(true);
    expect(
      workspaceStepBlocked({
        org: "Acme",
        slug: "x",
        availability: "available",
      }),
    ).toBe(true);
  });
});

describe("invites", () => {
  it("keeps only rows with an address and groups them by role", () => {
    const rows = [
      { email: "a@acme.in", role: "analyst" as const },
      { email: "", role: "admin" as const },
      { email: "B@acme.in ", role: "admin" as const },
      { email: "b@acme.in", role: "auditor" as const },
    ];
    expect(validInvites(rows)).toHaveLength(3);
    expect(groupInvitesByRole(rows)).toEqual([
      { role: "analyst", emails: ["a@acme.in"] },
      { role: "admin", emails: ["B@acme.in"] },
    ]);
  });

  it("words the button by how many will be sent", () => {
    expect(inviteSendLabel(0)).toBe("Skip for now and continue");
    expect(inviteSendLabel(1)).toBe("Send 1 invite and continue");
    expect(inviteSendLabel(3)).toBe("Send 3 invites and continue");
  });
});

describe("trialEndLabel", () => {
  it("is fourteen days on, in the board's format", () => {
    expect(trialEndLabel(new Date(2026, 9, 1, 12))).toBe("15 Oct 2026");
  });
});
