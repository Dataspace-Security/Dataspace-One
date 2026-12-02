import { describe, expect, it } from "vitest";
import {
  accountStepBlocked,
  groupInvitesByRole,
  inviteSendLabel,
  isPersonalMailbox,
  isWorkEmail,
  PLAN_PRICE_NOTE,
  PLANS,
  defaultWorkspace,
  freeSlug,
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

  // The page used to check six brand names against the first label only, so
  // it disagreed with the server (internal/server/api/signup.go) both ways:
  // a Rediffmail user filled in the whole workspace step before the server
  // refused them, and a company's own outlook.acme.com host was blocked.
  // The two lists below are TestIsPersonalMailbox's, verbatim: change one,
  // change both.
  it("refuses everything the server refuses", () => {
    for (const email of [
      "a@gmail.com",
      "a@GMAIL.COM",
      "a@googlemail.com",
      "a@mail.gmail.com",
      "a@yahoo.com",
      "a@yahoo.co.in",
      "a@Yahoo.co.uk",
      "a@yahoo.fr",
      "a@mail.yahoo.com",
      "a@ymail.com",
      "a@rocketmail.com",
      "a@outlook.com",
      "a@outlook.in",
      "a@outlook.co.uk",
      "a@outlook.de",
      "a@hotmail.com",
      "a@hotmail.co.uk",
      "a@hotmail.fr",
      "a@live.com",
      "a@live.in",
      "a@live.co.uk",
      "a@msn.com",
      "a@icloud.com",
      "a@me.com",
      "a@mac.com",
      "a@proton.me",
      "a@protonmail.com",
      "a@protonmail.ch",
      "a@pm.me",
      "a@aol.com",
      "a@gmx.de",
      "a@gmx.com",
      "a@gmx.net",
      "a@gmx.co.uk",
      "a@mail.com",
      "a@yandex.ru",
      "a@yandex.com",
      "a@zoho.com",
      "a@fastmail.com",
      "a@hey.com",
      "a@tutanota.com",
      "a@tuta.io",
      "a@mail.ru",
      "a@qq.com",
      "a@163.com",
      "a@126.com",
      "a@rediffmail.com",
      "a@gmail.com.",
    ]) {
      expect(isPersonalMailbox(email), email).toBe(true);
    }
  });

  it("lets through everything the server lets through", () => {
    for (const email of [
      "ceo@acme.in",
      "ceo@acme.co.in",
      "ceo@acme.co.uk",
      "ceo@acme.example",
      "it@outlook.acme.com",
      "it@mail.acme.com",
      "it@gmail.acme.com",
      "it@yahoo-inc.example",
      "it@mail.example.ru",
      "it@protonmail.example",
      "it@me.acme.com",
      "it@live.acme.co.uk",
      "it@acme.gmx",
      "nobody",
      "it@localhost",
      "it@co.uk",
      "it@qq.com.cn",
    ]) {
      expect(isPersonalMailbox(email), email).toBe(false);
    }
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

describe("defaultWorkspace", () => {
  it("names the workspace from the email domain", () => {
    expect(defaultWorkspace("samiran@acme.in")).toEqual({
      org: "Acme",
      slug: "acme",
    });
    expect(defaultWorkspace("a@northwind-logistics.in")).toEqual({
      org: "Northwind Logistics",
      slug: "northwind-logistics",
    });
  });

  it("lengthens a one-letter domain so the address is valid", () => {
    const got = defaultWorkspace("a@x.com");
    expect(got.slug).toBe("x-workspace");
    expect(slugValid(got.slug)).toBe(true);
  });

  it("keeps a free address and takes the server's suggestion when it is taken", () => {
    expect(freeSlug("acme", { available: true, suggestion: "acme-2" })).toBe(
      "acme",
    );
    expect(freeSlug("acme", { available: false, suggestion: "acme-hq" })).toBe(
      "acme-hq",
    );
    expect(freeSlug("acme", { available: false, suggestion: "-" })).toBe(
      "acme",
    );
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
  it("lists no price: pricing is agreed, not published", () => {
    expect(PLAN_PRICE_NOTE).toMatch(/custom/i);
    for (const p of PLANS) {
      expect(JSON.stringify(p)).not.toMatch(/₹|\d+\s*\/\s*device/);
      expect(p).not.toHaveProperty("monthly");
      expect(p).not.toHaveProperty("yearly");
    }
  });
});

describe("step gating", () => {
  it("holds step 1 until there is a name and a work email", () => {
    expect(accountStepBlocked({ name: "", email: "s@acme.in" })).toBe(true);
    expect(accountStepBlocked({ name: "S", email: "s@gmail.com" })).toBe(true);
    expect(accountStepBlocked({ name: "S", email: "s@acme.in" })).toBe(false);
  });

  it("holds step 1 on a deployment that does not offer sign-up", () => {
    const filled = { name: "S", email: "s@acme.in" };
    // Regression: /signup walked a person through steps 1 and 2 before the
    // only disabled button, on a deployment whose auth methods said signup
    // is off.
    expect(accountStepBlocked({ ...filled, offered: false })).toBe(true);
    expect(accountStepBlocked({ ...filled, offered: true })).toBe(false);
    // Not answered yet: the form is not held hostage to a slow request.
    expect(accountStepBlocked({ ...filled, offered: undefined })).toBe(false);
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
  it("is fifteen days on, in the board's format", () => {
    expect(trialEndLabel(new Date(2026, 9, 1, 12))).toBe("16 Oct 2026");
  });
});
