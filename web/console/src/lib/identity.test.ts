import { describe, expect, it } from "vitest";
import { ApiError, type SessionInfo } from "./api";
import {
  cleanCode,
  domainList,
  groupRoleRows,
  groupRolesFromRows,
  groupSecret,
  hasFactor,
  idleTimeoutProblem,
  ipEntryProblem,
  ipInAllowlist,
  isMfaRequired,
  needsMfaGate,
  parseAllowlist,
  recoveryCodeSummary,
  type SessionMfa,
} from "./identity";

const session = (mfa?: Partial<SessionMfa>): SessionInfo => ({
  user_id: "u",
  tenant_id: "t",
  email: "meera@acme.in",
  role: "admin",
  may_view_evidence: false,
  ...(mfa
    ? {
        mfa: {
          required: false,
          satisfied: false,
          totp: false,
          passkeys: 0,
          policy: "off",
          ...mfa,
        },
      }
    : {}),
});

describe("the second-factor gate", () => {
  it("stands only when a factor is required and not yet passed", () => {
    expect(needsMfaGate(session())).toBe(false);
    expect(needsMfaGate(session({ required: false }))).toBe(false);
    expect(needsMfaGate(session({ required: true }))).toBe(true);
    expect(needsMfaGate(session({ required: true, satisfied: true }))).toBe(
      false,
    );
  });

  it("asks for a factor someone has, or walks them through adding one", () => {
    expect(hasFactor(undefined)).toBe(false);
    expect(hasFactor(session({}).mfa)).toBe(false);
    expect(hasFactor(session({ totp: true }).mfa)).toBe(true);
    expect(hasFactor(session({ passkeys: 2 }).mfa)).toBe(true);
  });

  it("recognises the mfa_required refusal and nothing else", () => {
    expect(isMfaRequired(new ApiError(403, "x", "mfa_required"))).toBe(true);
    expect(isMfaRequired(new ApiError(403, "x", "step_up_required"))).toBe(
      false,
    );
    expect(isMfaRequired(new ApiError(401, "x", "mfa_required"))).toBe(false);
  });
});

describe("codes and secrets", () => {
  it("keeps six digits of whatever was typed or pasted", () => {
    expect(cleanCode("123 456")).toBe("123456");
    expect(cleanCode("12-34-56-78")).toBe("123456");
  });

  it("groups the set-up key in fours", () => {
    expect(groupSecret("JBSWY3DPEHPK3PXP")).toBe("JBSW Y3DP EHPK 3PXP");
    expect(groupSecret("JBSWY3DPEH")).toBe("JBSW Y3DP EH");
  });
});

describe("the idle timeout", () => {
  it("is a whole number of minutes from 5 to 1440 (a day)", () => {
    expect(idleTimeoutProblem(30)).toBeUndefined();
    expect(idleTimeoutProblem(5)).toBeUndefined();
    expect(idleTimeoutProblem(1440)).toBeUndefined();
    expect(idleTimeoutProblem(4)).toMatch(/Between 5 and 1440/);
    expect(idleTimeoutProblem(1441)).toMatch(/Between/);
    expect(idleTimeoutProblem(7.5)).toMatch(/whole number/);
    expect(idleTimeoutProblem(NaN)).toMatch(/whole number/);
  });
});

describe("the IP allow-list", () => {
  it("accepts IPs and CIDRs in either family", () => {
    for (const ok of [
      "203.0.113.7",
      "203.0.113.0/24",
      "0.0.0.0/0",
      "10.0.0.0/8",
      "2001:db8::1",
      "2001:db8::/32",
      "::1",
      "::/0",
      "::ffff:10.0.0.1",
      "fe80:0:0:0:0:0:0:1/128",
    ])
      expect(ipEntryProblem(ok), ok).toBeUndefined();
  });

  it("refuses what is not an address or has a bad prefix", () => {
    for (const bad of [
      "example.com",
      "300.1.1.1",
      "10.0.0",
      "10.0.0.1/33",
      "10.0.0.1/",
      "10.0.0.1/8/8",
      "2001:db8::/129",
      "2001:db8:::1",
      "1:2:3:4:5:6:7:8:9",
      "010.0.0.1",
      "12345::",
    ])
      expect(ipEntryProblem(bad), bad).toBeDefined();
  });

  it("splits lines and commas and drops blanks", () => {
    expect(parseAllowlist(" 10.0.0.0/8\n\n203.0.113.7 , ::1\n")).toEqual([
      "10.0.0.0/8",
      "203.0.113.7",
      "::1",
    ]);
  });

  it("knows whether an address is inside the list", () => {
    const list = ["10.0.0.0/8", "203.0.113.7", "2001:db8::/32"];
    expect(ipInAllowlist("10.200.3.4", list)).toBe(true);
    expect(ipInAllowlist("11.0.0.1", list)).toBe(false);
    expect(ipInAllowlist("203.0.113.7", list)).toBe(true);
    expect(ipInAllowlist("203.0.113.8", list)).toBe(false);
    expect(ipInAllowlist("2001:db8:ffff::9", list)).toBe(true);
    expect(ipInAllowlist("2001:db9::1", list)).toBe(false);
    // The server may report an IPv4 client in its mapped form.
    expect(ipInAllowlist("::ffff:10.1.1.1", list)).toBe(true);
    expect(ipInAllowlist("10.1.1.1", ["0.0.0.0/0"])).toBe(true);
    expect(ipInAllowlist("not-an-ip", ["0.0.0.0/0"])).toBe(false);
    expect(ipInAllowlist("10.1.1.1", [])).toBe(false);
  });
});

describe("SAML settings", () => {
  it("turns group rows into the map, dropping blanks", () => {
    const rows = groupRoleRows({ "DLP-Admins": "admin" });
    expect(rows).toEqual([{ group: "DLP-Admins", role: "admin" }]);
    expect(
      groupRolesFromRows([
        ...rows,
        { group: "  ", role: "analyst" },
        { group: " Auditors ", role: "auditor" },
      ]),
    ).toEqual({ "DLP-Admins": "admin", Auditors: "auditor" });
  });

  it("lower-cases and trims the allowed domains", () => {
    expect(domainList(" Acme.in, , acme.co.uk ")).toEqual([
      "acme.in",
      "acme.co.uk",
    ]);
  });
});

describe("recoveryCodeSummary", () => {
  it("says plainly whether an unused code is waiting", () => {
    expect(recoveryCodeSummary(undefined)).toBe("");
    expect(recoveryCodeSummary({ set: false })).toBe(
      "There is no unused recovery code.",
    );
    expect(recoveryCodeSummary({ set: true })).toBe("A recovery code is set.");
    expect(
      recoveryCodeSummary({ set: true, created_at: new Date().toISOString() }),
    ).toMatch(/^A recovery code was created /);
  });
});
