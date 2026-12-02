import { describe, expect, it } from "vitest";
import {
  auditQuery,
  approverChannels,
  certStatHint,
  daysUntil,
  expiryLabel,
  resultTone,
  waitingForApproval,
  type AgentSecurityDetail,
  type ChangePolicyRead,
} from "./api-p8";
import { actionLabel, paramsLine } from "./changeApprovals";
import type { ChangeApproval } from "./api";

describe("gaps-p8 security and approval wording", () => {
  it("labels the expiry windows the server accepts", () => {
    expect(expiryLabel(24)).toBe("24 h");
    expect(expiryLabel(72)).toBe("72 h");
    expect(expiryLabel(168)).toBe("7 d");
  });

  it("counts whole days forward and never below zero", () => {
    const now = Date.parse("2026-11-28T00:00:00Z");
    expect(daysUntil("2026-12-09T00:00:00Z", now)).toBe(11);
    expect(daysUntil("2026-11-01T00:00:00Z", now)).toBe(0);
    expect(daysUntil(undefined, now)).toBeUndefined();
  });

  const read = (over: Partial<ChangePolicyRead> = {}): ChangePolicyRead => ({
    policy: {
      expiry_hours: 24,
      publish_scope: "all_rings",
      security_locked: false,
      notify_roles: "owners_admins",
    },
    routes: [],
    approvers: 2,
    kind: "change_approval.requested",
    ...over,
  });

  it("says who is told and which enabled routes carry it", () => {
    expect(approverChannels(read())).toBe(
      "Owners and Admins: their own bell and email",
    );
    expect(
      approverChannels(
        read({
          policy: {
            expiry_hours: 24,
            publish_scope: "all_rings",
            security_locked: false,
            notify_roles: "owners",
          },
          routes: [
            { kind: "slack", enabled: true, failing: false },
            { kind: "teams", enabled: false, failing: false },
          ],
        }),
      ),
    ).toBe("Owners: their own bell and email, plus Slack");
  });

  it("recognises a 202 waiting answer and nothing else", () => {
    expect(waitingForApproval({ approval_id: "x", status: "pending" })).toMatch(
      /second Owner or Admin/,
    );
    expect(waitingForApproval({ name: "soc" })).toBeUndefined();
    expect(waitingForApproval(undefined)).toBeUndefined();
    // D5: a held change is a warning, not a success check.
    expect(resultTone(waitingForApproval({ approval_id: "x" })!)).toBe(
      "warning",
    );
    // An Owner/Admin grant: any other member approves it (round 4).
    const grant = waitingForApproval({
      approval_id: "x",
      action: "role.grant_admin",
    })!;
    expect(grant).toMatch(/another member of this workspace/);
    expect(resultTone(grant)).toBe("warning");
    expect(resultTone("soc saved.")).toBe("success");
  });

  it("builds the certificate hint from real figures only", () => {
    const d = {
      device_cert_validity_days: 30,
      certificates: { expired: 2, next_renewal: "2026-12-09T00:00:00Z" },
    } as unknown as AgentSecurityDetail;
    const hint = certStatHint(d);
    expect(hint).toMatch(/30-day certificate/);
    expect(hint).toMatch(/2 devices have an expired certificate/);
  });

  it("reads the new request shapes in the queue", () => {
    const a = (params: unknown, action = "integration.change") =>
      ({ params, action }) as unknown as ChangeApproval;
    expect(
      paramsLine(
        a({
          route: "siem.put",
          summary: "save a SIEM destination",
          sealed: "…",
        }),
      ),
    ).toBe("save a SIEM destination");
    expect(
      paramsLine(a({ rollout_id: "r1", bundle_version: 7 }, "bundle.publish")),
    ).toBe("widen policy bundle v7 past the pilot ring");
    expect(
      paramsLine(a({ scope: "certificates" }, "agent.secrets.rotate")),
    ).toBe("device certificates only");
    expect(
      paramsLine(
        a({ scope: "schedule", every_days: 90 }, "agent.secrets.rotate"),
      ),
    ).toBe("turn on automatic rotation every 90 days");
    expect(actionLabel("role.grant_admin")).toBe(
      "Make someone an Owner or Admin",
    );
  });
});

describe("auditExportName (Govern live test)", () => {
  it("names the viewer's local day, not the UTC one", async () => {
    const { auditExportName } = await import("./api-p8");
    // Constructed in local time: 00:30 on 2 Dec wherever the test runs.
    expect(auditExportName(new Date(2026, 11, 2, 0, 30))).toBe(
      "audit-log-2026-12-02.csv",
    );
  });
});

describe("auditQuery q_actions (AUD-1)", () => {
  it("sends the worded actions with a search, and never without one", () => {
    const qs = new URLSearchParams(
      auditQuery({
        q: "Removed MFA",
        q_actions: ["mfa.totp_remove", "mfa.reset"],
      }),
    );
    expect(qs.get("q")).toBe("Removed MFA");
    expect(qs.get("q_actions")).toBe("mfa.totp_remove,mfa.reset");
    expect(
      new URLSearchParams(auditQuery({ q_actions: ["mfa.reset"] })).get(
        "q_actions",
      ),
    ).toBeNull();
  });
});
