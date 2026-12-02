import { describe, expect, it } from "vitest";
import type { ChangeApproval } from "./api";
import {
  DECIDED_STATUSES,
  actionLabel,
  gatedReasonProblem,
  isDecidable,
  isPendingChange,
  mayApproveAction,
  mayDecide,
  paramsLine,
  statusLabel,
  statusTone,
} from "./changeApprovals";

function approval(over: Partial<ChangeApproval> = {}): ChangeApproval {
  return {
    id: "a-1",
    action: "retention.change",
    params: {
      event_days: 90,
      evidence_days: 365,
      incident_days: 365,
      lake_days: 730,
    },
    reason: "audit requirement, board directive of 2026-09",
    requested_by: "u-1",
    requested_by_email: "samiran@acme.in",
    requested_at: "2026-10-01T09:00:00Z",
    expires_at: "2026-10-02T09:00:00Z",
    status: "pending",
    ...over,
  };
}

const NOW = new Date("2026-10-01T10:00:00Z").getTime();

describe("actionLabel", () => {
  it("labels the three covered actions, and passes others through", () => {
    expect(actionLabel("enforcement.disable")).toBe("Turn enforcement off");
    expect(actionLabel("billing.change")).toBe("Change the billing plan");
    expect(actionLabel("something.unknown")).toBe("something.unknown");
  });

  it("labels a queued break-glass request, not the raw string", () => {
    expect(actionLabel("breakglass.activate")).toBe("Break-glass elevation");
  });
});

describe("paramsLine", () => {
  it("reads a held resume as the rollout it resumes", () => {
    expect(
      paramsLine(
        approval({
          action: "bundle.publish",
          params: {
            resume_rollout_id: "r-1",
            bundle_version: 5,
            reason: "fixed",
          },
        }),
      ),
    ).toBe("resume policy bundle v5's paused rollout at the pilot ring");
  });

  it("reads a retention change as its windows", () => {
    expect(paramsLine(approval())).toBe(
      "events 90d · evidence 365d · incidents 365d · lake 730d",
    );
  });

  it("reads a plan change as plan and cycle", () => {
    expect(
      paramsLine(
        approval({
          action: "billing.change",
          params: { plan: "enterprise", cycle: "yearly" },
        }),
      ),
    ).toBe("enterprise · yearly");
  });

  it("reads a publish as its speed, size and scope", () => {
    expect(
      paramsLine(
        approval({
          action: "bundle.publish",
          params: {
            speed: "emergency",
            policies: 4,
            draft: "abc",
            note: "stop the payroll leak",
          },
        }),
      ),
    ).toBe("emergency publish of 4 policies to all devices");
    expect(actionLabel("bundle.publish")).toBe("Publish policies");
  });

  it("reads a restore as the version it brings back", () => {
    expect(
      paramsLine(
        approval({
          action: "bundle.publish",
          params: { restore_from: 3, note: "back to the March rules" },
        }),
      ),
    ).toBe("restore v3's content as a new version");
  });

  it("reads an enforcement disable as its reason", () => {
    expect(
      paramsLine(
        approval({
          action: "enforcement.disable",
          params: { reason: "maintenance window" },
        }),
      ),
    ).toBe("maintenance window");
  });

  it("reads a queued break-glass request as reason and window", () => {
    expect(
      paramsLine(
        approval({
          action: "breakglass.activate",
          params: {
            reason: "production incident INC-4821 needs the patch pushed",
            minutes: 45,
          },
        }),
      ),
    ).toBe(
      "production incident INC-4821 needs the patch pushed · up to 45 minutes",
    );
    expect(
      paramsLine(
        approval({
          action: "breakglass.activate",
          params: {
            reason: "production incident INC-4821 needs the patch pushed",
            minutes: 0,
          },
        }),
      ),
    ).toBe(
      "production incident INC-4821 needs the patch pushed · the default window",
    );
  });
});

describe("isDecidable", () => {
  it("is pending and not past its expiry", () => {
    expect(isDecidable(approval(), NOW)).toBe(true);
    expect(
      isDecidable(approval({ expires_at: "2026-09-30T00:00:00Z" }), NOW),
    ).toBe(false);
    expect(isDecidable(approval({ status: "approved" }), NOW)).toBe(false);
  });
});

describe("statusTone and statusLabel", () => {
  it("marks apply-failed critical and the rest by outcome", () => {
    expect(statusTone("approved_apply_failed")).toBe("critical");
    expect(statusTone("pending")).toBe("warning");
    expect(statusTone("approved")).toBe("good");
    expect(statusTone("denied")).toBe("serious");
    expect(statusLabel("approved_apply_failed")).toBe("approved apply failed");
  });

  it("the decided list is every status but pending", () => {
    expect(DECIDED_STATUSES).not.toContain("pending");
    for (const s of DECIDED_STATUSES) expect(statusTone(s)).toBeDefined();
  });
});

describe("mayDecide", () => {
  it("admits a second person on a pending row", () => {
    expect(mayDecide(approval(), "u-2", NOW)).toBe(true);
  });

  it("refuses the requester -- two distinct approvers", () => {
    expect(mayDecide(approval(), "u-1", NOW)).toBe(false);
  });

  it("refuses anyone once the row is decided", () => {
    expect(mayDecide(approval({ status: "approved" }), "u-2", NOW)).toBe(false);
  });
});

// Regression: with "retention.change" set to need a second person, the
// Retention card had no reason field and treated every answer as "Saved" --
// the server refused each save for want of a reason, so a gated retention
// change could not be proposed from the console at all.
describe("a change that needs a second person", () => {
  it("tells a queued request from a saved change", () => {
    expect(isPendingChange({ approval_id: "a-1", status: "pending" })).toBe(
      true,
    );
    expect(isPendingChange({ retention: {}, clamped: false })).toBe(false);
    expect(isPendingChange(undefined)).toBe(false);
    expect(isPendingChange(null)).toBe(false);
  });

  it("asks for a reason the server will accept", () => {
    expect(gatedReasonProblem("")).toMatch(/Say why/);
    expect(gatedReasonProblem("   ")).toMatch(/Say why/);
    expect(gatedReasonProblem("too short")).toMatch(/at least 10/);
    expect(gatedReasonProblem("  nine chr ")).toMatch(/at least 10/);
    expect(gatedReasonProblem("ten chars!")).toBeUndefined();
    expect(gatedReasonProblem("Regulator asked for 400 days")).toBeUndefined();
  });
});

describe("mayApproveAction", () => {
  it("keeps an analyst from approving what they could not have made", () => {
    for (const action of [
      "retention.change",
      "enforcement.disable",
      "billing.change",
      "breakglass.activate",
    ]) {
      expect(mayApproveAction("analyst", action)).toBe(false);
      expect(mayApproveAction("auditor", action)).toBe(false);
      expect(mayApproveAction("admin", action)).toBe(true);
      expect(mayApproveAction("owner", action)).toBe(true);
    }
  });
  it("lets any member approve an Owner/Admin grant (round 4)", () => {
    for (const role of ["owner", "admin", "analyst", "auditor"])
      expect(mayApproveAction(role, "role.grant_admin")).toBe(true);
  });
  it("leaves an action it does not know to the deciding roles", () => {
    expect(mayApproveAction("analyst", "something.new")).toBe(true);
    expect(mayApproveAction("auditor", "something.new")).toBe(false);
  });
});

describe("decisionLabel and endedAt", () => {
  it("capitalises the decision and calls a denial a rejection", async () => {
    const { decisionLabel } = await import("./changeApprovals");
    expect(decisionLabel("approved")).toBe("Approved");
    expect(decisionLabel("denied")).toBe("Rejected");
    expect(decisionLabel("expired")).toBe("Expired");
    expect(decisionLabel("approved_apply_failed")).toBe(
      "Approved, apply failed",
    );
  });

  it("dates an expired request by its deadline when it has no decision", async () => {
    const { endedAt } = await import("./changeApprovals");
    const base = {
      id: "a",
      action: "retention.change",
      params: {},
      reason: "",
      requested_by: "u",
      requested_by_email: "u@x",
      requested_at: "2026-01-01T00:00:00Z",
      expires_at: "2026-01-02T00:00:00Z",
    } as const;
    expect(endedAt({ ...base, status: "expired" } as never)).toBe(
      "2026-01-02T00:00:00Z",
    );
    expect(
      endedAt({
        ...base,
        status: "approved",
        decided_at: "2026-01-01T05:00:00Z",
      } as never),
    ).toBe("2026-01-01T05:00:00Z");
  });
});
