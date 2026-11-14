import { describe, expect, it } from "vitest";
import type { ChangeApproval } from "./api";
import {
  DECIDED_STATUSES,
  actionLabel,
  isDecidable,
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
});

describe("paramsLine", () => {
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
