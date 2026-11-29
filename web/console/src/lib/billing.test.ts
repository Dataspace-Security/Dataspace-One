import { describe, expect, it } from "vitest";
import type { BillingLedgerPage, BillingPlan } from "./api";
import {
  currentPlanTitle,
  dunningDetail,
  dunningTone,
  formatINR,
  groupIndian,
  invoiceBillingAllowed,
  isNearCap,
  periodLabel,
  periodMonths,
  providerCopy,
  renewalLine,
  retentionTile,
  seatsLeft,
  shortDate,
  usedPercent,
  gstinProblem,
} from "./billing";

const PLANS: BillingPlan[] = [
  {
    key: "starter",
    name: "Starter",
    monthly_paise: 6000,
    yearly_paise: 5000,
    max_devices: 50,
    custom: false,
    features: [],
    includes: [],
    retention_cap_days: 30,
  },
  {
    key: "team",
    name: "Team",
    monthly_paise: 11000,
    yearly_paise: 9200,
    max_devices: 0,
    custom: false,
    features: [],
    includes: ["ai_prompt", "edm", "siem", "ticketing", "sso"],
    retention_cap_days: 0,
  },
  {
    key: "enterprise",
    name: "Enterprise",
    monthly_paise: 0,
    yearly_paise: 0,
    max_devices: 0,
    custom: true,
    features: [],
    includes: ["ai_prompt", "edm", "siem", "ticketing", "sso"],
    retention_cap_days: 0,
  },
];

describe("groupIndian", () => {
  it("groups the last three digits, then pairs", () => {
    expect(groupIndian(0)).toBe("0");
    expect(groupIndian(999)).toBe("999");
    expect(groupIndian(1000)).toBe("1,000");
    expect(groupIndian(13800)).toBe("13,800");
    expect(groupIndian(138000)).toBe("1,38,000");
    expect(groupIndian(1380000)).toBe("13,80,000");
    expect(groupIndian(16560000)).toBe("1,65,60,000");
  });
  it("keeps the sign", () => {
    expect(groupIndian(-138000)).toBe("-1,38,000");
  });
});

describe("formatINR", () => {
  it("renders paise as whole rupees by default", () => {
    expect(formatINR(9200)).toBe("₹92");
    expect(formatINR(13_800_00)).toBe("₹13,800");
    // The board's yearly Team invoice: 150 seats x Rs 92 x 12.
    expect(formatINR(9200 * 150 * 12)).toBe("₹1,65,600");
    expect(formatINR(1_65_60_000_00)).toBe("₹1,65,60,000");
  });
  it("shows two decimals when asked", () => {
    expect(formatINR(275050, { decimals: true })).toBe("₹2,750.50");
    expect(formatINR(0, { decimals: true })).toBe("₹0.00");
  });
});

describe("near-cap rule", () => {
  it("warns within ten seats, counting a workspace over its cap", () => {
    expect(seatsLeft(150, 142)).toBe(8);
    expect(isNearCap(150, 142)).toBe(true);
    expect(isNearCap(150, 140)).toBe(true);
    expect(isNearCap(150, 139)).toBe(false);
    expect(seatsLeft(25, 30)).toBe(0);
    expect(isNearCap(25, 30)).toBe(true);
  });
  it("gives a whole percent and survives a zero limit", () => {
    expect(usedPercent(142, 150)).toBe(95);
    expect(usedPercent(30, 25)).toBe(100);
    expect(usedPercent(1, 0)).toBe(0);
  });
});

describe("dates", () => {
  it("formats a short date without a locale", () => {
    expect(shortDate("2027-09-30T00:00:00Z")).toMatch(
      /^30 Sep 2027$|^1 Oct 2027$/,
    );
    expect(shortDate(null)).toBe("");
    expect(shortDate("garbage")).toBe("");
  });
  it("labels an invoice period and measures it in months", () => {
    expect(periodLabel("2026-10-15T00:00:00Z", "yearly")).toBe(
      "Oct 2026 · yearly",
    );
    expect(periodMonths("2026-10-15T00:00:00Z", "2027-10-15T00:00:00Z")).toBe(
      12,
    );
    expect(periodMonths("2026-10-15T00:00:00Z", "2026-11-15T00:00:00Z")).toBe(
      1,
    );
  });
});

describe("renewalLine", () => {
  const base = {
    plan: "team",
    pending_plan: null,
    cancel_at_period_end: false,
    period_ends_at: "2027-09-30T12:00:00Z",
    trial_ends_at: null,
    plans: PLANS,
  };
  it("says renews, moves, or cancels -- cancel wins", () => {
    expect(renewalLine(base)).toMatch(/^Renews /);
    expect(renewalLine({ ...base, pending_plan: "starter" })).toMatch(
      /^Moves to Starter on /,
    );
    expect(
      renewalLine({
        ...base,
        pending_plan: "starter",
        cancel_at_period_end: true,
      }),
    ).toMatch(/^Cancels /);
  });
  it("describes a trial and an ended subscription", () => {
    expect(renewalLine({ ...base, plan: "trial", period_ends_at: null })).toBe(
      "Trial. No period, nothing invoiced.",
    );
    const trial = {
      ...base,
      plan: "trial",
      period_ends_at: null,
      trial_ends_at: "2026-11-01T00:00:00Z",
    };
    expect(renewalLine(trial, new Date("2026-10-13T00:00:00Z"))).toBe(
      "Trial ends 1 Nov 2026.",
    );
    // Past the date the console is read-only; the line says so in the past.
    expect(renewalLine(trial, new Date("2026-11-02T00:00:00Z"))).toBe(
      "Trial ended 1 Nov 2026.",
    );
    expect(renewalLine({ ...base, plan: "cancelled" })).toBe(
      "Subscription ended.",
    );
  });
});

describe("invoiceBillingAllowed", () => {
  it("is yearly Team or Enterprise", () => {
    expect(invoiceBillingAllowed("team", "yearly")).toBe(true);
    expect(invoiceBillingAllowed("team", "monthly")).toBe(false);
    expect(invoiceBillingAllowed("enterprise", "monthly")).toBe(true);
    expect(invoiceBillingAllowed("starter", "yearly")).toBe(false);
  });
});

// The tile said "400 d, shipped default" on Starter, which keeps 30.
describe("retentionTile", () => {
  it("shows what is actually kept, and why", () => {
    expect(retentionTile(400, true, 0)).toEqual({
      value: "400 d",
      note: "default",
    });
    expect(retentionTile(730, false, 0)).toEqual({
      value: "2 yr",
      note: "your setting",
    });
    expect(retentionTile(400, true, 30, "Starter")).toEqual({
      value: "30 d",
      note: "Starter keeps 30 days",
    });
    expect(retentionTile(14, false, 30, "Starter")).toEqual({
      value: "14 d",
      note: "your setting",
    });
  });
});

describe("currentPlanTitle", () => {
  it("names a trial by the plan it is a trial of", () => {
    expect(currentPlanTitle("trial", "team", PLANS)).toBe("Team trial");
    expect(currentPlanTitle("trial", null, PLANS)).toBe("Trial");
    expect(currentPlanTitle("starter", null, PLANS)).toBe("Starter");
  });
});

describe("providerCopy", () => {
  it("names the manual provider, the one that collects nothing", () => {
    const c = providerCopy("manual");
    expect(c.name).toBe("Manual");
    expect(c.note).toMatch(/No payment provider is connected/i);
  });
  it("names the dry-run as the simulated gateway", () => {
    const c = providerCopy("dry-run");
    expect(c.name).toBe("Dry-run");
    expect(c.note).toMatch(/simulated gateway/i);
  });
  it("shows a named gateway by its own name", () => {
    expect(providerCopy("stripe").name).toBe("stripe");
  });
});

describe("dunningTone", () => {
  it("is quiet in good standing and red when service has stopped", () => {
    expect(dunningTone("current")).toBe("good");
    expect(dunningTone("past_due")).toBe("warning");
    expect(dunningTone("grace")).toBe("warning");
    expect(dunningTone("service_stopped")).toBe("critical");
  });
});

describe("dunningDetail", () => {
  const base: BillingLedgerPage["dunning"] = {
    state: "current",
    recorded_state: "current",
    payment_failed_at: null,
    recorded_at: null,
  };
  it("says current standing when nothing has failed", () => {
    expect(dunningDetail(base)).toBe("the charge is in or nothing has failed");
  });
  it("states when the clock started and when service stops", () => {
    const d: BillingLedgerPage["dunning"] = {
      state: "past_due",
      recorded_state: "past_due",
      payment_failed_at: "2026-10-01T00:00:00Z",
      recorded_at: "2026-10-01T00:00:00Z",
      service_stops_at: "2026-10-31T00:00:00Z",
    };
    expect(dunningDetail(d)).toBe(
      "since 1 Oct 2026 · service stops 31 Oct 2026 unless the charge recovers",
    );
  });
  it("mentions a lagging recorded state beside the live one", () => {
    const d: BillingLedgerPage["dunning"] = {
      state: "service_stopped",
      recorded_state: "past_due",
      payment_failed_at: "2026-09-01T00:00:00Z",
      recorded_at: "2026-09-01T00:00:00Z",
      service_stops_at: "2026-10-01T00:00:00Z",
    };
    expect(dunningDetail(d)).toMatch(/recorded Past due on 1 Sep 2026/);
  });
});

describe("gstinProblem", () => {
  it("accepts an empty value and well-formed GSTINs, any case", () => {
    expect(gstinProblem("")).toBeUndefined();
    expect(gstinProblem("27AAPFU0939F1ZV")).toBeUndefined();
    expect(gstinProblem(" 29aagcb7383j1z4 ")).toBeUndefined();
  });
  it("refuses a bad shape and a wrong check character", () => {
    expect(gstinProblem("QA-TEST")).toMatch(/15 letters and digits/);
    expect(gstinProblem("27AAPFU0939F1ZW")).toMatch(/last character/);
  });
});
