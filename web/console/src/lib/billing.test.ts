import { describe, expect, it } from "vitest";
import type { BillingLedgerPage, BillingPlan } from "./api";
import {
  classifyChange,
  currentPlanTitle,
  ctaLabel,
  dunningDetail,
  dunningTone,
  formatINR,
  groupIndian,
  invoiceBillingAllowed,
  isNearCap,
  periodLabel,
  periodMonths,
  perSeatPaise,
  planChangeConfirm,
  providerCopy,
  renewalLine,
  retentionTile,
  seatsLeft,
  shortDate,
  usedPercent,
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

describe("classifyChange", () => {
  const plan = (key: string) => PLANS.find((p) => p.key === key)!;
  it("ranks plans by catalogue order", () => {
    expect(classifyChange("trial", plan("starter"), PLANS)).toBe("upgrade");
    expect(classifyChange("starter", plan("team"), PLANS)).toBe("upgrade");
    expect(classifyChange("team", plan("starter"), PLANS)).toBe("downgrade");
    expect(classifyChange("team", plan("team"), PLANS)).toBe("current");
    expect(classifyChange("cancelled", plan("team"), PLANS)).toBe("upgrade");
  });
  it("sends Enterprise to sales from anywhere but itself", () => {
    expect(classifyChange("team", plan("enterprise"), PLANS)).toBe("contact");
    expect(classifyChange("enterprise", plan("enterprise"), PLANS)).toBe(
      "current",
    );
    expect(classifyChange("enterprise", plan("team"), PLANS)).toBe("downgrade");
  });
  it("labels each kind the way the board does", () => {
    expect(ctaLabel("current")).toBe("Current plan");
    expect(ctaLabel("upgrade")).toBe("Upgrade now");
    expect(ctaLabel("downgrade")).toBe("Downgrade at period end");
    expect(ctaLabel("contact")).toBe("Talk to sales");
  });
});

describe("perSeatPaise", () => {
  it("picks the cycle's price and zero for a custom plan", () => {
    const team = PLANS.find((p) => p.key === "team")!;
    const enterprise = PLANS.find((p) => p.key === "enterprise")!;
    expect(perSeatPaise(team, "monthly")).toBe(11000);
    expect(perSeatPaise(team, "yearly")).toBe(9200);
    expect(perSeatPaise(enterprise, "yearly")).toBe(0);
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

// One click on "Upgrade now" used to end the trial, start a paid year and
// issue a ₹15,000 invoice. The confirmation states what the server will do
// with the request -- the same seat cap, period and amount -- before it does.
describe("planChangeConfirm", () => {
  const [starter, team, enterprise] = PLANS as [
    BillingPlan,
    BillingPlan,
    BillingPlan,
  ];
  const now = new Date("2026-10-13T08:00:00Z");
  const trial = {
    plan: "trial",
    cycle: "yearly" as const,
    seats: { used: 0, limit: 25, left: 25, near_cap: false },
    period_ends_at: null,
    trial_ends_at: "2026-10-27T08:00:00Z",
    plans: PLANS,
  };

  it("states the invoice and the trial days given up when a trial converts", () => {
    const c = planChangeConfirm(trial, starter, "yearly", now);
    expect(c?.title).toBe("Start Starter, billed yearly, today?");
    expect(c?.lines).toContain(
      "An invoice is issued now: 25 seats × ₹50 / month × 12 months = ₹15,000, plus GST.",
    );
    expect(c?.lines).toContain(
      "The trial ends today rather than on 27 Oct 2026.",
    );
    expect(c?.confirmLabel).toBe("Start Starter for ₹15,000");
  });

  it("says one month on a monthly cycle", () => {
    const c = planChangeConfirm(trial, team, "monthly", now);
    expect(c?.lines).toContain(
      "An invoice is issued now: 25 seats × ₹110 / month × 1 month = ₹2,750, plus GST.",
    );
  });

  it("caps seats at the plan's ceiling, as the server does", () => {
    const big = { ...trial, seats: { ...trial.seats, limit: 80 } };
    const c = planChangeConfirm(big, starter, "monthly", now);
    expect(c?.lines).toContain(
      "An invoice is issued now: 50 seats × ₹60 / month × 1 month = ₹3,000, plus GST.",
    );
    expect(c?.lines).toContain("Seats go from 80 to 50, Starter's ceiling.");
  });

  it("warns that a paid period is not credited on an upgrade", () => {
    const paid = {
      ...trial,
      plan: "starter",
      period_ends_at: "2027-10-13T08:00:00Z",
      trial_ends_at: null,
    };
    const c = planChangeConfirm(paid, team, "yearly", now);
    expect(c?.lines).toContain(
      "The current period, paid to 13 Oct 2027, is not credited against it.",
    );
    expect(c?.lines.join(" ")).not.toMatch(/trial/i);
  });

  it("schedules a downgrade without an invoice", () => {
    const paid = {
      ...trial,
      plan: "team",
      period_ends_at: "2027-10-13T08:00:00Z",
      trial_ends_at: null,
    };
    const c = planChangeConfirm(paid, starter, "yearly", now);
    expect(c?.title).toBe("Move to Starter on 13 Oct 2027?");
    expect(c?.lines.join(" ")).not.toMatch(/invoice is issued now/);
    expect(c?.confirmLabel).toBe("Schedule the move");
  });

  it("asks nothing for Enterprise, which only contacts sales", () => {
    expect(planChangeConfirm(trial, enterprise, "yearly", now)).toBeNull();
  });
});

// A move to a plan that includes less says what stops and what is deleted,
// in the same confirmation that states the price.
describe("planChangeConfirm on a smaller plan", () => {
  const [starter] = PLANS as [BillingPlan, BillingPlan, BillingPlan];
  const now = new Date("2026-10-13T08:00:00Z");
  const base = {
    cycle: "yearly" as const,
    seats: { used: 0, limit: 25, left: 25, near_cap: false },
    plans: PLANS,
  };

  it("names what a scheduled downgrade stops and when events go", () => {
    const c = planChangeConfirm(
      {
        ...base,
        plan: "team",
        period_ends_at: "2027-10-13T08:00:00Z",
        trial_ends_at: null,
      },
      starter,
      "yearly",
      now,
    );
    expect(c?.lines).toContain(
      "From 13 Oct 2027 these stop: AI-prompt rules, EDM datasets, SIEM export, ticketing and SSO setup. What is set up is kept, paused, not deleted.",
    );
    expect(c?.lines).toContain(
      "From 13 Oct 2027 events and evidence older than 30 days are deleted. Incidents are kept.",
    );
  });

  it("says it happens today when a trial of Team converts to Starter", () => {
    const c = planChangeConfirm(
      {
        ...base,
        plan: "trial",
        trial_of: "team",
        period_ends_at: null,
        trial_ends_at: "2026-10-27T08:00:00Z",
      },
      starter,
      "yearly",
      now,
    );
    expect(c?.lines).toContain(
      "From today these stop: AI-prompt rules, EDM datasets, SIEM export, ticketing and SSO setup. What is set up is kept, paused, not deleted.",
    );
    expect(c?.lines).toContain(
      "From today events and evidence older than 30 days are deleted. Incidents are kept.",
    );
  });

  it("says nothing of the kind on an upgrade", () => {
    const c = planChangeConfirm(
      {
        ...base,
        plan: "trial",
        trial_of: "starter",
        period_ends_at: null,
        trial_ends_at: "2026-10-27T08:00:00Z",
      },
      starter,
      "yearly",
      now,
    );
    expect(c?.lines.join(" ")).not.toMatch(/stop|deleted/);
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
