import { describe, expect, it } from "vitest";
import {
  auditActionLabel,
  auditContext,
  buildPricing,
  effectivePerDevice,
  featureLabel,
  money,
  parseRupees,
  pricingFormFrom,
  rupeesInput,
  tenantStatus,
  type PlatformAuditEntry,
  type PlatformPlan,
  featureOn,
} from "./platform";

const plans: PlatformPlan[] = [
  {
    key: "starter",
    name: "Starter",
    monthly_paise: 6000,
    yearly_paise: 5000,
    custom: false,
  },
  {
    key: "team",
    name: "Team",
    monthly_paise: 11000,
    yearly_paise: 9200,
    custom: false,
  },
  {
    key: "enterprise",
    name: "Enterprise",
    monthly_paise: 0,
    yearly_paise: 0,
    custom: true,
  },
];

describe("parseRupees", () => {
  it("reads rupees into paise exactly", () => {
    expect(parseRupees("90")).toBe(9000);
    expect(parseRupees("90.5")).toBe(9050);
    expect(parseRupees("90.05")).toBe(9005);
    expect(parseRupees("₹1,100")).toBe(110000);
    expect(parseRupees(" 0 ")).toBe(0);
  });

  it("refuses anything that is not a plain amount", () => {
    for (const bad of [
      "",
      "-5",
      "9e3",
      "90.555",
      "abc",
      "1.",
      ".5",
      "1 000",
      "NaN",
    ]) {
      expect(parseRupees(bad), bad).toBeNull();
    }
  });

  it("refuses more than the server accepts", () => {
    expect(parseRupees("100000")).toBe(10_000_000);
    expect(parseRupees("100000.01")).toBeNull();
    expect(parseRupees("99999999999999999999")).toBeNull();
  });
});

describe("money", () => {
  it("shows whole rupees plainly and fractions when there are any", () => {
    expect(money(11000)).toBe("₹110");
    expect(money(9050)).toBe("₹90.50");
    expect(money(138000000)).toBe("₹13,80,000");
  });
  it("round-trips through the input text", () => {
    for (const paise of [0, 5, 100, 9050, 11000, 10_000_000]) {
      expect(parseRupees(rupeesInput(paise))).toBe(paise);
    }
  });
});

describe("buildPricing", () => {
  const empty = { monthly: "", yearly: "", features: {}, note: "" };

  it("builds the body from what was typed", () => {
    const r = buildPricing({
      monthly: "90",
      yearly: "75.50",
      features: { "dlp/siem": "12.34", "dlp/sso": "" },
      note: "  FY27 contract  ",
    });
    expect(r).toEqual({
      ok: true,
      body: {
        per_device: { monthly_paise: 9000, yearly_paise: 7550 },
        features: { "dlp/siem": 1234 },
        note: "FY27 contract",
      },
    });
  });

  it("an empty form is list prices: an empty body", () => {
    expect(buildPricing(empty)).toEqual({ ok: true, body: {} });
  });

  it("will not price one cycle and silently leave the other at list", () => {
    const r = buildPricing({ ...empty, monthly: "90" });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toMatch(/both/);
  });

  it("names the feature whose price is wrong", () => {
    const r = buildPricing({ ...empty, features: { "dlp/siem": "free" } });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toMatch(/DLP · SIEM/);
  });

  it("a stored sheet reloads into the form it came from", () => {
    const form = pricingFormFrom({
      per_device: { monthly_paise: 9000, yearly_paise: 7550 },
      features: { "dlp/siem": 1234 },
      note: "n",
    });
    expect(form).toEqual({
      monthly: "90",
      yearly: "75.50",
      features: { "dlp/siem": "12.34" },
      note: "n",
    });
    expect(pricingFormFrom(null)).toEqual(empty);
  });
});

describe("tenantStatus", () => {
  const base = {
    suspended: false,
    plan: "team",
    dunning_state: "current",
    trial_ends_at: null,
  };
  const now = new Date("2026-06-01T00:00:00Z");

  it("puts suspension before everything", () => {
    expect(
      tenantStatus({ ...base, suspended: true, dunning_state: "failed" }, now),
    ).toEqual({
      label: "Suspended",
      tone: "bad",
    });
  });
  it("says a payment problem", () => {
    expect(tenantStatus({ ...base, dunning_state: "past_due" }, now).tone).toBe(
      "warn",
    );
  });
  it("tells a running trial from an ended one", () => {
    expect(
      tenantStatus(
        { ...base, plan: "trial", trial_ends_at: "2026-07-01T00:00:00Z" },
        now,
      ).label,
    ).toBe("Trial");
    expect(
      tenantStatus(
        { ...base, plan: "trial", trial_ends_at: "2026-05-01T00:00:00Z" },
        now,
      ).label,
    ).toBe("Trial ended");
  });
  it("is active otherwise", () => {
    expect(tenantStatus(base, now)).toEqual({ label: "Active", tone: "good" });
  });
});

describe("effectivePerDevice", () => {
  it("is the list price when nothing was negotiated", () => {
    expect(
      effectivePerDevice(
        { plan: "team", cycle: "yearly", custom_prices: null },
        plans,
      ),
    ).toEqual({
      paise: 9200,
      negotiated: false,
    });
  });
  it("is the negotiated price when there is one, Enterprise included", () => {
    const cp = {
      per_device: { monthly_paise: 8000, yearly_paise: 7000 },
      features: {},
      note: "",
    };
    expect(
      effectivePerDevice(
        { plan: "team", cycle: "monthly", custom_prices: cp },
        plans,
      ),
    ).toEqual({
      paise: 8000,
      negotiated: true,
    });
    expect(
      effectivePerDevice(
        { plan: "enterprise", cycle: "yearly", custom_prices: cp },
        plans,
      ),
    ).toEqual({
      paise: 7000,
      negotiated: true,
    });
  });
  it("is nothing for a plan with no price, rather than free", () => {
    expect(
      effectivePerDevice(
        { plan: "enterprise", cycle: "monthly", custom_prices: null },
        plans,
      ),
    ).toBeNull();
    expect(
      effectivePerDevice(
        { plan: "trial", cycle: "monthly", custom_prices: null },
        plans,
      ),
    ).toBeNull();
  });
});

describe("audit wording", () => {
  const entry = (
    action: string,
    detail: Record<string, unknown>,
  ): PlatformAuditEntry => ({
    id: "1",
    seq: 1,
    occurred_at: "2026-06-01T00:00:00Z",
    actor: "ops@example.com",
    action,
    target_type: "tenant",
    target_id: "x",
    target_tenant: null,
    detail,
  });

  it("labels known acts and humanizes unknown ones", () => {
    expect(auditActionLabel("platform.pricing.set")).toBe(
      "Set negotiated prices",
    );
    expect(auditActionLabel("platform.something.new_thing")).toBe(
      "Something new thing",
    );
  });
  it("carries the workspace and the reason", () => {
    expect(
      auditContext(
        entry("platform.tenant.enter", {
          tenant: "acme",
          reason: "failed publish",
        }),
      ),
    ).toBe("acme · “failed publish”");
    expect(
      auditContext(
        entry("platform.plan.set", {
          tenant: "acme",
          from_plan: "trial",
          plan: "team",
          seat_limit: 40,
        }),
      ),
    ).toBe("acme · trial → team, 40 seats");
  });
  it("labels a feature as DLP · SIEM", () => {
    expect(featureLabel("dlp/siem")).toBe("DLP · SIEM");
    expect(featureLabel("patcher/two_phase")).toBe("Patcher · Two phase");
    expect(featureLabel("dlp/ai_prompt")).toBe("DLP · AI prompt");
    expect(featureLabel("patcher/multi_os")).toBe("Patcher · Multi OS");
  });
});

describe("featureOn", () => {
  const entitlements = {
    dlp: {
      allowed_features: ["edm"],
      seats: 0,
      paid_features: ["edm", "siem"],
    },
  };

  it("on a live trial every feature is on, granted or not", () => {
    const t = { trial_live: true, entitlements };
    expect(featureOn(t, "dlp", "siem")).toBe(true);
    expect(featureOn(t, "patcher", "multi_os")).toBe(true);
  });

  it("otherwise only what has been granted is on", () => {
    const t = { trial_live: false, entitlements };
    expect(featureOn(t, "dlp", "edm")).toBe(true);
    expect(featureOn(t, "dlp", "siem")).toBe(false);
    expect(featureOn(t, "patcher", "multi_os")).toBe(false);
  });
});

describe("auditContext after the live test", () => {
  it("names the workspace of an old trial extension and words features", () => {
    expect(
      auditContext({
        id: "1",
        seq: 1,
        occurred_at: "",
        actor: "op",
        action: "platform.trial.extended",
        target_type: "tenant",
        target_id: "acme",
        target_tenant: null,
        detail: { reason: "eval" },
      }),
    ).toBe("acme · “eval”");
    expect(
      auditContext({
        id: "2",
        seq: 2,
        occurred_at: "",
        actor: "op",
        action: "platform.entitlement.grant",
        target_type: "tenant",
        target_id: "x",
        target_tenant: null,
        detail: { tenant: "acme", product: "dlp", feature: "ai_prompt" },
      }),
    ).toBe("acme · DLP · AI prompt");
  });
});
