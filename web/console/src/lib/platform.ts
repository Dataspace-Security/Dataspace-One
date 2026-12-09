/**
 * The platform operator console's own logic: types for the /api/v1/platform
 * wire shapes, the money round trip (rupees typed, paise stored), and the
 * wording of the operator's audit log. Pure, so each is tested without a page.
 *
 * Money is the part that must not be approximate. The server stores paise as
 * integers; an operator types rupees. `parseRupees` is strict -- two decimals
 * at most, no exponent, no negative -- so "90.5" is 9050 paise and "9e3" is an
 * error rather than a price.
 */

import { formatINR } from "./billing";
import { humanize } from "./format";

/** The server's ceiling on a negotiated price, in paise (billing.MaxCustomPaise). */
export const MAX_CUSTOM_PAISE = 100_000_00;

export interface PerDevicePrice {
  monthly_paise: number;
  yearly_paise: number;
}

export interface CustomPrices {
  per_device: PerDevicePrice | null;
  /** "product/feature" -> paise per endpoint per month. */
  features: Record<string, number>;
  note: string;
}

export interface PlatformTenant {
  id: string;
  slug: string;
  name: string;
  edition: string;
  region: string;
  created_at: string;
  plan: string;
  cycle: string;
  seat_limit: number;
  trial_ends_at: string | null;
  period_ends_at: string | null;
  suspended: boolean;
  suspended_at: string | null;
  suspended_reason: string;
  dunning_state: string;
  data_residency: string;
  users: number;
  devices: number;
  negotiated: boolean;
  custom_prices: CustomPrices | null;
}

export interface ProductEntitlement {
  allowed_features: string[];
  seats: number;
  paid_features: string[];
}

export interface PlatformPlan {
  key: string;
  name: string;
  monthly_paise: number;
  yearly_paise: number;
  custom: boolean;
}

export interface PlatformTenantDetail extends PlatformTenant {
  entitlements: Record<string, ProductEntitlement>;
  /** On a trial that has not ended: every paid feature is on, stored or not. */
  trial_live: boolean;
  plans: PlatformPlan[];
}

export interface FeaturePrice {
  product: string;
  feature: string;
  price_paise: number;
  is_default: boolean;
}

export interface KillSwitch {
  product: string;
  feature: string;
  reason: string;
}

export interface PlatformAuditEntry {
  id: string;
  seq: number;
  occurred_at: string;
  actor: string;
  action: string;
  target_type: string;
  target_id: string;
  target_tenant: string | null;
  detail: Record<string, unknown> | null;
}

export interface PlatformCost {
  mrr_paise: number;
  unpriced_tenants: number;
  invoices: { status: string; count: number; amount_paise: number }[];
  dunning: Record<string, number>;
}

/** Paise as the operator reads them: whole rupees, or two decimals when needed. */
export function money(paise: number): string {
  return formatINR(paise, { decimals: paise % 100 !== 0 });
}

/**
 * Rupees typed by a person to paise. Null for anything that is not a plain
 * amount: empty, negative, more than two decimals, an exponent, text, or more
 * than the server accepts.
 */
export function parseRupees(text: string): number | null {
  const t = text.trim().replace(/^₹\s*/, "").replace(/,/g, "");
  if (!/^\d+(\.\d{1,2})?$/.test(t)) return null;
  const [whole, frac = ""] = t.split(".");
  const paise = Number(whole) * 100 + Number(frac.padEnd(2, "0"));
  if (!Number.isSafeInteger(paise) || paise > MAX_CUSTOM_PAISE) return null;
  return paise;
}

/** Paise to the text an input holds: "90", "90.50". */
export function rupeesInput(paise: number): string {
  const whole = Math.trunc(paise / 100);
  const minor = paise % 100;
  return minor === 0
    ? String(whole)
    : `${whole}.${String(minor).padStart(2, "0")}`;
}

export interface PricingForm {
  monthly: string;
  yearly: string;
  /** "product/feature" -> rupees text. An empty text is "list price". */
  features: Record<string, string>;
  note: string;
}

export function pricingFormFrom(custom: CustomPrices | null): PricingForm {
  return {
    monthly: custom?.per_device
      ? rupeesInput(custom.per_device.monthly_paise)
      : "",
    yearly: custom?.per_device
      ? rupeesInput(custom.per_device.yearly_paise)
      : "",
    features: Object.fromEntries(
      Object.entries(custom?.features ?? {}).map(([k, v]) => [
        k,
        rupeesInput(v),
      ]),
    ),
    note: custom?.note ?? "",
  };
}

export type PricingBody = {
  per_device?: PerDevicePrice;
  features?: Record<string, number>;
  note?: string;
};

/**
 * The PUT body for a form, or the first thing wrong with it. A per-device
 * price needs both cycles -- one without the other would price one cycle and
 * silently leave the other at list. Empty feature rows are list price.
 */
export function buildPricing(
  form: PricingForm,
): { ok: true; body: PricingBody } | { ok: false; error: string } {
  const body: PricingBody = {};
  const hasMonthly = form.monthly.trim() !== "";
  const hasYearly = form.yearly.trim() !== "";
  if (hasMonthly || hasYearly) {
    if (!hasMonthly || !hasYearly) {
      return {
        ok: false,
        error: "Set both the monthly and the yearly per-device price.",
      };
    }
    const monthly = parseRupees(form.monthly);
    const yearly = parseRupees(form.yearly);
    if (monthly === null || yearly === null) {
      return {
        ok: false,
        error:
          "Per-device prices are rupees, up to two decimals, at most ₹1,00,000.",
      };
    }
    body.per_device = { monthly_paise: monthly, yearly_paise: yearly };
  }
  const features: Record<string, number> = {};
  for (const [key, text] of Object.entries(form.features)) {
    if (text.trim() === "") continue;
    const paise = parseRupees(text);
    if (paise === null) {
      return {
        ok: false,
        error: `${featureLabel(key)}: a price is rupees, up to two decimals, at most ₹1,00,000.`,
      };
    }
    features[key] = paise;
  }
  if (Object.keys(features).length > 0) body.features = features;
  const note = form.note.trim();
  if (note) body.note = note;
  if (note.length > 500) {
    return { ok: false, error: "The note can be at most 500 characters." };
  }
  return { ok: true, body };
}

const ACRONYMS = new Set(["ai", "os", "sso", "siem", "edm", "dlp"]);

/** "ai_prompt" as "AI prompt", "multi_os" as "Multi OS". */
function featureWords(id: string): string {
  const words = id.replace(/[_-]+/g, " ").trim().split(/\s+/);
  return words
    .map((w, i) =>
      ACRONYMS.has(w.toLowerCase())
        ? w.toUpperCase()
        : i === 0
          ? w.charAt(0).toUpperCase() + w.slice(1)
          : w,
    )
    .join(" ");
}

/** "dlp/siem" as "DLP · SIEM"; "dlp/ai_prompt" as "DLP · AI prompt". */
export function featureLabel(key: string): string {
  const [product, feature] = key.split("/");
  if (!feature) return humanize(key);
  const p = product === "dlp" ? "DLP" : humanize(product ?? "");
  const f = feature.length <= 4 ? feature.toUpperCase() : featureWords(feature);
  return `${p} · ${f}`;
}

export interface TenantStatus {
  label: string;
  tone: "good" | "warn" | "bad" | "neutral";
}

/** What a workspace's row says it is doing, in order of how much it matters. */
export function tenantStatus(
  t: Pick<
    PlatformTenant,
    "suspended" | "plan" | "dunning_state" | "trial_ends_at"
  >,
  now: Date = new Date(),
): TenantStatus {
  if (t.suspended) return { label: "Suspended", tone: "bad" };
  if (t.plan === "cancelled") return { label: "Cancelled", tone: "neutral" };
  if (t.dunning_state && t.dunning_state !== "current") {
    return { label: `Payment: ${humanize(t.dunning_state)}`, tone: "warn" };
  }
  if (t.plan === "trial") {
    const ends = t.trial_ends_at ? new Date(t.trial_ends_at) : null;
    if (ends && ends.getTime() < now.getTime()) {
      return { label: "Trial ended", tone: "warn" };
    }
    return { label: "Trial", tone: "neutral" };
  }
  return { label: "Active", tone: "good" };
}

/**
 * What a workspace is charged per device per month on its cycle: the
 * negotiated price when there is one, else the plan's list price. Null for a
 * plan with neither (Enterprise without a negotiated price, trial, cancelled).
 */
export function effectivePerDevice(
  t: Pick<PlatformTenant, "plan" | "cycle" | "custom_prices">,
  plans: readonly PlatformPlan[],
): { paise: number; negotiated: boolean } | null {
  const sheet = t.custom_prices?.per_device;
  const plan = plans.find((p) => p.key === t.plan);
  if (sheet && plan) {
    return {
      paise: t.cycle === "yearly" ? sheet.yearly_paise : sheet.monthly_paise,
      negotiated: true,
    };
  }
  if (!plan || plan.custom) return null;
  return {
    paise: t.cycle === "yearly" ? plan.yearly_paise : plan.monthly_paise,
    negotiated: false,
  };
}

const ACTION_LABELS: Record<string, string> = {
  "platform.operator.sign_in": "Signed in",
  "platform.operator.sign_out": "Signed out",
  "platform.tenant.create": "Created workspace",
  "platform.tenant.enter": "Entered workspace",
  "platform.plan.set": "Changed plan",
  "platform.pricing.set": "Set negotiated prices",
  "platform.pricing.clear": "Returned to list prices",
  "platform.entitlement.grant": "Granted a feature",
  "platform.entitlement.revoke": "Revoked a feature",
  "platform.entitlement.seats": "Set the seat ceiling",
  "platform.residency.set": "Set data residency",
  "platform.kill_switch.set": "Switched a feature off",
  "platform.kill_switch.clear": "Switched a feature back on",
  "platform.feature.upsert": "Set a catalogue price",
  "platform.feature.delete": "Removed a catalogue price",
  "platform.account.suspend": "Suspended workspace",
  "platform.account.unsuspend": "Reinstated workspace",
  "platform.trial.extended": "Extended trial",
  "platform.account.payment_failed": "Recorded a failed payment",
  "platform.account.payment_recovered": "Recorded a recovered payment",
};

/** An audit action as words; an unknown one is humanized rather than shown raw. */
export function auditActionLabel(action: string): string {
  return (
    ACTION_LABELS[action] ??
    humanize(action.replace(/^platform\./, "").replace(/\./g, " "))
  );
}

/** The one line of context an audit row carries: who it was done to, and why. */
export function auditContext(entry: PlatformAuditEntry): string {
  const d = entry.detail ?? {};
  const parts: string[] = [];
  const tenant = typeof d.tenant === "string" ? d.tenant : "";
  if (tenant) parts.push(tenant);
  else if (typeof d.slug === "string") parts.push(d.slug);
  // Trial extensions written before they carried the slug in detail have it
  // as their target.
  else if (entry.action === "platform.trial.extended" && entry.target_id)
    parts.push(entry.target_id);
  if (entry.action === "platform.plan.set") {
    parts.push(
      `${d.from_plan ?? "?"} → ${d.plan ?? "?"}, ${d.seat_limit} seats`,
    );
  } else if (
    entry.action.startsWith("platform.entitlement.") &&
    typeof d.feature === "string"
  ) {
    parts.push(featureLabel(`${d.product}/${d.feature}`));
  } else if (entry.action.startsWith("platform.kill_switch.")) {
    parts.push(featureLabel(`${d.product}/${d.feature}`));
  } else if (entry.action === "platform.residency.set") {
    parts.push(d.region ? String(d.region) : "pin cleared");
  }
  if (typeof d.reason === "string" && d.reason) parts.push(`“${d.reason}”`);
  return parts.join(" · ");
}

/**
 * Whether a paid feature is on for a workspace: on a live trial every one is,
 * whatever has been granted (the server resolves it the same way), otherwise
 * only what the workspace has been granted.
 */
export function featureOn(
  t: Pick<PlatformTenantDetail, "trial_live" | "entitlements">,
  product: string,
  feature: string,
): boolean {
  return (
    t.trial_live ||
    (t.entitlements[product]?.allowed_features.includes(feature) ?? false)
  );
}
