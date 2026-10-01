/**
 * The Billing page's rules, as plain functions.
 *
 * Money arrives from the server in paise and leaves this module as rupees
 * with Indian grouping (Rs 13,80,000, not 1,380,000). The near-cap rule and
 * the upgrade-or-downgrade decision are copied from
 * internal/server/billing/plans.go, so a card's button says the same thing
 * the server will do with the request. Kept out of the component so each
 * rule has a test that does not render.
 */
import type { BillingPlan, BillingSummary } from "./api";

/** The CSV export, a plain link rather than a fetch: the session cookie
 *  goes with it and the browser handles the download. */
export const BILLING_INVOICES_CSV = "/api/v1/billing/invoices.csv";

/** Seats the one-click button adds; matches billing.SeatStep. */
export const SEAT_STEP = 50;

/** Within this many seats of the limit, the page warns; matches
 *  billing.NearCapSeats. */
export const NEAR_CAP_SEATS = 10;

/**
 * Indian digit grouping: the last three digits, then pairs. 1380000 is
 * "13,80,000". Written by hand rather than through Intl so a test runs the
 * same on a Node without full ICU as it does in a browser.
 */
export function groupIndian(n: number): string {
  const whole = Math.trunc(Math.abs(n)).toString();
  if (whole.length <= 3) return (n < 0 ? "-" : "") + whole;
  const last3 = whole.slice(-3);
  let rest = whole.slice(0, -3);
  const pairs: string[] = [];
  while (rest.length > 2) {
    pairs.unshift(rest.slice(-2));
    rest = rest.slice(0, -2);
  }
  pairs.unshift(rest);
  return (n < 0 ? "-" : "") + pairs.join(",") + "," + last3;
}

/**
 * Paise to a rupee string. Whole rupees by default -- every list price is
 * one -- and with two decimals when asked, for an invoice total.
 */
export function formatINR(
  paise: number,
  opts: { decimals?: boolean } = {},
): string {
  const rupees = Math.trunc(paise / 100);
  const minor = Math.abs(paise % 100);
  const base = "₹" + groupIndian(rupees);
  if (!opts.decimals) return base;
  return base + "." + minor.toString().padStart(2, "0");
}

export function seatsLeft(limit: number, used: number): number {
  return used >= limit ? 0 : limit - used;
}

export function isNearCap(limit: number, used: number): boolean {
  return seatsLeft(limit, used) <= NEAR_CAP_SEATS;
}

/** Whole-percent usage, capped at 100 and safe on a zero limit. */
export function usedPercent(used: number, limit: number): number {
  if (limit <= 0) return 0;
  return Math.min(100, Math.round((100 * used) / limit));
}

/** Where a plan sits in the catalogue; trial, cancelled and anything
 *  unknown rank below every priced plan. */
export function planRank(
  plan: string,
  plans: readonly { key: string }[],
): number {
  const i = plans.findIndex((p) => p.key === plan);
  return i < 0 ? 0 : i + 1;
}

export type ChangeKind = "current" | "upgrade" | "downgrade" | "contact";

/**
 * What picking `target` from `current` means, and so what its button says.
 * Enterprise is "contact" from anywhere but itself: it has no list price.
 */
export function classifyChange(
  current: string,
  target: BillingPlan,
  plans: readonly BillingPlan[],
): ChangeKind {
  if (target.key === current) return "current";
  if (target.custom) return "contact";
  return planRank(target.key, plans) > planRank(current, plans)
    ? "upgrade"
    : "downgrade";
}

export function ctaLabel(kind: ChangeKind): string {
  switch (kind) {
    case "current":
      return "Current plan";
    case "upgrade":
      return "Upgrade now";
    case "downgrade":
      return "Downgrade at period end";
    case "contact":
      return "Talk to sales";
  }
}

/** The per-seat monthly price of a plan on a cycle, in paise; 0 when the
 *  plan has none. */
export function perSeatPaise(
  plan: BillingPlan,
  cycle: "monthly" | "yearly",
): number {
  if (plan.custom) return 0;
  return cycle === "yearly" ? plan.yearly_paise : plan.monthly_paise;
}

const MONTHS = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
];

/** "30 Sep 2027". Hand-formatted for the same reason groupIndian is. */
export function shortDate(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
}

/** "Oct 2026 · yearly", the invoice table's period column. */
export function periodLabel(
  periodStart: string,
  cycleOrStatus: string,
): string {
  const d = new Date(periodStart);
  if (Number.isNaN(d.getTime())) return cycleOrStatus;
  return `${MONTHS[d.getMonth()]} ${d.getFullYear()} · ${cycleOrStatus}`;
}

/** Months a period spans, rounded; tells the invoice table "yearly" from
 *  "monthly" without the server having to say. */
export function periodMonths(periodStart: string, periodEnd: string): number {
  const a = new Date(periodStart);
  const b = new Date(periodEnd);
  if (Number.isNaN(a.getTime()) || Number.isNaN(b.getTime())) return 0;
  return Math.max(
    1,
    Math.round((b.getTime() - a.getTime()) / (30.4375 * 24 * 3600 * 1000)),
  );
}

export function planName(key: string, plans: readonly BillingPlan[]): string {
  if (key === "trial") return "Trial";
  if (key === "cancelled") return "Cancelled";
  return plans.find((p) => p.key === key)?.name ?? key;
}

/**
 * The line under the plan name: what happens next and when. Order matters
 * -- a cancellation is the later, more final decision, so it is the one
 * shown even if a downgrade was scheduled first.
 */
export function renewalLine(
  b: Pick<
    BillingSummary,
    | "plan"
    | "pending_plan"
    | "cancel_at_period_end"
    | "period_ends_at"
    | "trial_ends_at"
    | "plans"
  >,
): string {
  if (b.plan === "cancelled") return "Subscription ended.";
  if (b.plan === "trial") {
    return b.trial_ends_at
      ? `Trial ends ${shortDate(b.trial_ends_at)}.`
      : "Trial. No period, nothing invoiced.";
  }
  if (!b.period_ends_at) return "";
  const when = shortDate(b.period_ends_at);
  if (b.cancel_at_period_end) return `Cancels ${when}.`;
  if (b.pending_plan && b.pending_plan !== b.plan) {
    return `Moves to ${planName(b.pending_plan, b.plans)} on ${when}.`;
  }
  return `Renews ${when}`;
}

/** Invoice billing (NEFT, net 30) is offered on yearly Team and on
 *  Enterprise; the server enforces the same rule. */
export function invoiceBillingAllowed(plan: string, cycle: string): boolean {
  return (plan === "team" && cycle === "yearly") || plan === "enterprise";
}

/** The region tile: a name people recognise, with the identifier beneath. */
export function regionLabel(region: string): { name: string; note: string } {
  const names: Record<string, string> = {
    "ap-south-1": "India",
    "ap-south-2": "India",
  };
  return { name: names[region] ?? region, note: `${region} · fixed` };
}
