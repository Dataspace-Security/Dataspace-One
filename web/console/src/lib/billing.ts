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
import type { BillingLedgerPage, BillingPlan, BillingSummary } from "./api";

/** The CSV export, a plain link rather than a fetch: the session cookie
 *  goes with it and the browser handles the download. */
export const BILLING_INVOICES_CSV = "/api/v1/billing/invoices.csv";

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
  now: Date = new Date(),
): string {
  if (b.plan === "cancelled") return "Subscription ended.";
  if (b.plan === "trial") {
    if (!b.trial_ends_at) return "Trial. No period, nothing invoiced.";
    const ended = new Date(b.trial_ends_at).getTime() <= now.getTime();
    return `Trial ${ended ? "ended" : "ends"} ${shortDate(b.trial_ends_at)}.`;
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

/** The current-plan heading: "Team trial" rather than "Trial · of Team". */
export function currentPlanTitle(
  plan: string,
  trialOf: string | null | undefined,
  plans: readonly BillingPlan[],
): string {
  if (plan === "trial" && trialOf) return `${planName(trialOf, plans)} trial`;
  return planName(plan, plans);
}

/**
 * The retention tile: the days of events actually kept -- the configured
 * window shortened to the plan's cap, as the sweeper applies it -- and why.
 */
export function retentionTile(
  eventDays: number,
  isDefault: boolean,
  capDays: number,
  planLabel = "This plan",
): { value: string; note: string } {
  const capped = capDays > 0 && eventDays > capDays;
  const days = capped ? capDays : eventDays;
  return {
    value: days % 365 === 0 ? `${days / 365} yr` : `${days} d`,
    note: capped
      ? `${planLabel} keeps ${capDays} days`
      : isDefault
        ? "default"
        : "your setting",
  };
}

/**
 * What "who collects" means for the provider the ledger page carries:
 * "manual" collects nothing (finance settles open invoices against their
 * number), "dry-run" is the simulated gateway that runs the real charge
 * and webhook path without a bank, and a named gateway collects.
 */
export function providerCopy(provider: string): { name: string; note: string } {
  switch (provider) {
    case "manual":
      return {
        name: "Manual",
        note: "No payment provider is connected. Invoices stay open and finance settles them against their number.",
      };
    case "dry-run":
      return {
        name: "Dry-run",
        note: "A simulated gateway: the charge, refund and webhook path a real one takes, without a bank.",
      };
    default:
      return {
        name: provider,
        note: "The gateway behind this workspace's charges.",
      };
  }
}

/** The dunning states the page shows, in the board's words. */
export const DUNNING_STATE_LABELS: Record<
  BillingLedgerPage["dunning"]["state"],
  string
> = {
  current: "Current",
  past_due: "Past due",
  grace: "Grace period",
  service_stopped: "Service stopped",
};

/** Badge tone per dunning state: good standing is quiet, the clock running
 *  is amber, stopped is red. */
export function dunningTone(
  state: BillingLedgerPage["dunning"]["state"],
): "good" | "warning" | "critical" {
  switch (state) {
    case "current":
      return "good";
    case "past_due":
    case "grace":
      return "warning";
    case "service_stopped":
      return "critical";
  }
}

/**
 * The line under the badge: when the clock started, when service stops, and
 * where the recorded state the last provider event wrote sits, when it has
 * not caught up with the machine's live answer yet.
 */
export function dunningDetail(dunning: BillingLedgerPage["dunning"]): string {
  if (dunning.state === "current") {
    return "the charge is in or nothing has failed";
  }
  const parts: string[] = [];
  if (dunning.payment_failed_at) {
    parts.push(`since ${shortDate(dunning.payment_failed_at)}`);
  }
  if (dunning.service_stops_at) {
    parts.push(
      `service stops ${shortDate(dunning.service_stops_at)} unless the charge recovers`,
    );
  }
  // The record a webhook last wrote may lag the machine's live answer while
  // an event is in flight; a mismatch is the reason both are shown.
  if (dunning.recorded_state && dunning.recorded_state !== dunning.state) {
    parts.push(
      `recorded ${DUNNING_STATE_LABELS[dunning.recorded_state as keyof typeof DUNNING_STATE_LABELS] ?? dunning.recorded_state} on ${shortDate(dunning.recorded_at) || "an unknown time"}`,
    );
  }
  return parts.join(" · ");
}

const GSTIN_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";

/**
 * Why a GSTIN would be refused, or undefined when it is fine (or empty).
 * Mirrors the server's check (billing.NormalizeGSTIN): 15 letters and
 * digits, a two-digit state code first, and the mod-36 check character
 * last. Only the shape is checked, never registration.
 */
export function gstinProblem(raw: string): string | undefined {
  const g = raw.trim().toUpperCase();
  if (!g) return undefined;
  if (!/^[0-9]{2}[0-9A-Z]{13}$/.test(g)) {
    return "GSTIN must be 15 letters and digits, starting with the two-digit state code.";
  }
  let sum = 0;
  for (let i = 0; i < 14; i++) {
    const p = GSTIN_ALPHABET.indexOf(g[i]!) * ((i % 2) + 1);
    sum += Math.floor(p / 36) + (p % 36);
  }
  if (GSTIN_ALPHABET[(36 - (sum % 36)) % 36] !== g[14]) {
    return "GSTIN's last character doesn't match the rest; check it for a typo.";
  }
  return undefined;
}
