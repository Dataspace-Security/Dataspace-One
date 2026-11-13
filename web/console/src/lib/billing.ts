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
import type {
  BillingLedgerPage,
  BillingPlan,
  BillingSummary,
  PlanFeature,
} from "./api";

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

/** How a confirmation names what stops; the server's names live in
 *  billing.FeatureNames, these read better mid-sentence. */
const LOST_FEATURE: Record<PlanFeature, string> = {
  ai_prompt: "AI-prompt rules",
  edm: "EDM datasets",
  siem: "SIEM export",
  ticketing: "ticketing",
  sso: "SSO setup",
};

function listJoin(items: string[]): string {
  if (items.length <= 1) return items.join("");
  return `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

/**
 * What moving from the plan a workspace has now (a trial counts as the plan
 * it is a trial of) to `target` takes away, as confirmation lines starting
 * with `when` ("From today", "From 13 Oct 2027"). Empty for an upgrade.
 */
function lossLines(
  b: Pick<BillingSummary, "plan" | "trial_of" | "plans">,
  target: BillingPlan,
  when: string,
): string[] {
  const currentKey = b.plan === "trial" ? (b.trial_of ?? "team") : b.plan;
  const current = b.plans.find((p) => p.key === currentKey);
  if (!current) return [];
  const lines: string[] = [];
  const lost = current.includes.filter((f) => !target.includes.includes(f));
  if (lost.length > 0) {
    lines.push(
      `${when} these stop: ${listJoin(lost.map((f) => LOST_FEATURE[f]))}. What is set up is kept, paused, not deleted.`,
    );
  }
  const cap = target.retention_cap_days;
  if (
    cap > 0 &&
    (current.retention_cap_days === 0 || current.retention_cap_days > cap)
  ) {
    lines.push(
      `${when} events and evidence older than ${cap} days are deleted. Incidents are kept.`,
    );
  }
  return lines;
}

export interface PlanChangeConfirm {
  title: string;
  lines: string[];
  confirmLabel: string;
}

/**
 * What the owner is told before a plan change is sent, or null where there
 * is nothing to confirm (Enterprise only records interest; a request the
 * server will refuse gets its refusal instead). Mirrors handleChangePlan in
 * internal/server/api/billing.go: a trial converts now; a downgrade with a
 * paid period waits for its end; anything else starts a new period today,
 * invoiced in full for the current seats capped at the plan's ceiling, with
 * no credit for the period it replaces.
 */
export function planChangeConfirm(
  b: Pick<
    BillingSummary,
    | "plan"
    | "cycle"
    | "seats"
    | "period_ends_at"
    | "trial_ends_at"
    | "plans"
    | "trial_of"
  >,
  target: BillingPlan,
  cycle: "monthly" | "yearly",
  now: Date = new Date(),
): PlanChangeConfirm | null {
  const kind = classifyChange(b.plan, target, b.plans);
  if (kind === "contact") return null;
  const converting = b.plan === "trial";
  if (!converting && kind === "current") {
    if (cycle === b.cycle) return null;
    if (cycle === "monthly" && b.period_ends_at) return null;
  }
  if (!converting && kind === "downgrade" && b.period_ends_at) {
    const when = shortDate(b.period_ends_at);
    return {
      title: `Move to ${target.name} on ${when}?`,
      lines: [
        `Nothing changes until ${when}. The next invoice is at ${target.name} prices.`,
        ...lossLines(b, target, `From ${when}`),
      ],
      confirmLabel: "Schedule the move",
    };
  }

  const seats =
    target.max_devices > 0
      ? Math.min(b.seats.limit, target.max_devices)
      : b.seats.limit;
  const per = perSeatPaise(target, cycle);
  const months = cycle === "yearly" ? 12 : 1;
  const amount = formatINR(per * seats * months);
  const lines = [
    `An invoice is issued now: ${seats} seats × ${formatINR(per)} / month × ${months} ${months === 1 ? "month" : "months"} = ${amount}, plus GST.`,
  ];
  if (seats < b.seats.limit) {
    lines.push(
      `Seats go from ${b.seats.limit} to ${seats}, ${target.name}'s ceiling.`,
    );
  }
  if (
    converting &&
    b.trial_ends_at &&
    new Date(b.trial_ends_at).getTime() > now.getTime()
  ) {
    lines.push(
      `The trial ends today rather than on ${shortDate(b.trial_ends_at)}.`,
    );
  }
  if (!converting && b.period_ends_at) {
    lines.push(
      `The current period, paid to ${shortDate(b.period_ends_at)}, is not credited against it.`,
    );
  }
  lines.push(...lossLines(b, target, "From today"));
  return {
    title: `Start ${target.name}, billed ${cycle}, today?`,
    lines,
    confirmLabel: `Start ${target.name} for ${amount}`,
  };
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
