import {
  Fragment,
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { Link } from "react-router-dom";
import {
  Braces,
  CalendarDays,
  Check,
  CreditCard,
  Crown,
  Database,
  Download,
  FileSearch,
  Info,
  Landmark,
  LayoutGrid,
  Laptop,
  MessageSquare,
  Minus,
  ReceiptText,
} from "lucide-react";
import { motion } from "motion/react";
import { EditionsCard } from "../components/EditionsCard";
import {
  api,
  type BillingInvoice,
  type BillingInvoiceLine,
  type BillingLedgerPage,
  type BillingSummary,
  type PlanFeature,
  type RetentionResponse,
  type SessionInfo,
} from "../lib/api";
import {
  BILLING_INVOICES_CSV,
  currentPlanTitle,
  dunningDetail,
  DUNNING_STATE_LABELS,
  dunningTone,
  formatINR,
  gstinProblem,
  invoiceBillingAllowed,
  periodLabel,
  periodMonths,
  planName,
  providerCopy,
  regionLabel,
  renewalLine,
  retentionTile,
  shortDate,
  usedPercent,
} from "../lib/billing";
import { PLAN_FEATURE_NAMES } from "../lib/plan";
import { useAsync } from "../lib/useAsync";
import { p9Api, type ApiUsage } from "../lib/api-p9";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { cn } from "@/lib/utils";
import { Input } from "@/components/ui/input";
import { Button, buttonVariants } from "@/components/ui/button";
import {
  StatusChip,
  statusToneOf,
  type StatusTone,
} from "@/components/ui/status-chip";
import { ConfirmReason, Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";

/** Where "contact us" goes. Pricing is agreed with each customer. */
const CONTACT_HREF =
  "mailto:support@dataspacesecurity.com?subject=DSS%20ONE%20pricing";

/**
 * Billing & plan: what this workspace pays for, how much of it is in use,
 * and every invoice so far.
 *
 * Owners change the plan and cancel; admins add seats and keep the invoice
 * details current; auditors read. Who collects comes from the deployment's
 * payment provider -- manual by default, the dry-run gateway on a simulated
 * collection, a real one where one is wired in -- and the page says who it
 * is and whether a card can be stored on file where that answer matters.
 *
 * The layout is the Billing & usage mockup's. The next invoice is the
 * server's forecast from the plan, invoice PDFs are drawn from the ledger
 * rows and this month's API calls are the server's count (gaps-p9). Where
 * the mockup shows a figure the server does not hold (a GST split -- the
 * ledger records no tax -- evidence storage, list prices), the slot stays
 * and says so instead of showing a number, or is left out; there are no list prices by design, so every
 * plan other than the current one is a "contact us" link. The card on file
 * is only ever its last four digits and expiry, as the API returns them.
 */

type Tone = "success" | "warning" | "error";
interface Note {
  text: string;
  tone: Tone;
}

interface Loaded {
  billing: BillingSummary;
  invoices: BillingInvoice[];
  retention?: RetentionResponse;
  ledger?: BillingLedgerPage;
}

// The mockup's title: the page shows the plan, the usage against it, the
// payment method and the invoices. The Settings tile and the tab beside
// Usage keep "Billing & plan".
const TITLE = "Billing & usage";
const DESCRIPTION =
  "What this workspace pays for, how much of it is in use, and every invoice so far. Owners change it; admins add seats; auditors can read.";

/** A mockup card: 12 px radius, 20 px padding, the soft card shadow. */
const CARD = "rounded-lg border border-border bg-card p-5 shadow-sm";

/** The h3 + sub pair at the top of a card (mockup `.sec-t`). */
function CardHead({
  title,
  sub,
  aside,
  id,
}: {
  title: ReactNode;
  sub?: ReactNode;
  aside?: ReactNode;
  id?: string;
}) {
  return (
    <div className="mb-4 flex flex-wrap items-start gap-x-3 gap-y-2">
      <div className="min-w-[min(100%,220px)] flex-1">
        <h3
          id={id}
          className="text-[15px] font-semibold tracking-tight text-foreground"
        >
          {title}
        </h3>
        {sub ? (
          <p className="mt-0.5 text-[13px] text-foreground-secondary">{sub}</p>
        ) : null}
      </div>
      {aside ? <div className="shrink-0">{aside}</div> : null}
    </div>
  );
}

/** A muted line with a leading icon (mockup `.note`). */
function CardNote({
  icon,
  children,
}: {
  icon: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="mt-3.5 flex items-start gap-2 text-[12.5px] leading-[1.45] text-foreground-secondary [&>svg]:mt-px [&>svg]:size-[15px] [&>svg]:shrink-0 [&>svg]:text-muted-foreground">
      {icon}
      <div className="min-w-0">{children}</div>
    </div>
  );
}

/** Whole days from now until `iso`, never negative. */
function daysUntil(iso: string | null, now = new Date()): number {
  if (!iso) return 0;
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return 0;
  return Math.max(0, Math.ceil((t - now.getTime()) / 86_400_000));
}

export function Billing({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const isOwner = session.role === "owner";
  const isAdmin = isOwner || session.role === "admin";
  const stagger = useStaggerContainer();
  const plansRef = useRef<HTMLElement>(null);

  const state = useAsync<Loaded>(
    async () => {
      const [billing, invoices, retention, ledger] = await Promise.all([
        api.billing(),
        api.billingInvoices(),
        // Retention is one of the usage meters. Its endpoint is open to
        // every role, but a failure there must not take the page down.
        api.retention().catch(() => undefined),
        // The ledger page (provider, dunning, line items) fails the same
        // way: a refused read shows the rest of the page, not a blank one.
        api.billingSummary().catch(() => undefined),
      ]);
      return { billing, invoices, retention, ledger };
    },
    [],
    { onUnauthenticated },
  );

  // This month's API key calls (GC9), for the usage meter; owners and admins
  // only, as the usage endpoint is.
  const apiMonth = useAsync(
    () =>
      isAdmin
        ? p9Api.apiUsage("24h").catch(() => undefined)
        : Promise.resolve(undefined),
    [isAdmin],
    { onUnauthenticated },
  );

  const [note, setNote] = useState<Note | undefined>();
  const [changing, setChanging] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [busy, setBusy] = useState(false);

  // The plans open at the foot of the page, where the mockup puts them;
  // opening them brings them into view.
  useEffect(() => {
    if (changing) plansRef.current?.scrollIntoView?.({ block: "nearest" });
  }, [changing]);

  const run = async (
    action: () => Promise<unknown>,
    success: (result: unknown) => Note | undefined,
  ) => {
    setBusy(true);
    try {
      const result = await action();
      const n = success(result);
      if (n) setNote(n);
      state.reload();
    } catch (err) {
      setNote({
        text: err instanceof Error ? err.message : "Something went wrong",
        tone: "warning",
      });
    } finally {
      setBusy(false);
    }
  };

  if (state.loading && !state.data)
    return (
      <div className="flex flex-col gap-5">
        <PageHeader title={TITLE} description={DESCRIPTION} />
        <StatBand
          cells={["plan", "seats", "period", "invoice"].map((key) => ({
            key,
            icon: null,
            label: "",
          }))}
          loading
        />
        <BlockSkeleton label="Loading billing" rows={5} size="lg" />
      </div>
    );
  if (state.error && !state.data)
    return (
      <div className="flex flex-col gap-5">
        <PageHeader title={TITLE} description={DESCRIPTION} />
        <div className="rounded-lg border border-border bg-card shadow-sm">
          <ErrorState
            what="billing"
            hint={state.error}
            onRetry={state.reload}
            retrying={state.loading}
          />
        </div>
      </div>
    );
  if (!state.data) return null;

  const { billing: b, invoices, retention, ledger } = state.data;
  const cycleLabel = b.cycle === "yearly" ? "billed yearly" : "billed monthly";
  const hasPeriod = !!b.period_ends_at && b.plan !== "cancelled";
  const daysLeft = daysUntil(b.period_ends_at);

  const trialDaysLeft = daysUntil(b.trial_ends_at);
  const planLine =
    b.plan === "trial"
      ? b.trial_ends_at
        ? `trial · ${renewalLine(b)
            .replace(/\.$/, "")
            .replace(/^Trial /, "")}${
            trialDaysLeft > 0
              ? ` · ${trialDaysLeft} ${trialDaysLeft === 1 ? "day" : "days"} left`
              : ""
          }`
        : "trial · no end date"
      : b.plan === "cancelled"
        ? "subscription ended"
        : `custom pricing · ${cycleLabel}`;

  const periodLabelText = !hasPeriod
    ? b.plan === "trial"
      ? "period · no paid period yet"
      : "period · no period"
    : b.cancel_at_period_end
      ? `ends · ${daysLeft} days left`
      : b.pending_plan && b.pending_plan !== b.plan
        ? `period ends · then ${planName(b.pending_plan, b.plans)}`
        : `renews · ${daysLeft} days left`;

  const cells: StatCell[] = [
    {
      key: "plan",
      icon: <Crown aria-hidden="true" />,
      tileTone: "c6",
      valueLabel: currentPlanTitle(b.plan, b.trial_of, b.plans),
      label: planLine,
      hint:
        b.plan === "trial" && !b.trial_ends_at
          ? "This workspace was set up without a trial end date, so its trial doesn't expire."
          : undefined,
    },
    {
      key: "seats",
      icon: <Laptop aria-hidden="true" />,
      tileTone: b.seats.near_cap ? "warn" : "c1",
      valueLabel: `${b.seats.used}/${b.seats.limit}`,
      label: "device seats in use",
    },
    {
      key: "period",
      icon: <CalendarDays aria-hidden="true" />,
      tileTone: "c3",
      valueLabel: hasPeriod ? shortDate(b.period_ends_at) : "—",
      label: periodLabelText,
    },
    b.next_invoice
      ? {
          key: "invoice",
          icon: <ReceiptText aria-hidden="true" />,
          tileTone: "c4",
          valueLabel: formatINR(b.next_invoice.amount_paise),
          label: `next invoice · ${shortDate(b.next_invoice.at)}`,
          hint: `The seat invoice for the next period: ${b.next_invoice.seats} seats on ${planName(b.next_invoice.plan, b.plans)}, from the plan's price. Metered add-ons, if used, are invoiced beside it.`,
        }
      : {
          key: "invoice",
          icon: <ReceiptText aria-hidden="true" />,
          tileTone: "c4",
          valueLabel: "—",
          label: b.cancel_at_period_end
            ? "next invoice · none, it ends"
            : b.plan === "trial"
              ? "next invoice · none during the trial"
              : "next invoice · priced by contract",
          hint: b.cancel_at_period_end
            ? "The subscription ends at the period end, so no further invoice is issued."
            : b.plan === "trial"
              ? "A trial is not invoiced; the first invoice is issued when you choose a plan."
              : "This plan has no list price, so its invoice comes from your contract rather than this ledger.",
        },
  ];

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div
        variants={StaggerChildVariants}
        className="flex flex-col gap-5"
      >
        <PageHeader
          title={TITLE}
          description={DESCRIPTION}
          actions={
            isAdmin ? (
              <>
                {isOwner ? (
                  <Button
                    type="button"
                    intent="neutral"
                    onClick={() => {
                      setChanging((c) => !c);
                      setCancelling(false);
                    }}
                    aria-expanded={changing}
                  >
                    <LayoutGrid aria-hidden="true" />
                    Plans
                  </Button>
                ) : null}
                <a
                  className={buttonVariants({ intent: "share" })}
                  href={CONTACT_HREF}
                >
                  <MessageSquare aria-hidden="true" />
                  Contact us about seats
                </a>
                {isOwner && hasPeriod && !b.cancel_at_period_end ? (
                  <InfoTooltip text="Asks for a reason first; the subscription stays active until the period ends.">
                    <Button
                      type="button"
                      intent="danger"
                      onClick={() => {
                        setCancelling((c) => !c);
                        setChanging(false);
                      }}
                      aria-expanded={cancelling}
                    >
                      Cancel subscription…
                    </Button>
                  </InfoTooltip>
                ) : null}
                {isOwner && b.cancel_at_period_end ? (
                  <Button
                    type="button"
                    intent="approve"
                    disabled={busy}
                    onClick={() =>
                      run(
                        () => api.keepSubscription(),
                        () => ({
                          text: "Kept. The subscription renews as before.",
                          tone: "success",
                        }),
                      )
                    }
                  >
                    <Check aria-hidden="true" />
                    Keep subscription
                  </Button>
                ) : null}
              </>
            ) : undefined
          }
        />
        <StatBand cells={cells} />
      </motion.div>

      {note ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice tone={note.tone}>{note.text}</Notice>
        </motion.div>
      ) : null}

      {cancelling && isOwner ? (
        <motion.div variants={StaggerChildVariants}>
          <ConfirmReason
            title="Cancel at period end?"
            body={`The subscription stays active until ${shortDate(b.period_ends_at)} and is marked cancelled then. Owners are emailed. You can undo this until the period ends.`}
            confirmLabel="Cancel at period end"
            busy={busy}
            onCancel={() => setCancelling(false)}
            onConfirm={(reason) =>
              run(
                () => api.cancelSubscription(reason),
                (r) => {
                  setCancelling(false);
                  const notified = (r as { notified: string }).notified;
                  return {
                    text: `Subscription ends at period end (${notified}). You can undo until then.`,
                    tone: "error",
                  };
                },
              )
            }
          />
        </motion.div>
      ) : null}

      {b.seats.near_cap && !b.pending_plan && !b.cancel_at_period_end ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice tone="warning">
            <span className="flex flex-wrap items-center gap-x-3 gap-y-2">
              <span>
                <strong>
                  {b.seats.left} device seat{b.seats.left === 1 ? "" : "s"}{" "}
                  left.
                </strong>{" "}
                Ask us for more seats before the next enrollment batch.
              </span>
              {isAdmin ? (
                <a
                  className={buttonVariants({ intent: "share", size: "sm" })}
                  href={CONTACT_HREF}
                >
                  Contact us
                </a>
              ) : null}
            </span>
          </Notice>
        </motion.div>
      ) : null}

      <motion.div
        variants={StaggerChildVariants}
        className="grid items-start gap-4 xl:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]"
      >
        <div className="min-w-0">
          <UsageCard
            billing={b}
            retention={retention}
            apiMonth={apiMonth.data}
          />
        </div>
        <PaymentMethod billing={b} canEdit={isAdmin} busy={busy} run={run} />
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        <Invoices
          invoices={invoices}
          ledger={ledger}
          next={b.next_invoice ?? undefined}
        />
      </motion.div>

      {changing && isOwner ? (
        <motion.div variants={StaggerChildVariants}>
          <ChangePlan billing={b} sectionRef={plansRef} />
        </motion.div>
      ) : null}

      {/* The editions and their per-endpoint prices (PRD 47). */}
      <motion.div variants={StaggerChildVariants}>
        <EditionsCard />
      </motion.div>

      {/* Beyond the approved layout: the payment provider's own state sits
          under the invoices, in the usage card's column. */}
      <motion.div
        variants={StaggerChildVariants}
        className="grid items-start gap-4 xl:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]"
      >
        <div className="min-w-0">
          <ProviderLedger ledger={ledger} />
        </div>
      </motion.div>
    </motion.div>
  );
}

type Runner = (
  action: () => Promise<unknown>,
  success: (result: unknown) => Note | undefined,
) => Promise<void>;

/* --- Usage ---------------------------------------------------------------- */

/** One meter of the usage card (mockup `.u`). `pct` null draws no fill. */
function UsageMeter({
  icon,
  label,
  value,
  of,
  pct,
  fill = "bg-primary",
  capLeft,
  capRight,
  bar,
}: {
  icon: ReactNode;
  label: string;
  value: ReactNode;
  of: ReactNode;
  pct: number | null;
  fill?: string;
  capLeft: ReactNode;
  capRight?: ReactNode;
  /** Extra attributes for the meter track (the seats bar is a progressbar). */
  bar?: React.HTMLAttributes<HTMLDivElement> & Record<string, unknown>;
}) {
  return (
    <div className="min-w-0">
      <div className="flex items-center gap-2 text-[13px] font-medium text-foreground-secondary [&>svg]:size-4 [&>svg]:text-muted-foreground">
        {icon}
        {label}
      </div>
      <div className="mt-1.5 mb-2 flex items-baseline gap-1.5">
        <b className="text-[22px] font-semibold tracking-tight text-foreground tabular-nums">
          {value}
        </b>
        <span className="text-[13px] text-muted-foreground tabular-nums">
          {of}
        </span>
      </div>
      <div className="h-2 overflow-hidden rounded-[4px] bg-muted" {...bar}>
        {pct !== null ? (
          <span
            className={cn("block h-full", fill)}
            style={{ width: `${pct}%` }}
          />
        ) : null}
      </div>
      <div className="mt-1.5 flex justify-between gap-3 text-xs text-muted-foreground">
        <span>{capLeft}</span>
        {capRight ? <span className="text-right">{capRight}</span> : null}
      </div>
    </div>
  );
}

function UsageCard({
  billing: b,
  retention,
  apiMonth,
}: {
  billing: BillingSummary;
  retention?: RetentionResponse;
  apiMonth?: ApiUsage;
}) {
  const current = b.plans.find((p) => p.key === b.plan);
  const pct = usedPercent(b.seats.used, b.seats.limit);
  const seatsNote =
    current && current.max_devices > 0
      ? `plan allows ${current.max_devices}`
      : current
        ? "unlimited devices on this plan"
        : undefined;
  // A trial keeps what the plan it is a trial of keeps.
  const effective = b.plans.find(
    (p) => p.key === (b.plan === "trial" ? (b.trial_of ?? "team") : b.plan),
  );
  const cap = effective?.retention_cap_days ?? 0;
  const shown = retention
    ? retentionTile(
        retention.retention.event_days,
        retention.retention.is_default,
        cap,
        effective?.name,
      )
    : undefined;
  const keptDays = retention
    ? cap > 0
      ? Math.min(retention.retention.event_days, cap)
      : retention.retention.event_days
    : 0;
  const region = regionLabel(b.region);
  const renewal = renewalLine(b);

  return (
    <section className={CARD} aria-labelledby="billing-usage-h">
      <CardHead
        id="billing-usage-h"
        title="Usage"
        sub={
          <>
            {renewal ? `${renewal.replace(/\.$/, "")} · ` : ""}Region{" "}
            {region.name} ({region.note})
          </>
        }
        aside={
          <span className="text-[12.5px] text-foreground-secondary">
            Pricing is agreed with Dataspace ·{" "}
            <a className="text-link hover:underline" href={CONTACT_HREF}>
              contact us
            </a>
          </span>
        }
      />
      <div className="grid gap-x-7 gap-y-[18px] md:grid-cols-2">
        <UsageMeter
          icon={<Laptop aria-hidden="true" />}
          label="Devices"
          value={b.seats.used}
          of={`of ${b.seats.limit}`}
          pct={pct}
          fill={b.seats.near_cap ? "bg-tone-warning-dot" : "bg-primary"}
          capLeft={`${pct}% used`}
          capRight={
            seatsNote
              ? `${b.seats.left} seats free · ${seatsNote}`
              : `${b.seats.left} seats free`
          }
          bar={{
            role: "progressbar",
            "aria-valuemin": 0,
            "aria-valuemax": b.seats.limit,
            "aria-valuenow": b.seats.used,
            "aria-label": "Device seats in use",
          }}
        />
        <UsageMeter
          icon={<Database aria-hidden="true" />}
          label="Events kept"
          value={shown?.value ?? "—"}
          of={
            !retention
              ? "not readable"
              : !effective
                ? ""
                : cap > 0
                  ? `of ${cap} days on this plan`
                  : "no plan cap"
          }
          pct={retention && cap > 0 ? Math.round((100 * keptDays) / cap) : null}
          capLeft={shown?.note ?? "the retention setting could not be read"}
          capRight={
            <Link
              className="text-link hover:underline"
              to="/settings/retention"
            >
              Data retention
            </Link>
          }
        />
        <UsageMeter
          icon={<FileSearch aria-hidden="true" />}
          label="Evidence storage"
          value="—"
          of="not measured yet"
          pct={null}
          capLeft="The server does not report storage use yet"
        />
        {apiMonth ? (
          <UsageMeter
            icon={<Braces aria-hidden="true" />}
            label={`API calls · ${new Date(apiMonth.month_start).toLocaleDateString([], { month: "long" })}`}
            value={apiMonth.month_calls.toLocaleString()}
            of="no monthly limit"
            pct={null}
            capLeft="Calls made with API keys this month"
            capRight={
              <Link className="text-link hover:underline" to="/developers">
                API usage
              </Link>
            }
          />
        ) : (
          <UsageMeter
            icon={<Braces aria-hidden="true" />}
            label="API calls"
            value="—"
            of="owners and admins see this"
            pct={null}
            capLeft="Calls made with API keys are counted on API & developers"
            capRight={
              <Link className="text-link hover:underline" to="/usage">
                Usage
              </Link>
            }
          />
        )}
      </div>
      <CardNote icon={<Info aria-hidden="true" />}>
        The events chart, quotas and metered features are on{" "}
        <Link className="text-link hover:underline" to="/usage">
          Usage &amp; quotas
        </Link>
        .
      </CardNote>
    </section>
  );
}

/* --- Payment method and billing details ---------------------------------- */

function PaymentMethod({
  billing: b,
  canEdit,
  busy,
  run,
}: {
  billing: BillingSummary;
  canEdit: boolean;
  busy: boolean;
  run: Runner;
}) {
  const pm = b.payment_method;
  const allowed = invoiceBillingAllowed(b.plan, b.cycle);
  const setKind = (kind: "invoice" | "none") =>
    run(
      () => api.putBillingDetails({ ...b.details, payment_method_kind: kind }),
      () => ({
        text:
          kind === "invoice"
            ? "Invoice billing on. Finance settles each open invoice by NEFT against its number."
            : "Invoice billing off.",
        tone: "success",
      }),
    );

  const updateCard =
    canEdit && pm.provider !== "manual" ? (
      <Button
        type="button"
        size="sm"
        intent="neutral"
        disabled={busy}
        // The server refuses card-on-file until a processor can tokenise
        // one; the request is the point, so its 400 -- "no payment
        // provider is connected..." -- is the answer the page shows rather
        // than a pre-judged disabled button.
        onClick={() =>
          run(
            () =>
              api.putBillingDetails({
                ...b.details,
                payment_method_kind: "card",
              }),
            () => ({
              text: "Card on file.",
              tone: "success",
            }),
          )
        }
      >
        Update card
      </Button>
    ) : null;

  return (
    <section className={cn(CARD, "min-w-0")} aria-labelledby="billing-pm-h">
      <CardHead
        id="billing-pm-h"
        title="Payment method"
        sub={`Collected by ${providerCopy(pm.provider).name}`}
        aside={
          <StatusChip tone={pm.kind === "none" ? "neutral" : "success"}>
            {pm.kind === "card"
              ? "Card on file"
              : pm.kind === "invoice"
                ? "Invoice billing"
                : "None"}
          </StatusChip>
        }
      />
      <div className="flex items-center gap-3.5 rounded-lg border border-border p-3.5">
        <span
          aria-hidden="true"
          className="grid h-[34px] w-[52px] shrink-0 place-items-center rounded-[7px] border border-border bg-muted text-foreground"
        >
          <CreditCard className="size-5" />
        </span>
        <div className="min-w-0 flex-1">
          {pm.kind === "card" && pm.card_last4 ? (
            // Only what the API returns: the last four digits and expiry.
            <>
              <b className="font-mono font-semibold tracking-[.02em] tabular-nums">
                •••• {pm.card_last4}
              </b>
              {pm.card_expiry ? (
                <span className="block text-xs text-muted-foreground">
                  {`Expires ${pm.card_expiry}`}
                </span>
              ) : null}
            </>
          ) : (
            <span className="block text-[13px] text-foreground-secondary">
              No payment provider is connected (the deployment runs{" "}
              {providerCopy(pm.provider).name}). Invoices are recorded as open
              and settled manually against their number; nothing is charged
              automatically.
            </span>
          )}
        </div>
        {updateCard}
      </div>

      <DetailsForm billing={b} canEdit={canEdit} busy={busy} run={run} />

      <CardNote icon={<Landmark aria-hidden="true" />}>
        <p>
          Invoice billing (NEFT, net 30) is available on yearly Team and on
          Enterprise.
        </p>
        {canEdit ? (
          <div className="mt-2">
            {pm.kind === "invoice" ? (
              <Button
                type="button"
                size="sm"
                intent="undo"
                disabled={busy}
                onClick={() => setKind("none")}
              >
                Stop invoice billing
              </Button>
            ) : (
              <Button
                type="button"
                size="sm"
                intent="configure"
                disabled={busy || !allowed}
                title={
                  allowed
                    ? undefined
                    : "Available on yearly Team and on Enterprise"
                }
                onClick={() => setKind("invoice")}
              >
                Switch to invoice billing
              </Button>
            )}
          </div>
        ) : null}
      </CardNote>
    </section>
  );
}

/**
 * The invoice details as the mockup's definition list: labels on the left,
 * the value (an input for owners and admins) on the right.
 */
function DetailsForm({
  billing: b,
  canEdit,
  busy,
  run,
}: {
  billing: BillingSummary;
  canEdit: boolean;
  busy: boolean;
  run: Runner;
}) {
  const [legalName, setLegalName] = useState(b.details.legal_name);
  const [gstin, setGstin] = useState(b.details.gstin);
  const [email, setEmail] = useState(b.details.invoice_email);
  const [po, setPo] = useState(b.details.po_number);

  // The server is the source of truth; a reload after a save elsewhere on
  // the page (switching to invoice billing re-sends these) refreshes them.
  useEffect(() => {
    setLegalName(b.details.legal_name);
    setGstin(b.details.gstin);
    setEmail(b.details.invoice_email);
    setPo(b.details.po_number);
  }, [b.details]);

  // Checked here as the server does, so a typo is caught before Save.
  const gstinError = gstinProblem(gstin);

  const save = (e: FormEvent) => {
    e.preventDefault();
    if (gstinError) return;
    void run(
      () =>
        api.putBillingDetails({
          legal_name: legalName,
          gstin: gstin.trim().toUpperCase(),
          invoice_email: email,
          po_number: po,
          payment_method_kind: b.payment_method.kind,
        }),
      () => ({
        text: "Billing details saved. They print on the next invoice.",
        tone: "success",
      }),
    );
  };

  const rows: {
    id: string;
    label: string;
    value: string;
    set: (v: string) => void;
    type: "text" | "email";
    mono?: boolean;
    max?: number;
    placeholder?: string;
    error?: string;
  }[] = [
    {
      id: "b-name",
      label: "Legal name",
      value: legalName,
      set: setLegalName,
      type: "text",
      max: 200,
    },
    {
      id: "b-gst",
      label: "GSTIN",
      value: gstin,
      set: setGstin,
      type: "text",
      mono: true,
      max: 15,
      error: gstinError,
    },
    {
      id: "b-email",
      label: "Invoices go to",
      value: email,
      set: setEmail,
      type: "email",
    },
    {
      id: "b-po",
      label: "PO number (optional)",
      value: po,
      set: setPo,
      type: "text",
      mono: true,
      max: 200,
      placeholder: "Printed on every invoice",
    },
  ];

  return (
    <form onSubmit={save} aria-label="Billing details" className="mt-3.5">
      <dl className="grid grid-cols-[110px_minmax(0,1fr)] items-center gap-x-3 gap-y-2 text-[13px]">
        {rows.map((r) => (
          <Fragment key={r.id}>
            <dt className="text-muted-foreground">
              {canEdit ? <label htmlFor={r.id}>{r.label}</label> : r.label}
            </dt>
            <dd className="min-w-0 [overflow-wrap:anywhere]">
              {canEdit ? (
                <Input
                  id={r.id}
                  type={r.type}
                  value={r.value}
                  onChange={(e) => r.set(e.target.value)}
                  maxLength={r.max}
                  placeholder={r.placeholder}
                  aria-invalid={r.error ? true : undefined}
                  aria-describedby={r.error ? `${r.id}-err` : undefined}
                  // Mono for the typed value only; the placeholder is a
                  // sentence, so it is set in the sans face.
                  className={cn(
                    "h-8 text-[13px]",
                    r.mono && "font-mono placeholder:font-sans",
                  )}
                />
              ) : (
                <span className={cn(r.mono && "font-mono")}>
                  {r.value || "—"}
                </span>
              )}
              {canEdit && r.error ? (
                <p
                  id={`${r.id}-err`}
                  className="mt-1 text-[12px] text-destructive-text"
                >
                  {r.error}
                </p>
              ) : null}
            </dd>
          </Fragment>
        ))}
      </dl>
      {canEdit ? (
        <div className="mt-3 flex justify-end">
          <Button
            type="submit"
            intent="neutral"
            size="sm"
            disabled={busy || !!gstinError}
          >
            Save details
          </Button>
        </div>
      ) : null}
    </form>
  );
}

/* --- Provider and dunning ------------------------------------------------- */

/**
 * The provider side of the ledger: who collects, and the dunning state the
 * machine answers with beside the record the last provider event wrote.
 * Reads GET /api/v1/billing/summary; when the read fails the card says the
 * ledger is not readable rather than showing numbers the server did not send.
 */
function ProviderLedger({ ledger }: { ledger?: BillingLedgerPage }) {
  if (!ledger) {
    return (
      <section className={CARD} aria-labelledby="billing-ledger-h">
        <CardHead
          id="billing-ledger-h"
          title="Provider & dunning"
          sub="The ledger is not readable on this deployment, so who collects and the dunning clock are not shown."
        />
      </section>
    );
  }
  const d = ledger.dunning;
  const prov = providerCopy(ledger.provider);

  return (
    <section className={CARD} aria-labelledby="billing-ledger-h">
      <CardHead
        id="billing-ledger-h"
        title="Provider & dunning"
        sub={
          <>
            <strong className="font-semibold text-foreground">
              {prov.name}
            </strong>
            <span className="font-mono"> · {ledger.provider}</span> ·{" "}
            {prov.note}
          </>
        }
        aside={
          <StatusChip tone={statusToneOf(dunningTone(d.state))}>
            {DUNNING_STATE_LABELS[d.state]}
          </StatusChip>
        }
      />
      <dl className="grid grid-cols-[150px_minmax(0,1fr)] gap-x-3 gap-y-2 text-[13px]">
        <dt className="text-muted-foreground">State</dt>
        <dd>{dunningDetail(d)}</dd>
        <dt className="text-muted-foreground">Metered this period</dt>
        <dd>
          {ledger.metering.lines.length === 0
            ? "none"
            : `${ledger.metering.lines.length} metered feature${ledger.metering.lines.length === 1 ? "" : "s"}`}
        </dd>
        <dt className="text-muted-foreground">Latest invoices</dt>
        <dd>
          {ledger.invoices.length === 0
            ? "none yet"
            : `${ledger.invoices.length} shown, newest ${shortDate(ledger.invoices[0]!.created_at)}`}
        </dd>
      </dl>
    </section>
  );
}

/* --- Invoices ------------------------------------------------------------- */

/** Invoice status as a workflow chip; the tones are the page's old ones
 *  (paid good, open warning, refunded the amber "serious" step). */
function invoiceTone(status: BillingInvoice["status"]): StatusTone {
  switch (status) {
    case "paid":
      return "success";
    case "open":
    case "refunded":
      return "warning";
    default:
      return "neutral";
  }
}

/** The line items the ledger page carries for each of its newest invoices,
 *  keyed by the ledger's invoice id -- the "why that number" detail beside
 *  the total. */
function linesFor(
  ledger: BillingLedgerPage | undefined,
  id: string,
): BillingInvoiceLine[] {
  return ledger?.invoices.find((inv) => inv.id === id)?.lines ?? [];
}

/** The data-table header cell (mockup `.dt-wrap .t th`). */
const TH =
  "h-[42px] border-b border-border bg-head px-3 text-left font-sans text-xs font-medium whitespace-nowrap text-muted-foreground";
/** A data-table body cell, 54 px rows. */
const TD = "h-[54px] border-b border-border px-3 align-middle";

function Invoices({
  invoices,
  ledger,
  next,
}: {
  invoices: BillingInvoice[];
  ledger?: BillingLedgerPage;
  /** The forecast next seat invoice, drawn as an "Upcoming" row. */
  next?: NonNullable<BillingSummary["next_invoice"]>;
}) {
  return (
    <section aria-labelledby="billing-invoices-h">
      <div className="mb-2.5 flex flex-wrap items-center gap-3">
        <h3
          id="billing-invoices-h"
          className="text-base font-semibold tracking-tight text-foreground"
        >
          Invoices
        </h3>
        <span
          className="ml-auto text-xs text-muted-foreground"
          title="Amounts are the billing ledger's own; DSS ONE adds no tax lines to them."
        >
          Billed in INR · ledger amounts
        </span>
        {invoices.length > 0 ? (
          <InfoTooltip text="Downloads every invoice as a CSV file; the export is written to the audit log.">
            <a
              className={buttonVariants({ intent: "export", size: "sm" })}
              href={BILLING_INVOICES_CSV}
            >
              <Download aria-hidden="true" />
              Export CSV
            </a>
          </InfoTooltip>
        ) : null}
      </div>
      <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
        {invoices.length === 0 ? (
          <EmptyState title="No invoices yet. The first is issued when the workspace moves off the trial." />
        ) : (
          <div className="relative overflow-x-auto">
            <table className="w-full min-w-[860px] border-collapse text-sm">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Invoice
                  </th>
                  <th scope="col" className={TH}>
                    Period
                  </th>
                  <th scope="col" className={TH}>
                    Seats
                  </th>
                  <th scope="col" className={cn(TH, "text-right")}>
                    Amount
                  </th>
                  <th scope="col" className={TH}>
                    Status
                  </th>
                  <th scope="col" className={cn(TH, "w-[1%]")}>
                    <span className="sr-only">PDF</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {next ? (
                  <tr className="hover:bg-muted/60">
                    <td
                      className={cn(
                        TD,
                        "whitespace-nowrap text-foreground-secondary",
                      )}
                    >
                      Next invoice
                    </td>
                    <td
                      className={cn(
                        TD,
                        "whitespace-nowrap text-foreground-secondary",
                      )}
                    >
                      {periodLabel(
                        next.period_start,
                        next.cycle === "yearly" ? "yearly" : "monthly",
                      )}
                    </td>
                    <td className={cn(TD, "tabular-nums")}>{next.seats}</td>
                    <td
                      className={cn(
                        TD,
                        "text-right whitespace-nowrap text-foreground-secondary tabular-nums",
                      )}
                    >
                      {formatINR(next.amount_paise, { decimals: true })}
                    </td>
                    <td className={TD}>
                      <StatusChip tone="neutral" dot>
                        Upcoming · {shortDate(next.at)}
                      </StatusChip>
                    </td>
                    <td className={cn(TD, "text-right")}>
                      <span
                        className="text-xs whitespace-nowrap text-muted-foreground"
                        title={`Issued on ${shortDate(next.at)}, when the current period ends.`}
                      >
                        Not issued
                      </span>
                    </td>
                  </tr>
                ) : null}
                {invoices.map((inv) => {
                  const lines = linesFor(ledger, inv.id);
                  return (
                    <Fragment key={inv.id}>
                      <tr className="hover:bg-muted/60">
                        <td className={cn(TD, "whitespace-nowrap")}>
                          <span className="font-mono text-[12.5px]">
                            {inv.number}
                          </span>
                          {inv.reference ? (
                            <span
                              className="block font-mono text-xs text-muted-foreground"
                              title="The provider's reference for the collection"
                            >
                              {inv.reference}
                            </span>
                          ) : null}
                        </td>
                        <td
                          className={cn(
                            TD,
                            "whitespace-nowrap text-foreground-secondary",
                          )}
                        >
                          {periodLabel(
                            inv.period_start,
                            inv.status === "trial"
                              ? "trial"
                              : periodMonths(
                                    inv.period_start,
                                    inv.period_end,
                                  ) >= 12
                                ? "yearly"
                                : "monthly",
                          )}
                        </td>
                        <td className={cn(TD, "tabular-nums")}>{inv.seats}</td>
                        <td
                          className={cn(
                            TD,
                            "text-right whitespace-nowrap text-foreground-secondary tabular-nums",
                          )}
                        >
                          {formatINR(inv.amount_paise, { decimals: true })}
                        </td>
                        <td className={TD}>
                          <StatusChip tone={invoiceTone(inv.status)}>
                            {inv.status.charAt(0).toUpperCase() +
                              inv.status.slice(1)}
                          </StatusChip>
                        </td>
                        <td className={cn(TD, "text-right")}>
                          {inv.pdf_url ? (
                            <a
                              className="inline-flex items-center gap-1.5 font-medium whitespace-nowrap text-link hover:underline"
                              href={inv.pdf_url}
                              title="Downloads this invoice as a PDF, drawn from its ledger row and line items."
                            >
                              <Download
                                className="size-3.5"
                                aria-hidden="true"
                              />
                              PDF
                            </a>
                          ) : (
                            <span
                              className="text-xs whitespace-nowrap text-muted-foreground"
                              title="PDF not generated yet"
                            >
                              No PDF yet
                            </span>
                          )}
                        </td>
                      </tr>
                      {lines.length > 0 ? (
                        <tr>
                          <td
                            colSpan={6}
                            className="border-b border-border px-3 py-2.5"
                          >
                            <details className="rounded-[10px] border border-border bg-head px-3 py-2 text-[13px]">
                              <summary className="cursor-pointer font-medium text-foreground">
                                {lines.length} line
                                {lines.length === 1 ? " item" : " items"}
                              </summary>
                              <ul className="mt-2 flex flex-col gap-1.5">
                                {lines.map((l) => (
                                  <li
                                    key={`${l.product}-${l.feature}`}
                                    className="grid gap-x-4 sm:grid-cols-[minmax(0,1fr)_auto_auto]"
                                  >
                                    <span className="font-mono text-foreground-secondary">
                                      {l.product} · {l.feature}
                                    </span>
                                    <span className="font-mono text-foreground-secondary tabular-nums">
                                      {l.endpoints}{" "}
                                      {l.endpoints === 1
                                        ? "endpoint"
                                        : "endpoints"}{" "}
                                      ×{" "}
                                      {formatINR(l.unit_paise, {
                                        decimals: true,
                                      })}
                                    </span>
                                    <span className="font-mono tabular-nums sm:text-right">
                                      {formatINR(l.amount_paise, {
                                        decimals: true,
                                      })}
                                    </span>
                                  </li>
                                ))}
                              </ul>
                            </details>
                          </td>
                        </tr>
                      ) : null}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}

/* --- Compare plans -------------------------------------------------------- */

const FEATURE_ORDER: PlanFeature[] = [
  "ai_prompt",
  "edm",
  "siem",
  "ticketing",
  "sso",
];

/**
 * The plans side by side, with no price on them. Pricing is agreed with each
 * customer, so the way to a different plan is a conversation rather than a
 * button that invoices at a list price: every plan other than the current
 * one is a link to contact us. The rows are the plan's own fields: its
 * device ceiling, its retention cap, the gated features it includes and
 * the features the server lists for it.
 */
function ChangePlan({
  billing: b,
  sectionRef,
}: {
  billing: BillingSummary;
  sectionRef: React.Ref<HTMLElement>;
}) {
  const cur = (key: string) =>
    key === b.plan
      ? "bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))] shadow-[inset_1px_0_0_color-mix(in_srgb,var(--primary)_40%,transparent),inset_-1px_0_0_color-mix(in_srgb,var(--primary)_40%,transparent)]"
      : "";
  const cell =
    "border-b border-border px-4 py-[11px] text-left align-middle font-sans";
  const first = "w-[28%] font-medium text-foreground-secondary";
  const yes = (
    <Check
      className="inline size-[17px] align-[-3px] text-tone-success-dot"
      aria-label="Included"
    />
  );
  const no = (
    <Minus
      className="inline size-4 align-[-3px] text-muted-foreground opacity-70"
      aria-label="Not included"
    />
  );

  return (
    <section
      ref={sectionRef}
      className={cn(CARD, "overflow-hidden pb-0")}
      aria-labelledby="billing-plans-h"
    >
      <CardHead
        id="billing-plans-h"
        title="Compare plans"
        sub="Pricing depends on your devices and what you use, so we agree it with you. Write to us to change plan or seats."
      />
      <div className="-mx-5 overflow-x-auto">
        <table className="w-full min-w-[720px] border-separate border-spacing-0 text-[13.5px]">
          <thead>
            <tr>
              <th className={cn(cell, "border-b-input pt-[18px]")} />
              {b.plans.map((plan) => (
                <th
                  key={plan.key}
                  scope="col"
                  className={cn(
                    cell,
                    "border-b-input pt-[18px] align-bottom",
                    plan.key === b.plan &&
                      "bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))] shadow-[inset_0_3px_0_var(--primary),inset_1px_0_0_color-mix(in_srgb,var(--primary)_40%,transparent),inset_-1px_0_0_color-mix(in_srgb,var(--primary)_40%,transparent)]",
                  )}
                >
                  <span
                    className={cn(
                      "flex items-center gap-2 text-[15px] font-semibold",
                      plan.key === b.plan ? "text-link" : "text-foreground",
                    )}
                  >
                    {plan.name}
                    {plan.key === b.plan ? (
                      <StatusChip tone="success">Current</StatusChip>
                    ) : null}
                  </span>
                  <span className="mt-1 block text-[13px] font-medium text-foreground-secondary">
                    Custom pricing
                  </span>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            <tr>
              <td className={cn(cell, first)}>Devices</td>
              {b.plans.map((plan) => (
                <td key={plan.key} className={cn(cell, cur(plan.key))}>
                  {plan.max_devices > 0
                    ? `Up to ${plan.max_devices}`
                    : "No device limit"}
                </td>
              ))}
            </tr>
            <tr>
              <td className={cn(cell, first)}>Deletion cap</td>
              {b.plans.map((plan) => (
                <td key={plan.key} className={cn(cell, cur(plan.key))}>
                  {deletionCapLabel(plan)}
                </td>
              ))}
            </tr>
            {FEATURE_ORDER.map((f) => (
              <tr key={f}>
                <td className={cn(cell, first)}>{PLAN_FEATURE_NAMES[f]}</td>
                {b.plans.map((plan) => (
                  <td key={plan.key} className={cn(cell, cur(plan.key))}>
                    {(plan.includes ?? []).includes(f) ? yes : no}
                  </td>
                ))}
              </tr>
            ))}
            <tr>
              <td className={cn(cell, first, "align-top")}>Also included</td>
              {b.plans.map((plan) => (
                <td
                  key={plan.key}
                  className={cn(cell, cur(plan.key), "align-top")}
                >
                  <ul className="flex list-disc flex-col gap-1 pl-4">
                    {plan.features.map((feat) => (
                      <li key={feat}>{feat}</li>
                    ))}
                  </ul>
                </td>
              ))}
            </tr>
          </tbody>
          <tfoot>
            <tr>
              <td className="px-4 py-3.5" />
              {b.plans.map((plan) => (
                <td key={plan.key} className={cn("px-4 py-3.5", cur(plan.key))}>
                  {plan.key === b.plan ? (
                    <Button type="button" size="sm" intent="neutral" disabled>
                      Current plan
                    </Button>
                  ) : (
                    <a
                      className={buttonVariants({
                        intent: "share",
                        size: "sm",
                      })}
                      href={CONTACT_HREF}
                    >
                      Contact us
                    </a>
                  )}
                </td>
              ))}
            </tr>
          </tfoot>
        </table>
      </div>
    </section>
  );
}

/**
 * The Compare plans "Deletion cap" cell. Only a capped plan deletes history
 * past a limit (billing.RetentionCapDays); a plan's "1-year retention" is a
 * promise of at least that much, not a cap, so it reads as such, taken
 * from the plan's own feature list.
 */
export function deletionCapLabel(plan: {
  retention_cap_days: number;
  features: readonly string[];
}): string {
  const span = (n: number, unit: string) => `${n} ${unit}${n === 1 ? "" : "s"}`;
  if (plan.retention_cap_days > 0) {
    const d = plan.retention_cap_days;
    return d % 365 === 0 ? span(d / 365, "year") : span(d, "day");
  }
  for (const f of plan.features) {
    const m = /(\d+)-(day|year) retention/i.exec(f);
    if (m)
      return `None \u2014 keeps at least ${span(Number(m[1]), m[2]!.toLowerCase())}`;
  }
  return "None";
}
