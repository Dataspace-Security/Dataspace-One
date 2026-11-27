import { Fragment, useEffect, useState, type FormEvent } from "react";
import {
  CalendarClock,
  Check,
  CreditCard,
  Database,
  Download,
  FileText,
  Globe,
  Laptop,
  Mail,
  Receipt,
} from "lucide-react";
import { motion } from "motion/react";
import {
  api,
  type BillingInvoice,
  type BillingInvoiceLine,
  type BillingLedgerPage,
  type BillingSummary,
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
import { useAsync } from "../lib/useAsync";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { cn } from "@/lib/utils";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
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
  "mailto:support@dataspace.app?subject=Dataspace%20One%20pricing";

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
 * No list prices by design: every plan other than the current one is a
 * "contact us" link, and the card on file is only ever its last four
 * digits and expiry, as the API returns them.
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

const TITLE = "Billing & plan";
const DESCRIPTION =
  "What this workspace pays for, how much of it is in use, and every invoice so far. Owners change it; admins add seats; auditors can read.";

/** The card every block on the page sits in (DESIGN-SYSTEM §3). */
const CARD = "rounded-lg border border-border bg-card shadow-sm";

function SectionTitle({
  icon,
  children,
}: {
  icon?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <h2 className="flex items-center gap-2 text-[15px] font-semibold tracking-tight text-foreground [&_svg]:size-4 [&_svg]:text-foreground-secondary">
      {icon}
      {children}
    </h2>
  );
}

function GstLine() {
  return (
    <span className="text-[12.5px] text-foreground-secondary">
      Billed in INR · amounts exclude GST
    </span>
  );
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

  const state = useAsync<Loaded>(
    async () => {
      const [billing, invoices, retention, ledger] = await Promise.all([
        api.billing(),
        api.billingInvoices(),
        // Retention is one of the four tiles. Its endpoint is open to every
        // role, but a failure there must not take the whole page down.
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

  const [note, setNote] = useState<Note | undefined>();
  const [changing, setChanging] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [busy, setBusy] = useState(false);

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
        <PageHeader title={TITLE} description={DESCRIPTION} actions={<GstLine />} />
        <StatBand
          cells={["seats", "retention", "region", "period"].map((key) => ({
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
        <div className={CARD}>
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
  const current = b.plans.find((p) => p.key === b.plan);
  const pct = usedPercent(b.seats.used, b.seats.limit);
  const cycleLabel = b.cycle === "yearly" ? "billed yearly" : "billed monthly";
  const hasPeriod = !!b.period_ends_at && b.plan !== "cancelled";
  const region = regionLabel(b.region);
  // A trial keeps what the plan it is a trial of keeps.
  const effective = b.plans.find(
    (p) => p.key === (b.plan === "trial" ? (b.trial_of ?? "team") : b.plan),
  );
  const retentionShown = retention
    ? retentionTile(
        retention.retention.event_days,
        retention.retention.is_default,
        effective?.retention_cap_days ?? 0,
        effective?.name,
      )
    : undefined;

  const seatsNote =
    current && current.max_devices > 0
      ? `plan allows ${current.max_devices}`
      : current
        ? "unlimited devices on this plan"
        : `${b.seats.left} left`;
  const periodNote = hasPeriod
    ? b.pending_plan
      ? `then ${planName(b.pending_plan, b.plans)}`
      : b.cycle
    : b.plan === "trial"
      ? "no paid period yet"
      : "no period";

  // The four tiles the plan card always carried, as the stat band: every
  // number is the server's own (seats, the retention read, region, period).
  const cells: StatCell[] = [
    {
      key: "seats",
      icon: <Laptop aria-hidden="true" />,
      tileTone: b.seats.near_cap ? "orange" : "indigo",
      valueLabel: `${b.seats.used}/${b.seats.limit}`,
      label: `Device seats · ${seatsNote}`,
    },
    {
      key: "retention",
      icon: <Database aria-hidden="true" />,
      tileTone: "sky",
      valueLabel: retentionShown?.value ?? "—",
      label: `Retention · ${retentionShown?.note ?? "not readable"}`,
    },
    {
      key: "region",
      icon: <Globe aria-hidden="true" />,
      tileTone: "emerald",
      valueLabel: region.name,
      label: `Region · ${region.note}`,
    },
    {
      key: "period",
      icon: <CalendarClock aria-hidden="true" />,
      tileTone: "indigo",
      valueLabel: hasPeriod ? shortDate(b.period_ends_at) : "—",
      label: `${b.cancel_at_period_end ? "Ends" : "Period ends"} · ${periodNote}`,
    },
  ];

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants} className="flex flex-col gap-5">
        <PageHeader title={TITLE} description={DESCRIPTION} actions={<GstLine />} />
        <StatBand cells={cells} />
      </motion.div>

      {note ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice tone={note.tone}>{note.text}</Notice>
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
                  <Mail aria-hidden="true" />
                  Contact us
                </a>
              ) : null}
            </span>
          </Notice>
        </motion.div>
      ) : null}

      <motion.div
        variants={StaggerChildVariants}
        className="grid items-start gap-5 xl:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]"
      >
        <div className="flex min-w-0 flex-col gap-5">
          <section className={cn(CARD, "p-5")} aria-label="Current plan">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="min-w-0">
                <p className="text-xs font-semibold tracking-wide text-foreground-secondary uppercase">
                  Current plan
                </p>
                <div className="mt-1 text-[22px] font-semibold tracking-tight text-foreground">
                  {currentPlanTitle(b.plan, b.trial_of, b.plans)}{" "}
                  {hasPeriod ? (
                    <span className="text-base font-normal text-foreground-secondary">
                      · {cycleLabel}
                    </span>
                  ) : null}
                </div>
                <div className="mt-0.5 text-[13px] text-foreground-secondary">
                  {renewalLine(b)}
                </div>
              </div>
              <div className="flex flex-col items-start sm:items-end">
                <span className="text-[22px] font-semibold tracking-tight text-foreground">
                  Custom
                </span>
                <span className="text-[13px] text-foreground-secondary">
                  Pricing is agreed with Dataspace ·{" "}
                  <a className="text-link hover:underline" href={CONTACT_HREF}>
                    contact us
                  </a>
                </span>
              </div>
            </div>

            <div className="mt-5">
              <div className="mb-2 flex items-center justify-between text-sm">
                <span>
                  <strong className="tabular-nums">{b.seats.used}</strong> of{" "}
                  <span className="tabular-nums">{b.seats.limit}</span> device
                  seats in use
                </span>
                <span className="text-foreground-secondary tabular-nums">
                  {pct}%
                </span>
              </div>
              <div
                className="h-1.5 overflow-hidden rounded-full bg-muted"
                role="progressbar"
                aria-valuemin={0}
                aria-valuemax={b.seats.limit}
                aria-valuenow={b.seats.used}
                aria-label="Device seats in use"
              >
                <span
                  className={cn(
                    "block h-full rounded-full",
                    b.seats.near_cap ? "bg-tone-warning-dot" : "bg-primary",
                  )}
                  style={{ width: `${pct}%` }}
                />
              </div>
            </div>

            {isAdmin ? (
              <div className="mt-5 flex flex-wrap items-center gap-2 border-t border-border pt-4">
                {isOwner ? (
                  <Button
                    type="button"
                    size="sm"
                    onClick={() => {
                      setChanging((c) => !c);
                      setCancelling(false);
                    }}
                    aria-expanded={changing}
                  >
                    Plans
                  </Button>
                ) : null}
                <a
                  className={buttonVariants({ intent: "share", size: "sm" })}
                  href={CONTACT_HREF}
                >
                  <Mail aria-hidden="true" />
                  Contact us about seats
                </a>
                <span className="flex-1" />
                {isOwner && hasPeriod && !b.cancel_at_period_end ? (
                  <InfoTooltip text="Asks for a reason first; the subscription stays active until the period ends.">
                    <Button
                      type="button"
                      size="sm"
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
                    size="sm"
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
              </div>
            ) : null}

            {cancelling && isOwner ? (
              <div className="mt-4">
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
              </div>
            ) : null}
          </section>

          {changing && isOwner ? <ChangePlan billing={b} /> : null}

          <Invoices invoices={invoices} ledger={ledger} />
        </div>

        <div className="flex min-w-0 flex-col gap-5">
          <ProviderLedger ledger={ledger} />
          <PaymentMethod billing={b} canEdit={isAdmin} busy={busy} run={run} />
          <DetailsForm billing={b} canEdit={isAdmin} busy={busy} run={run} />
        </div>
      </motion.div>
    </motion.div>
  );
}

type Runner = (
  action: () => Promise<unknown>,
  success: (result: unknown) => Note | undefined,
) => Promise<void>;

/**
 * The plans, with no price on them. Pricing is agreed with each customer, so
 * the way to a different plan is a conversation rather than a button that
 * invoices at a list price: every plan other than the current one is a link to
 * contact us.
 */
function ChangePlan({ billing: b }: { billing: BillingSummary }) {
  return (
    <section className={cn(CARD, "p-5")} aria-label="Plans">
      <SectionTitle>Plans</SectionTitle>
      <div className="mt-4 grid gap-3 sm:grid-cols-2 2xl:grid-cols-3">
        {b.plans.map((plan) => {
          const isCurrent = plan.key === b.plan;
          return (
            <div
              key={plan.key}
              data-current={isCurrent ? "true" : undefined}
              className={cn(
                "flex flex-col gap-3 rounded-[10px] border p-4",
                isCurrent
                  ? "border-primary bg-[color-mix(in_srgb,var(--primary)_5%,var(--card))] shadow-[0_0_0_1px_var(--primary),0_0_0_5px_color-mix(in_srgb,var(--primary)_12%,transparent)]"
                  : "border-border",
              )}
            >
              <div className="flex items-center justify-between gap-2">
                <span
                  className={cn(
                    "font-semibold",
                    isCurrent ? "text-link" : "text-foreground",
                  )}
                >
                  {plan.name}
                </span>
                {isCurrent ? <StatusChip tone="info">Current</StatusChip> : null}
              </div>
              <div className="text-[13px] text-foreground-secondary">
                Custom pricing
              </div>
              <ul className="flex flex-1 list-disc flex-col gap-1 pl-5 text-[13px] text-foreground">
                {plan.features.map((f) => (
                  <li key={f}>{f}</li>
                ))}
              </ul>
              {isCurrent ? (
                <Button type="button" size="sm" intent="neutral" disabled>
                  Current plan
                </Button>
              ) : (
                <a
                  className={buttonVariants({ intent: "share", size: "sm" })}
                  href={CONTACT_HREF}
                >
                  <Mail aria-hidden="true" />
                  Contact us
                </a>
              )}
            </div>
          );
        })}
      </div>
      <p className="mt-3 text-[12.5px] text-foreground-secondary">
        Pricing depends on your devices and what you use, so we agree it with
        you. Write to us to change plan or seats.
      </p>
    </section>
  );
}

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

const TH =
  "h-[42px] px-3 text-left text-xs font-semibold whitespace-nowrap text-foreground-secondary";

function Invoices({
  invoices,
  ledger,
}: {
  invoices: BillingInvoice[];
  ledger?: BillingLedgerPage;
}) {
  return (
    <section className={cn(CARD, "overflow-hidden")} aria-label="Invoices">
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
        <SectionTitle icon={<Receipt aria-hidden="true" />}>Invoices</SectionTitle>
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
      {invoices.length === 0 ? (
        <div className="border-t border-border">
          <EmptyState title="No invoices yet. The first is issued when the workspace moves off the trial." />
        </div>
      ) : (
        <div className="overflow-x-auto border-t border-border">
          <table className="w-full border-collapse text-sm">
            <thead>
              <tr className="bg-head">
                <th scope="col" className={TH}>Invoice</th>
                <th scope="col" className={TH}>Period</th>
                <th scope="col" className={TH}>Seats</th>
                <th scope="col" className={cn(TH, "text-right")}>Amount</th>
                <th scope="col" className={TH}>Status</th>
                <th scope="col" className={TH}>Reference</th>
                <th scope="col" className={TH}>
                  <span className="sr-only">PDF</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {invoices.map((inv) => {
                const lines = linesFor(ledger, inv.id);
                return (
                  <Fragment key={inv.id}>
                    <tr className="border-t border-border">
                      <td className="h-[54px] px-3 font-mono text-[13px] whitespace-nowrap">
                        {inv.number}
                      </td>
                      <td className="px-3 whitespace-nowrap text-foreground-secondary">
                        {periodLabel(
                          inv.period_start,
                          inv.status === "trial"
                            ? "trial"
                            : periodMonths(inv.period_start, inv.period_end) >=
                                12
                              ? "yearly"
                              : "monthly",
                        )}
                      </td>
                      <td className="px-3 tabular-nums">{inv.seats}</td>
                      <td className="px-3 text-right font-mono text-[13px] whitespace-nowrap tabular-nums">
                        {formatINR(inv.amount_paise, { decimals: true })}
                      </td>
                      <td className="px-3">
                        <StatusChip tone={invoiceTone(inv.status)}>
                          {inv.status.charAt(0).toUpperCase() +
                            inv.status.slice(1)}
                        </StatusChip>
                      </td>
                      <td className="px-3 font-mono text-[13px] text-foreground-secondary">
                        {inv.reference || "—"}
                      </td>
                      <td className="px-3 text-right">
                        {inv.pdf_url ? (
                          <a
                            className={buttonVariants({
                              intent: "export",
                              size: "sm",
                            })}
                            href={inv.pdf_url}
                          >
                            <FileText aria-hidden="true" />
                            PDF
                          </a>
                        ) : (
                          <Button
                            type="button"
                            intent="export"
                            size="sm"
                            disabled
                            title="PDF not generated yet"
                          >
                            <FileText aria-hidden="true" />
                            PDF
                          </Button>
                        )}
                      </td>
                    </tr>
                    {lines.length > 0 ? (
                      <tr>
                        <td colSpan={7} className="px-3 pb-3">
                          <details className="group rounded-[10px] border border-border bg-head px-3 py-2 text-[13px]">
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
    </section>
  );
}

/**
 * The provider side of the ledger: who collects, and the dunning state the
 * machine answers with beside the record the last provider event wrote.
 * Reads GET /api/v1/billing/summary; when the read fails the card says the
 * ledger is not readable rather than showing numbers the server did not send.
 */
function ProviderLedger({ ledger }: { ledger?: BillingLedgerPage }) {
  if (!ledger) {
    return (
      <section className={cn(CARD, "p-5")} aria-label="Provider & dunning">
        <SectionTitle>Provider &amp; dunning</SectionTitle>
        <p className="mt-2 text-[13px] text-foreground-secondary">
          The ledger is not readable on this deployment, so who collects and the
          dunning clock are not shown.
        </p>
      </section>
    );
  }
  const d = ledger.dunning;
  const prov = providerCopy(ledger.provider);

  return (
    <section className={cn(CARD, "p-5")} aria-label="Provider & dunning">
      <div className="flex items-center justify-between gap-3">
        <SectionTitle>Provider &amp; dunning</SectionTitle>
        <StatusChip tone={statusToneOf(dunningTone(d.state))}>
          {DUNNING_STATE_LABELS[d.state]}
        </StatusChip>
      </div>
      <p className="mt-3 text-[13px]">
        <strong className="font-semibold">{prov.name}</strong>
        <span className="font-mono text-foreground-secondary">
          {" "}
          · {ledger.provider}
        </span>
      </p>
      <p className="mt-1 text-[13px] text-foreground-secondary">{prov.note}</p>
      <dl className="mt-4 grid grid-cols-[minmax(0,140px)_minmax(0,1fr)] gap-x-3 gap-y-2 text-[13px]">
        <dt className="text-foreground-secondary">State</dt>
        <dd>{dunningDetail(d)}</dd>
        <dt className="text-foreground-secondary">Metered this period</dt>
        <dd>
          {ledger.metering.lines.length === 0
            ? "none"
            : `${ledger.metering.lines.length} metered feature${ledger.metering.lines.length === 1 ? "" : "s"}`}
        </dd>
        <dt className="text-foreground-secondary">Latest invoices</dt>
        <dd>
          {ledger.invoices.length === 0
            ? "none yet"
            : `${ledger.invoices.length} shown, newest ${shortDate(ledger.invoices[0]!.created_at)}`}
        </dd>
      </dl>
    </section>
  );
}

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

  return (
    <section className={cn(CARD, "p-5")} aria-label="Payment method">
      <div className="flex items-center justify-between gap-3">
        <SectionTitle icon={<CreditCard aria-hidden="true" />}>
          Payment method
        </SectionTitle>
        <StatusChip tone={pm.kind === "none" ? "neutral" : "success"}>
          {pm.kind === "card"
            ? "Card on file"
            : pm.kind === "invoice"
              ? "Invoice billing"
              : "None"}
        </StatusChip>
      </div>
      {pm.kind === "card" && pm.card_last4 ? (
        // Only what the API returns: the last four digits and the expiry.
        <div className="mt-4 flex items-center gap-3 rounded-[10px] border border-border p-3">
          <span
            aria-hidden="true"
            className="inline-flex size-9 items-center justify-center rounded-[8px] bg-muted text-foreground-secondary"
          >
            <CreditCard className="size-5" />
          </span>
          <span className="text-sm">
            <span className="font-mono font-semibold">•••• {pm.card_last4}</span>
            {pm.card_expiry ? (
              <span className="text-foreground-secondary">
                {` · expires ${pm.card_expiry}`}
              </span>
            ) : null}
          </span>
        </div>
      ) : (
        <p className="mt-3 text-[13px] text-foreground-secondary">
          No payment provider is connected (the deployment runs{" "}
          {providerCopy(pm.provider).name}). Invoices are recorded as open and
          settled manually against their number; nothing is charged
          automatically.
        </p>
      )}
      {canEdit ? (
        <div className="mt-4 flex flex-wrap items-center gap-2">
          {pm.provider !== "manual" ? (
            <Button
              type="button"
              size="sm"
              intent="neutral"
              disabled={busy}
              // The server refuses card-on-file until a processor can
              // tokenise one; the request is the point, so its 400 --
              // "no payment provider is connected..." -- is the answer the
              // page shows rather than a pre-judged disabled button.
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
          ) : null}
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
      <p className="mt-3 text-[12.5px] text-foreground-secondary">
        Invoice billing (NEFT, net 30) is available on yearly Team and on
        Enterprise.
      </p>
    </section>
  );
}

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

  const save = (e: FormEvent) => {
    e.preventDefault();
    void run(
      () =>
        api.putBillingDetails({
          legal_name: legalName,
          gstin,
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

  const field = "flex flex-col gap-1.5";
  const label = "text-[12.5px] font-medium text-foreground-secondary";

  return (
    <section className={cn(CARD, "p-5")} aria-label="Billing details">
      <SectionTitle>Billing details</SectionTitle>
      <form onSubmit={save} className="mt-4 flex flex-col gap-3">
        <div className={field}>
          <Label htmlFor="b-name" className={label}>
            Legal name
          </Label>
          <Input
            id="b-name"
            type="text"
            value={legalName}
            onChange={(e) => setLegalName(e.target.value)}
            disabled={!canEdit}
            maxLength={200}
          />
        </div>
        <div className={field}>
          <Label htmlFor="b-gst" className={label}>
            GSTIN
          </Label>
          <Input
            id="b-gst"
            className="font-mono"
            type="text"
            value={gstin}
            onChange={(e) => setGstin(e.target.value)}
            disabled={!canEdit}
            maxLength={200}
          />
        </div>
        <div className={field}>
          <Label htmlFor="b-email" className={label}>
            Invoices go to
          </Label>
          <Input
            id="b-email"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            disabled={!canEdit}
          />
        </div>
        <div className={field}>
          <Label htmlFor="b-po" className={label}>
            PO number (optional)
          </Label>
          <Input
            id="b-po"
            className="font-mono"
            type="text"
            value={po}
            onChange={(e) => setPo(e.target.value)}
            placeholder="Printed on every invoice"
            disabled={!canEdit}
            maxLength={200}
          />
        </div>
        {canEdit ? (
          <div>
            <Button type="submit" intent="neutral" size="sm" disabled={busy}>
              Save details
            </Button>
          </div>
        ) : null}
      </form>
    </section>
  );
}
