import { Fragment, useEffect, useState, type FormEvent } from "react";
import { CreditCard, Download, FileText, Receipt } from "lucide-react";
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
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";

/** Where "contact us" goes. Pricing is agreed with each customer. */
const CONTACT_HREF =
  "mailto:support@dataspace.app?subject=Dataspace%20One%20pricing";
import {
  ConfirmReason,
  EmptyState,
  Loading,
  Notice,
  PageHead,
  StatTile,
} from "../components/ui";

/**
 * Billing & plan: what this workspace pays for, how much of it is in use,
 * and every invoice so far.
 *
 * Owners change the plan and cancel; admins add seats and keep the invoice
 * details current; auditors read. Who collects comes from the deployment's
 * payment provider -- manual by default, the dry-run gateway on a simulated
 * collection, a real one where one is wired in -- and the page says who it
 * is and whether a card can be stored on file where that answer matters.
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

export function Billing({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const isOwner = session.role === "owner";
  const isAdmin = isOwner || session.role === "admin";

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

  if (state.loading && !state.data) return <Loading />;
  if (state.error && !state.data)
    return (
      <>
        <PageHead title="Billing & plan" />
        <Notice>{state.error}</Notice>
      </>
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

  return (
    <>
      <PageHead
        title="Billing & plan"
        subtitle="What this workspace pays for, how much of it is in use, and every invoice so far. Owners change it; admins add seats; auditors can read."
        actions={
          <span className="muted" style={{ fontSize: 12.5 }}>
            Billed in INR · amounts exclude GST
          </span>
        }
      />

      {note ? (
        <div style={{ marginBottom: 16 }}>
          <Notice tone={note.tone}>{note.text}</Notice>
        </div>
      ) : null}

      {b.seats.near_cap && !b.pending_plan && !b.cancel_at_period_end ? (
        <div style={{ marginBottom: 16 }}>
          <Notice tone="warning">
            <div className="billing-actions" style={{ marginTop: 0 }}>
              <span>
                <strong>
                  {b.seats.left} device seat{b.seats.left === 1 ? "" : "s"}{" "}
                  left.
                </strong>{" "}
                Ask us for more seats before the next enrollment batch.
              </span>
              <span className="billing-spacer" />
              {isAdmin ? (
                <a className={buttonVariants({ variant: "outline", size: "sm" })} href={CONTACT_HREF}>
                  Contact us
                </a>
              ) : null}
            </div>
          </Notice>
        </div>
      ) : null}

      <div className="split-layout">
        <div className="split-main">
          <section className="card">
            <div className="billing-head">
              <div>
                <p className="eyebrow">Current plan</p>
                <div className="billing-plan-name">
                  {currentPlanTitle(b.plan, b.trial_of, b.plans)}{" "}
                  {hasPeriod ? (
                    <span className="muted">· {cycleLabel}</span>
                  ) : null}
                </div>
                <div className="billing-sub">{renewalLine(b)}</div>
              </div>
              <div className="billing-total-col">
                <span className="billing-total">Custom</span>
                <span className="billing-sub">
                  Pricing is agreed with Dataspace ·{" "}
                  <a href={CONTACT_HREF}>contact us</a>
                </span>
              </div>
            </div>

            <div className="billing-usage">
              <div className="billing-usage-row">
                <span>
                  <strong>{b.seats.used}</strong> of {b.seats.limit} device
                  seats in use
                </span>
                <span className="muted">{pct}%</span>
              </div>
              <div
                className="billing-bar"
                role="progressbar"
                aria-valuemin={0}
                aria-valuemax={b.seats.limit}
                aria-valuenow={b.seats.used}
                aria-label="Device seats in use"
              >
                <span
                  className={
                    b.seats.near_cap
                      ? "billing-bar-fill near-cap"
                      : "billing-bar-fill"
                  }
                  style={{ width: `${pct}%` }}
                />
              </div>
            </div>

            <div className="tile-row" style={{ marginBottom: 0 }}>
              <StatTile
                label="Device seats"
                value={`${b.seats.used}/${b.seats.limit}`}
                note={
                  current && current.max_devices > 0
                    ? `plan allows ${current.max_devices}`
                    : current
                      ? "unlimited devices on this plan"
                      : `${b.seats.left} left`
                }
                attention={b.seats.near_cap}
              />
              <StatTile
                label="Retention"
                value={retentionShown?.value ?? "—"}
                note={retentionShown?.note ?? "not readable"}
              />
              <StatTile label="Region" value={region.name} note={region.note} />
              <StatTile
                label={b.cancel_at_period_end ? "Ends" : "Period ends"}
                value={hasPeriod ? shortDate(b.period_ends_at) : "—"}
                note={
                  hasPeriod
                    ? b.pending_plan
                      ? `then ${planName(b.pending_plan, b.plans)}`
                      : b.cycle
                    : b.plan === "trial"
                      ? "no paid period yet"
                      : "no period"
                }
              />
            </div>

            {isAdmin ? (
              <div className="billing-actions">
                {isOwner ? (
                  <button
                    type="button"
                    className={buttonVariants({ variant: "default" })}
                    onClick={() => {
                      setChanging((c) => !c);
                      setCancelling(false);
                    }}
                    aria-expanded={changing}
                  >
                    Plans
                  </button>
                ) : null}
                <a className={buttonVariants({ variant: "outline" })} href={CONTACT_HREF}>
                  Contact us about seats
                </a>
                <span className="billing-spacer" />
                {isOwner && hasPeriod && !b.cancel_at_period_end ? (
                  <button
                    type="button"
                    className={buttonVariants({ variant: "destructive" })}
                    onClick={() => {
                      setCancelling((c) => !c);
                      setChanging(false);
                    }}
                    aria-expanded={cancelling}
                  >
                    Cancel subscription…
                  </button>
                ) : null}
                {isOwner && b.cancel_at_period_end ? (
                  <button
                    type="button"
                    className={buttonVariants({ variant: "outline" })}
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
                    Keep subscription
                  </button>
                ) : null}
              </div>
            ) : null}

            {cancelling && isOwner ? (
              <div style={{ marginTop: 14 }}>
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

        <div className="split-aside">
          <ProviderLedger ledger={ledger} />
          <PaymentMethod billing={b} canEdit={isAdmin} busy={busy} run={run} />
          <DetailsForm billing={b} canEdit={isAdmin} busy={busy} run={run} />
        </div>
      </div>
    </>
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
    <section className="card">
      <div className="billing-card-head">
        <h2 className="card-title">Plans</h2>
      </div>
      <div className="plan-grid">
        {b.plans.map((plan) => (
          <div
            key={plan.key}
            className={plan.key === b.plan ? "plan-card current" : "plan-card"}
          >
            <div className="plan-card-head">
              <span>{plan.name}</span>
              {plan.key === b.plan ? (
                <Badge className="badge" data-tone="info">
                  Current
                </Badge>
              ) : null}
            </div>
            <div className="plan-price">Custom pricing</div>
            <ul className="plan-features">
              {plan.features.map((f) => (
                <li key={f}>{f}</li>
              ))}
            </ul>
            {plan.key === b.plan ? (
              <button type="button" className={buttonVariants({ variant: "outline" })} disabled>
                Current plan
              </button>
            ) : (
              <a className={buttonVariants({ variant: "outline" })} href={CONTACT_HREF}>
                Contact us
              </a>
            )}
          </div>
        ))}
      </div>
      <span className="muted" style={{ fontSize: 12.5 }}>
        Pricing depends on your devices and what you use, so we agree it with
        you. Write to us to change plan or seats.
      </span>
    </section>
  );
}

function invoiceTone(status: BillingInvoice["status"]) {
  switch (status) {
    case "paid":
      return "good";
    case "open":
      return "warning";
    case "refunded":
      return "serious";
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

function Invoices({
  invoices,
  ledger,
}: {
  invoices: BillingInvoice[];
  ledger?: BillingLedgerPage;
}) {
  return (
    <section className="card">
      <div className="billing-card-head">
        <h2 className="card-title">
          <Receipt size={15} aria-hidden="true" /> Invoices
        </h2>
        {invoices.length > 0 ? (
          <a className={buttonVariants({ variant: "outline", size: "sm" })} href={BILLING_INVOICES_CSV}>
            <Download size={13} aria-hidden="true" /> Export CSV
          </a>
        ) : null}
      </div>
      {invoices.length === 0 ? (
        <EmptyState>
          No invoices yet. The first is issued when the workspace moves off the
          trial.
        </EmptyState>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Invoice</th>
                <th>Period</th>
                <th>Seats</th>
                <th>Amount</th>
                <th>Status</th>
                <th>Reference</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {invoices.map((inv) => {
                const lines = linesFor(ledger, inv.id);
                return (
                  <Fragment key={inv.id}>
                    <tr>
                      <td className="mono">{inv.number}</td>
                      <td className="muted">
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
                      <td>{inv.seats}</td>
                      <td className="mono">
                        {formatINR(inv.amount_paise, { decimals: true })}
                      </td>
                      <td>
                        <Badge
                          className="badge"
                          data-tone={invoiceTone(inv.status)}
                        >
                          <span className="badge-dot" aria-hidden="true" />
                          {inv.status.charAt(0).toUpperCase() +
                            inv.status.slice(1)}
                        </Badge>
                      </td>
                      <td className="mono muted">{inv.reference || "—"}</td>
                      <td>
                        {inv.pdf_url ? (
                          <a className={buttonVariants({ variant: "outline", size: "sm" })} href={inv.pdf_url}>
                            <FileText size={13} aria-hidden="true" /> PDF
                          </a>
                        ) : (
                          <button
                            type="button"
                            className={buttonVariants({ variant: "outline", size: "sm" })}
                            disabled
                            title="PDF not generated yet"
                          >
                            <FileText size={13} aria-hidden="true" /> PDF
                          </button>
                        )}
                      </td>
                    </tr>
                    {lines.length > 0 ? (
                      <tr className="invoice-lines-row">
                        <td colSpan={7} className="invoice-lines-cell">
                          <details>
                            <summary>
                              {lines.length} line
                              {lines.length === 1 ? " item" : " items"}
                            </summary>
                            <ul className="invoice-lines">
                              {lines.map((l) => (
                                <li key={`${l.product}-${l.feature}`}>
                                  <span className="mono muted">
                                    {l.product} · {l.feature}
                                  </span>
                                  <span className="mono muted">
                                    {l.endpoints}{" "}
                                    {l.endpoints === 1
                                      ? "endpoint"
                                      : "endpoints"}{" "}
                                    ×{" "}
                                    {formatINR(l.unit_paise, {
                                      decimals: true,
                                    })}
                                  </span>
                                  <span className="mono">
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
      <section className="card">
        <h2 className="card-title">Provider &amp; dunning</h2>
        <p className="billing-sub" style={{ marginTop: 10, marginBottom: 0 }}>
          The ledger is not readable on this deployment, so who collects and the
          dunning clock are not shown.
        </p>
      </section>
    );
  }
  const d = ledger.dunning;
  const prov = providerCopy(ledger.provider);

  return (
    <section className="card">
      <div className="billing-pm-head">
        <h2 className="card-title">Provider &amp; dunning</h2>
        <Badge className="badge" data-tone={dunningTone(d.state)}>
          <span className="badge-dot" aria-hidden="true" />
          {DUNNING_STATE_LABELS[d.state]}
        </Badge>
      </div>
      <p className="billing-sub" style={{ margin: "10px 0 12px" }}>
        <strong>{prov.name}</strong>
        <span className="mono muted"> · {ledger.provider}</span>
      </p>
      <p className="billing-sub" style={{ marginTop: 0, marginBottom: 12 }}>
        {prov.note}
      </p>
      <dl className="ledger-kv">
        <div>
          <dt>State</dt>
          <dd>{dunningDetail(d)}</dd>
        </div>
        <div>
          <dt>Metered this period</dt>
          <dd>
            {ledger.metering.lines.length === 0
              ? "none"
              : `${ledger.metering.lines.length} metered feature${ledger.metering.lines.length === 1 ? "" : "s"}`}
          </dd>
        </div>
        <div>
          <dt>Latest invoices</dt>
          <dd>
            {ledger.invoices.length === 0
              ? "none yet"
              : `${ledger.invoices.length} shown, newest ${shortDate(ledger.invoices[0]!.created_at)}`}
          </dd>
        </div>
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
    <section className="card">
      <div className="billing-pm-head">
        <h2 className="card-title">
          <CreditCard size={15} aria-hidden="true" /> Payment method
        </h2>
        <Badge
          className="badge"
          data-tone={pm.kind === "none" ? "neutral" : "good"}
        >
          <span className="badge-dot" aria-hidden="true" />
          {pm.kind === "card"
            ? "Card on file"
            : pm.kind === "invoice"
              ? "Invoice billing"
              : "None"}
        </Badge>
      </div>
      <p className="billing-sub" style={{ margin: "10px 0 12px" }}>
        {pm.kind === "card" && pm.card_last4 ? (
          <>
            <span className="mono">•••• {pm.card_last4}</span>
            {pm.card_expiry ? ` · expires ${pm.card_expiry}` : ""}
          </>
        ) : (
          <>
            No payment provider is connected (the deployment runs{" "}
            {providerCopy(pm.provider).name}). Invoices are recorded as open and
            settled manually against their number; nothing is charged
            automatically.
          </>
        )}
      </p>
      {canEdit ? (
        <div className="billing-actions" style={{ marginTop: 0 }}>
          {pm.provider !== "manual" ? (
            <button
              type="button"
              className={buttonVariants({ variant: "outline", size: "sm" })}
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
            </button>
          ) : null}
          {pm.kind === "invoice" ? (
            <button
              type="button"
              className={buttonVariants({ variant: "outline", size: "sm" })}
              disabled={busy}
              onClick={() => setKind("none")}
            >
              Stop invoice billing
            </button>
          ) : (
            <button
              type="button"
              className={buttonVariants({ variant: "outline", size: "sm" })}
              disabled={busy || !allowed}
              title={
                allowed
                  ? undefined
                  : "Available on yearly Team and on Enterprise"
              }
              onClick={() => setKind("invoice")}
            >
              Switch to invoice billing
            </button>
          )}
        </div>
      ) : null}
      <p className="billing-sub" style={{ margin: "12px 0 0" }}>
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

  return (
    <section className="card">
      <h2 className="card-title">Billing details</h2>
      <form onSubmit={save}>
        <div className="field">
          <label htmlFor="b-name">Legal name</label>
          <Input
            id="b-name"
            type="text"
            value={legalName}
            onChange={(e) => setLegalName(e.target.value)}
            disabled={!canEdit}
            maxLength={200}
          />
        </div>
        <div className="field">
          <label htmlFor="b-gst">GSTIN</label>
          <Input
            id="b-gst"
            className="input mono"
            type="text"
            value={gstin}
            onChange={(e) => setGstin(e.target.value)}
            disabled={!canEdit}
            maxLength={200}
          />
        </div>
        <div className="field">
          <label htmlFor="b-email">Invoices go to</label>
          <Input
            id="b-email"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            disabled={!canEdit}
          />
        </div>
        <div className="field">
          <label htmlFor="b-po">PO number (optional)</label>
          <Input
            id="b-po"
            className="input mono"
            type="text"
            value={po}
            onChange={(e) => setPo(e.target.value)}
            placeholder="Printed on every invoice"
            disabled={!canEdit}
            maxLength={200}
          />
        </div>
        {canEdit ? (
          <button type="submit" className={buttonVariants({ variant: "outline" })} disabled={busy}>
            Save details
          </button>
        ) : null}
      </form>
    </section>
  );
}
