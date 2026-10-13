import { useEffect, useState, type FormEvent } from "react";
import { CreditCard, Download, FileText, Receipt } from "lucide-react";
import {
  api,
  type BillingInvoice,
  type BillingPlan,
  type BillingSummary,
  type RetentionResponse,
  type SessionInfo,
} from "../lib/api";
import {
  BILLING_INVOICES_CSV,
  SEAT_STEP,
  classifyChange,
  ctaLabel,
  formatINR,
  invoiceBillingAllowed,
  periodLabel,
  periodMonths,
  perSeatPaise,
  planChangeConfirm,
  planName,
  regionLabel,
  renewalLine,
  shortDate,
  usedPercent,
} from "../lib/billing";
import { useAsync } from "../lib/useAsync";
import {
  ConfirmReason,
  EmptyState,
  Loading,
  Notice,
  PageHead,
  Segmented,
  StatTile,
} from "../components/ui";

/**
 * Billing & plan: what this workspace pays for, how much of it is in use,
 * and every invoice so far.
 *
 * Owners change the plan and cancel; admins add seats and keep the invoice
 * details current; auditors read. There is no payment processor behind any
 * of it -- the ledger is real, the collection is manual -- and the page says
 * so where the board had a card on file.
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
}

export function Billing({
  session,
  onUnauthenticated,
  onPlanChanged,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
  /** Re-reads the account state: paying for an ended trial lifts the
   *  read-only banner now rather than at the next minute's poll. */
  onPlanChanged?: () => void;
}) {
  const isOwner = session.role === "owner";
  const isAdmin = isOwner || session.role === "admin";

  const state = useAsync<Loaded>(
    async () => {
      const [billing, invoices, retention] = await Promise.all([
        api.billing(),
        api.billingInvoices(),
        // Retention is one of the four tiles. Its endpoint is open to every
        // role, but a failure there must not take the whole page down.
        api.retention().catch(() => undefined),
      ]);
      return { billing, invoices, retention };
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

  const addSeats = () =>
    run(
      () => api.addSeats(SEAT_STEP),
      () => ({
        text: `Added ${SEAT_STEP} seats. They are billed from the next invoice at the plan's rate.`,
        tone: "success",
      }),
    );

  if (state.loading && !state.data) return <Loading />;
  if (state.error && !state.data) return <Notice>{state.error}</Notice>;
  if (!state.data) return null;

  const { billing: b, invoices, retention } = state.data;
  const current = b.plans.find((p) => p.key === b.plan);
  const pct = usedPercent(b.seats.used, b.seats.limit);
  const cycleLabel = b.cycle === "yearly" ? "billed yearly" : "billed monthly";
  const hasPeriod = !!b.period_ends_at && b.plan !== "cancelled";
  const region = regionLabel(b.region);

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
                Add seats before the next enrollment batch.
              </span>
              <span className="billing-spacer" />
              {isAdmin ? (
                <button
                  type="button"
                  className="button button-small"
                  onClick={addSeats}
                  disabled={busy}
                >
                  Add {SEAT_STEP} seats
                </button>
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
                  {planName(b.plan, b.plans)}{" "}
                  {b.plan === "trial" && b.trial_of ? (
                    <span className="muted">
                      · of {planName(b.trial_of, b.plans)}
                    </span>
                  ) : null}{" "}
                  {hasPeriod ? (
                    <span className="muted">· {cycleLabel}</span>
                  ) : null}
                </div>
                <div className="billing-sub">{renewalLine(b)}</div>
              </div>
              <div className="billing-total-col">
                <span className="billing-total">
                  {b.totals.custom
                    ? "Custom"
                    : b.plan === "trial" || b.plan === "cancelled"
                      ? "₹0"
                      : `${formatINR(b.totals.monthly_paise)} / mo`}
                </span>
                <span className="billing-sub">
                  {b.totals.custom
                    ? "Priced per contract"
                    : hasPeriod
                      ? `${b.seats.limit} seats × ${formatINR(b.totals.per_seat_paise)} / month`
                      : `${b.seats.limit} seats included`}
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
                value={
                  retention
                    ? retention.retention.event_days % 365 === 0
                      ? `${retention.retention.event_days / 365} yr`
                      : `${retention.retention.event_days} d`
                    : "—"
                }
                note={
                  retention
                    ? retention.retention.is_default
                      ? "shipped default"
                      : "events, configured"
                    : "not readable"
                }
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
                    className="button button-primary"
                    onClick={() => {
                      setChanging((c) => !c);
                      setCancelling(false);
                    }}
                    aria-expanded={changing}
                  >
                    Change plan
                  </button>
                ) : null}
                {b.plan !== "cancelled" ? (
                  <button
                    type="button"
                    className="button"
                    onClick={addSeats}
                    disabled={busy}
                  >
                    Add seats
                  </button>
                ) : null}
                <span className="billing-spacer" />
                {isOwner && hasPeriod && !b.cancel_at_period_end ? (
                  <button
                    type="button"
                    className="button button-danger"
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
                    className="button"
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

          {changing && isOwner ? (
            <ChangePlan
              billing={b}
              busy={busy}
              onDone={() => {
                setChanging(false);
                onPlanChanged?.();
              }}
              run={run}
            />
          ) : null}

          <Invoices invoices={invoices} />
        </div>

        <div className="split-aside">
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

function ChangePlan({
  billing: b,
  busy,
  onDone,
  run,
}: {
  billing: BillingSummary;
  busy: boolean;
  onDone: () => void;
  run: Runner;
}) {
  const [cycle, setCycle] = useState<"monthly" | "yearly">(b.cycle);
  // The plan picked and waiting for the owner to confirm what it costs.
  const [pending, setPending] = useState<BillingPlan | null>(null);
  const confirm = pending ? planChangeConfirm(b, pending, cycle) : null;

  const pick = (plan: BillingPlan) => {
    if (planChangeConfirm(b, plan, cycle)) {
      setPending(plan);
      return;
    }
    send(plan);
  };

  const send = (plan: BillingPlan) => {
    const kind = classifyChange(b.plan, plan, b.plans);
    void run(
      () => api.changePlan({ plan: plan.key, cycle }),
      (r) => {
        onDone();
        if ((r as { result?: string }).result === "contact_sales") {
          return {
            text: (r as { message: string }).message,
            tone: "success",
          };
        }
        if (kind === "downgrade") {
          return {
            text: `Scheduled: ${plan.name} from the end of the current period. Nothing changes until then.`,
            tone: "warning",
          };
        }
        return {
          text: `Now on ${plan.name}, ${cycle}. A new period started today and its invoice is in the list below.`,
          tone: "success",
        };
      },
    );
  };

  return (
    <section className="card">
      <div className="billing-card-head">
        <h2 className="card-title">Change plan</h2>
        <Segmented
          value={cycle}
          onChange={(c) => {
            setCycle(c);
            setPending(null);
          }}
          label="Billing cycle"
          kind="tabs"
          options={[
            { value: "monthly", label: "Monthly" },
            { value: "yearly", label: "Yearly · 2 months free" },
          ]}
        />
      </div>
      <div className="plan-grid">
        {b.plans.map((plan) => {
          const kind = classifyChange(b.plan, plan, b.plans);
          const sameCycle = plan.key === b.plan && cycle === b.cycle;
          const per = perSeatPaise(plan, cycle);
          return (
            <div
              key={plan.key}
              className={
                plan.key === b.plan ? "plan-card current" : "plan-card"
              }
            >
              <div className="plan-card-head">
                <span>{plan.name}</span>
                {plan.key === b.plan ? (
                  <span className="badge" data-tone="info">
                    Current
                  </span>
                ) : null}
              </div>
              <div className="plan-price">
                {plan.custom ? (
                  "Custom"
                ) : (
                  <>
                    {formatINR(per)}
                    <span className="muted"> / device / mo</span>
                  </>
                )}
              </div>
              <ul className="plan-features">
                {plan.features.map((f) => (
                  <li key={f}>{f}</li>
                ))}
              </ul>
              <button
                type="button"
                className="button"
                disabled={busy || sameCycle}
                onClick={() => pick(plan)}
              >
                {kind === "current"
                  ? cycle === b.cycle
                    ? "Current plan"
                    : `Switch to ${cycle}`
                  : ctaLabel(kind)}
              </button>
            </div>
          );
        })}
      </div>
      {pending && confirm ? (
        <div
          className="notice notice-warning confirm-inline"
          role="alertdialog"
        >
          <strong>{confirm.title}</strong>
          {confirm.lines.map((l) => (
            <span key={l}>{l}</span>
          ))}
          <div className="confirm-inline-row">
            <button
              type="button"
              className="button button-small button-primary"
              disabled={busy}
              autoFocus
              onClick={() => {
                const plan = pending;
                setPending(null);
                send(plan);
              }}
            >
              {busy ? "Working…" : confirm.confirmLabel}
            </button>
            <button
              type="button"
              className="button button-small"
              disabled={busy}
              onClick={() => setPending(null)}
            >
              Not now
            </button>
          </div>
        </div>
      ) : null}
      <span className="muted" style={{ fontSize: 12.5 }}>
        Upgrades apply now: a new period starts today and its invoice is issued.
        Downgrades apply at the end of the current period; nothing is deleted. A
        paid year cannot be shortened to monthly before it ends.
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

function Invoices({ invoices }: { invoices: BillingInvoice[] }) {
  return (
    <section className="card">
      <div className="billing-card-head">
        <h2 className="card-title">
          <Receipt size={15} aria-hidden="true" /> Invoices
        </h2>
        {invoices.length > 0 ? (
          <a className="button button-small" href={BILLING_INVOICES_CSV}>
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
                <th></th>
              </tr>
            </thead>
            <tbody>
              {invoices.map((inv) => (
                <tr key={inv.id}>
                  <td className="mono">{inv.number}</td>
                  <td className="muted">
                    {periodLabel(
                      inv.period_start,
                      inv.status === "trial"
                        ? "trial"
                        : periodMonths(inv.period_start, inv.period_end) >= 12
                          ? "yearly"
                          : "monthly",
                    )}
                  </td>
                  <td>{inv.seats}</td>
                  <td className="mono">
                    {formatINR(inv.amount_paise, { decimals: true })}
                  </td>
                  <td>
                    <span className="badge" data-tone={invoiceTone(inv.status)}>
                      <span className="badge-dot" aria-hidden="true" />
                      {inv.status.charAt(0).toUpperCase() + inv.status.slice(1)}
                    </span>
                  </td>
                  <td>
                    {inv.pdf_url ? (
                      <a className="button button-small" href={inv.pdf_url}>
                        <FileText size={13} aria-hidden="true" /> PDF
                      </a>
                    ) : (
                      <button
                        type="button"
                        className="button button-small"
                        disabled
                        title="PDF not generated yet"
                      >
                        <FileText size={13} aria-hidden="true" /> PDF
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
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
        <span
          className="badge"
          data-tone={pm.kind === "none" ? "neutral" : "good"}
        >
          <span className="badge-dot" aria-hidden="true" />
          {pm.kind === "card"
            ? "Card on file"
            : pm.kind === "invoice"
              ? "Invoice billing"
              : "None"}
        </span>
      </div>
      <p className="billing-sub" style={{ margin: "10px 0 12px" }}>
        {pm.kind === "card" && pm.card_last4 ? (
          <>
            <span className="mono">•••• {pm.card_last4}</span>
            {pm.card_expiry ? ` · expires ${pm.card_expiry}` : ""}
          </>
        ) : (
          <>
            No payment provider is connected (provider: {pm.provider}). Invoices
            are recorded as open and settled manually against their number;
            nothing is charged automatically.
          </>
        )}
      </p>
      {canEdit ? (
        <div className="billing-actions" style={{ marginTop: 0 }}>
          <button
            type="button"
            className="button button-small"
            disabled
            title="No payment provider is connected yet"
          >
            Update card
          </button>
          {pm.kind === "invoice" ? (
            <button
              type="button"
              className="button button-small"
              disabled={busy}
              onClick={() => setKind("none")}
            >
              Stop invoice billing
            </button>
          ) : (
            <button
              type="button"
              className="button button-small"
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
          <input
            id="b-name"
            className="input"
            type="text"
            value={legalName}
            onChange={(e) => setLegalName(e.target.value)}
            disabled={!canEdit}
            maxLength={200}
          />
        </div>
        <div className="field">
          <label htmlFor="b-gst">GSTIN</label>
          <input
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
          <input
            id="b-email"
            className="input"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            disabled={!canEdit}
          />
        </div>
        <div className="field">
          <label htmlFor="b-po">PO number (optional)</label>
          <input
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
          <button type="submit" className="button" disabled={busy}>
            Save details
          </button>
        ) : null}
      </form>
    </section>
  );
}
