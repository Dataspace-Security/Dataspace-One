import { useEffect, useState, type ReactNode } from "react";
import { X } from "lucide-react";
import { absoluteTime } from "../../lib/format";
import { useAsync } from "../../lib/useAsync";
import {
  enterError,
  platformApi,
  SUPPORT_NOT_GRANTED,
} from "../../lib/platformApi";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import { Hint } from "@/components/ui/hint";
import {
  buildPricing,
  effectivePerDevice,
  featureLabel,
  featureOn,
  money,
  pricingFormFrom,
  tenantStatus,
  type FeaturePrice,
  type PlatformTenantDetail,
  type PricingForm,
} from "../../lib/platform";
import {
  ConfirmButton,
  ConfirmReason,
  LoadError,
  Loading,
  Notice,
  Sheet,
  Switch,
} from "../../components/ui";

const PLAN_KEYS = ["trial", "starter", "team", "enterprise", "cancelled"];
/** The suspension's tooltips (SuspendTenant, UnsuspendTenant, SignInAllowed).
 *  The reason is a label only: a "legal request" suspension writes no row to
 *  legal_holds, so the retention purges carry on; and reinstating clears
 *  suspended_at only, not a dunning step that suspends on its own. */
export const SUSPEND_HINT =
  "Opens a choice of reason, then suspending stops everyone except the workspace's owners signing in until it is reinstated.";
export const SUSPEND_REASON_HINT =
  "This is only the reason the owners are shown: choosing Legal request does not stop retention deleting the workspace's data, which only a legal hold set by its own owner does.";
export const REINSTATE_HINT =
  "Clears this suspension, but if an unpaid bill has also run its dunning clock to suspension, the workspace stays suspended until the payment recovers.";

const SUSPEND_REASONS = [
  { value: "non_payment", label: "Non-payment" },
  { value: "terms", label: "Breach of terms" },
  // Stored as legal_hold, labelled apart from the owner-set retention hold.
  { value: "legal_hold", label: "Legal request" },
];

/**
 * One workspace's controls: everything the operator can change about it, each
 * through the platform API, each written to the platform audit log under the
 * operator's own address. Entering the workspace is here too, behind a reason
 * the workspace's owners can read.
 */
export function TenantSheet({
  slug,
  onClose,
  onChanged,
  onSignedOut,
}: {
  slug: string;
  onClose: () => void;
  onChanged: () => void;
  onSignedOut: () => void;
}) {
  const detail = useAsync(() => platformApi.tenant(slug), [slug], {
    onUnauthenticated: onSignedOut,
  });
  const catalogue = useAsync(() => platformApi.catalogue(), [], {
    onUnauthenticated: onSignedOut,
  });
  const [message, setMessage] = useState<
    { tone: "success" | "error"; text: string } | undefined
  >();
  const [busy, setBusy] = useState(false);

  /** Runs one change, reports it, and refreshes both the sheet and the list. */
  const act = async (done: string, change: () => Promise<unknown>) => {
    setBusy(true);
    setMessage(undefined);
    try {
      await change();
      setMessage({ tone: "success", text: done });
      detail.reload();
      onChanged();
    } catch (err) {
      setMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "That did not work",
      });
    } finally {
      setBusy(false);
    }
  };

  const t = detail.data;
  const status = t ? tenantStatus(t) : undefined;

  return (
    <Sheet
      label={`Workspace ${slug}`}
      panelClassName="triage-aside platform-sheet sm:max-w-[820px] sm:w-[820px]"
      onClose={onClose}
    >
      <div className="triage-aside-head">
        <div className="triage-aside-topline">
          <span className="mono">{slug}</span>
          <button
            type="button"
            className={buttonVariants({ variant: "outline", size: "icon-sm" })}
            onClick={onClose}
            aria-label="Close workspace panel"
          >
            <X size={14} strokeWidth={2.25} aria-hidden="true" />
          </button>
        </div>
        <h2 className="platform-sheet-title">{t?.name ?? slug}</h2>
        {t && status ? (
          <p className="muted" style={{ margin: 0 }}>
            {status.label}
            {status.label.toLowerCase() === t.plan
              ? ""
              : ` · ${t.plan} plan`}, {t.cycle} billing · {t.devices} of{" "}
            {t.seat_limit} devices · {t.users} members · created{" "}
            {absoluteTime(t.created_at)}
          </p>
        ) : null}
      </div>

      <div className="triage-aside-body">
        {message ? (
          <Notice tone={message.tone === "success" ? "success" : "error"}>
            {message.text}
          </Notice>
        ) : null}
        {detail.error ? (
          <LoadError
            message={detail.error}
            onRetry={detail.reload}
            stale={!!t}
          />
        ) : null}
        {!t ? (
          detail.loading ? (
            <Loading />
          ) : null
        ) : (
          <>
            <Subscription t={t} busy={busy} act={act} />
            <TrialExtension t={t} busy={busy} act={act} />
            <Pricing
              t={t}
              list={catalogue.data?.features ?? []}
              busy={busy}
              act={act}
            />
            <Features t={t} busy={busy} act={act} />
            <Residency t={t} busy={busy} act={act} />
            <Account t={t} busy={busy} act={act} />
            <Support t={t} busy={busy} />
          </>
        )}
      </div>
    </Sheet>
  );
}

type Act = (done: string, change: () => Promise<unknown>) => Promise<void>;

function Section({
  title,
  note,
  children,
}: {
  title: string;
  note?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="platform-block">
      <h3 className="card-title">{title}</h3>
      {note ? <p className="tile-note">{note}</p> : null}
      {children}
    </section>
  );
}

/* --- Subscription -------------------------------------------------------- */

function Subscription({
  t,
  busy,
  act,
}: {
  t: PlatformTenantDetail;
  busy: boolean;
  act: Act;
}) {
  const [plan, setPlan] = useState(t.plan);
  const [cycle, setCycle] = useState(t.cycle);
  const [seats, setSeats] = useState(String(t.seat_limit));
  useEffect(() => {
    setPlan(t.plan);
    setCycle(t.cycle);
    setSeats(String(t.seat_limit));
  }, [t.plan, t.cycle, t.seat_limit]);

  const seatCount = Number(seats);
  const seatsOk =
    seats.trim() !== "" && Number.isInteger(seatCount) && seatCount >= 0;
  const changed =
    plan !== t.plan || cycle !== t.cycle || seatCount !== t.seat_limit;
  const eff = effectivePerDevice(
    { plan, cycle, custom_prices: t.custom_prices },
    t.plans,
  );

  return (
    <Section
      title="Subscription"
      note="No payment is taken here and no invoice is issued: the next billing pass invoices what the workspace now is, at its negotiated price when it has one."
    >
      <div className="platform-form-row">
        <div className="field">
          <label htmlFor="sub-plan">Plan</label>
          <Select value={plan} onValueChange={setPlan}>
            <SelectTrigger id="sub-plan">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {PLAN_KEYS.map((k) => (
                <SelectItem key={k} value={k}>
                  {k}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="field">
          <label htmlFor="sub-cycle">Billing cycle</label>
          <Select value={cycle} onValueChange={(v) => setCycle(v)}>
            <SelectTrigger id="sub-cycle">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="monthly">monthly</SelectItem>
              <SelectItem value="yearly">yearly</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="field">
          <label htmlFor="sub-seats">Device limit</label>
          <Input
            id="sub-seats"
            inputMode="numeric"
            value={seats}
            onChange={(e) => setSeats(e.target.value)}
          />
        </div>
      </div>
      <p className="tile-note">
        {eff
          ? `Charged ${money(eff.paise)} per device per month${eff.negotiated ? " (negotiated)" : " (list price)"}.`
          : "No per-device price for this plan; set a negotiated price below to invoice it."}
      </p>
      <div className="platform-actions">
        <button
          type="button"
          className={buttonVariants({ variant: "default", size: "sm" })}
          disabled={busy || !changed || !seatsOk}
          onClick={() =>
            void act("Subscription saved.", () =>
              platformApi.setPlan(t.slug, {
                plan,
                cycle,
                seat_limit: seatCount,
              }),
            )
          }
        >
          Save subscription
        </button>
      </div>
    </Section>
  );
}

/* --- Trial extension ------------------------------------------------------ */

/** The days an operator can choose from; any 1-90 is accepted by the API. */
const TRIAL_DAYS = [7, 14, 30];

/**
 * More trial time for a workspace on a trial (live or ended) or one that
 * cancelled: the days are added to the later of today and its current trial
 * end, and a console that went read-only when the trial ended is writable
 * again. A paying workspace is not offered it. Needs a reason; audited.
 */
export function TrialExtension({
  t,
  busy,
  act,
}: {
  t: PlatformTenantDetail;
  busy: boolean;
  act: Act;
}) {
  const [days, setDays] = useState(14);
  const [reason, setReason] = useState("");
  if (t.plan !== "trial" && t.plan !== "cancelled") return null;
  // A trial with no end date has nothing to extend; the server refuses it.
  if (t.plan === "trial" && !t.trial_ends_at) return null;
  const ended =
    !!t.trial_ends_at && new Date(t.trial_ends_at).getTime() <= Date.now();
  const status =
    t.plan === "cancelled"
      ? "Cancelled."
      : t.trial_ends_at
        ? `${ended ? "Trial ended" : "Trial ends"} ${absoluteTime(t.trial_ends_at)}.`
        : "";
  return (
    <Section
      title="Trial"
      note={`${status ? status + " " : ""}Extending adds the days to the later of today and the current end, and makes a read-only console writable again.`}
    >
      <div className="platform-form-row">
        <div className="field">
          <label htmlFor="trial-days">Extend by</label>
          <Select
            value={String(days)}
            onValueChange={(v) => setDays(Number(v))}
          >
            <SelectTrigger id="trial-days">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {TRIAL_DAYS.map((d) => (
                <SelectItem key={d} value={String(d)}>
                  {d} days
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="field">
          <label htmlFor="trial-reason">Reason</label>
          <Input
            id="trial-reason"
            value={reason}
            placeholder="e.g. customer still evaluating"
            onChange={(e) => setReason(e.target.value)}
          />
        </div>
      </div>
      <div className="platform-actions">
        <button
          type="button"
          className={buttonVariants({ variant: "default", size: "sm" })}
          disabled={busy || !reason.trim()}
          onClick={() =>
            void act(`Trial extended by ${days} days.`, async () => {
              await platformApi.extendTrial(t.slug, days, reason.trim());
              setReason(""); // only once it worked: a refused one keeps it
            })
          }
        >
          Extend trial
        </button>
      </div>
    </Section>
  );
}

/* --- Negotiated pricing --------------------------------------------------- */

function Pricing({
  t,
  list,
  busy,
  act,
}: {
  t: PlatformTenantDetail;
  list: FeaturePrice[];
  busy: boolean;
  act: Act;
}) {
  const [form, setForm] = useState<PricingForm>(() =>
    pricingFormFrom(t.custom_prices),
  );
  const [error, setError] = useState<string | undefined>();
  useEffect(() => {
    setForm(pricingFormFrom(t.custom_prices));
  }, [t.custom_prices]);

  const listPlan = t.plans.find((p) => p.key === t.plan);
  const listFor = (product: string, feature: string) =>
    list.find((f) => f.product === product && f.feature === feature)
      ?.price_paise;

  const save = () => {
    const built = buildPricing(form);
    if (!built.ok) {
      setError(built.error);
      return;
    }
    setError(undefined);
    void act(
      Object.keys(built.body).length === 0
        ? "No negotiated prices: this workspace is at list price."
        : "Negotiated prices saved.",
      () => platformApi.setPricing(t.slug, built.body),
    );
  };

  return (
    <Section
      title="Negotiated pricing"
      note="Replaces the list price for this workspace alone. Every other workspace, and every new one, is still charged the list price. Leave a field empty to keep the list price."
    >
      {error ? <Notice>{error}</Notice> : null}
      <div className="platform-form-row">
        <div className="field">
          <label htmlFor="pr-monthly">Per device, billed monthly (₹)</label>
          <Input
            id="pr-monthly"
            inputMode="decimal"
            value={form.monthly}
            placeholder={
              listPlan && !listPlan.custom
                ? `${money(listPlan.monthly_paise)} list`
                : "no list price"
            }
            onChange={(e) => setForm({ ...form, monthly: e.target.value })}
          />
        </div>
        <div className="field">
          <label htmlFor="pr-yearly">Per device, billed yearly (₹)</label>
          <Input
            id="pr-yearly"
            inputMode="decimal"
            value={form.yearly}
            placeholder={
              listPlan && !listPlan.custom
                ? `${money(listPlan.yearly_paise)} list`
                : "no list price"
            }
            onChange={(e) => setForm({ ...form, yearly: e.target.value })}
          />
        </div>
      </div>

      {Object.entries(t.entitlements).map(([product, ent]) =>
        ent.paid_features.length === 0 ? null : (
          <div key={product}>
            <h4 className="platform-subhead">
              Add-on features, per device per month · {product}
            </h4>
            <div className="platform-form-row">
              {ent.paid_features.map((feature) => {
                const key = `${product}/${feature}`;
                const listPaise = listFor(product, feature);
                return (
                  <div className="field" key={key}>
                    <label htmlFor={`pr-${key}`}>{featureLabel(key)} (₹)</label>
                    <Input
                      id={`pr-${key}`}
                      inputMode="decimal"
                      value={form.features[key] ?? ""}
                      placeholder={
                        listPaise !== undefined
                          ? `${money(listPaise)} list`
                          : "list price"
                      }
                      onChange={(e) =>
                        setForm({
                          ...form,
                          features: { ...form.features, [key]: e.target.value },
                        })
                      }
                    />
                  </div>
                );
              })}
            </div>
          </div>
        ),
      )}

      <div className="field">
        <label htmlFor="pr-note">
          Note (private: contract reference, why the discount)
        </label>
        <Input
          id="pr-note"
          maxLength={500}
          value={form.note}
          onChange={(e) => setForm({ ...form, note: e.target.value })}
        />
      </div>
      <div className="platform-actions">
        <button
          type="button"
          className={buttonVariants({ variant: "default", size: "sm" })}
          disabled={busy}
          onClick={save}
        >
          Save prices
        </button>
        {t.negotiated ? (
          <ConfirmButton
            className={buttonVariants({ variant: "outline", size: "sm" })}
            label="Return to list prices"
            armedLabel="Confirm: list prices"
            disabled={busy}
            onConfirm={() =>
              void act("Returned to list prices.", () =>
                platformApi.clearPricing(t.slug),
              )
            }
          />
        ) : null}
      </div>
    </Section>
  );
}

/* --- Features and seats --------------------------------------------------- */

function Features({
  t,
  busy,
  act,
}: {
  t: PlatformTenantDetail;
  busy: boolean;
  act: Act;
}) {
  return (
    <Section
      title="Features"
      note={
        t.trial_live
          ? "This workspace is on a live trial, so every feature is on for it and these switches are locked. Move the plan off the trial to grant features one by one. A feature the whole platform has switched off stays off."
          : "Paid add-ons this workspace may switch on, per product. A feature the whole platform has switched off stays off whatever is granted here."
      }
    >
      {Object.entries(t.entitlements).map(([product, ent]) => (
        <div key={product} className="platform-feature-group">
          <h4 className="platform-subhead">
            {product === "dlp" ? "DLP" : "Patcher"}
          </h4>
          {ent.paid_features.length === 0 ? (
            <p className="muted">No paid add-ons.</p>
          ) : (
            <div className="platform-switches">
              {ent.paid_features.map((feature) => {
                const on = featureOn(t, product, feature);
                return (
                  <Switch
                    key={feature}
                    checked={on}
                    disabled={busy || t.trial_live}
                    title={
                      t.trial_live
                        ? "On for the whole trial; move the plan off the trial to grant features one by one."
                        : undefined
                    }
                    label={featureLabel(`${product}/${feature}`)}
                    onChange={(next) =>
                      void act(
                        `${featureLabel(`${product}/${feature}`)} ${next ? "granted" : "revoked"}.`,
                        () =>
                          next
                            ? platformApi.grant(t.slug, product, feature)
                            : platformApi.revoke(t.slug, product, feature),
                      )
                    }
                  />
                );
              })}
            </div>
          )}
        </div>
      ))}
    </Section>
  );
}

/* --- Data residency ------------------------------------------------------- */

function Residency({
  t,
  busy,
  act,
}: {
  t: PlatformTenantDetail;
  busy: boolean;
  act: Act;
}) {
  const [region, setRegion] = useState(t.data_residency);
  useEffect(() => setRegion(t.data_residency), [t.data_residency]);
  return (
    <Section
      title="Data residency"
      note={`Where this workspace's stored objects may live. Its home region is ${t.region}; empty means the deployment's home region.`}
    >
      <div className="platform-form-row">
        <div className="field">
          <label htmlFor="res-region">Pinned region</label>
          <Input
            id="res-region"
            className="input mono"
            value={region}
            placeholder="e.g. ap-south-1"
            onChange={(e) => setRegion(e.target.value.trim())}
          />
        </div>
      </div>
      <div className="platform-actions">
        <button
          type="button"
          className={buttonVariants({ variant: "outline", size: "sm" })}
          disabled={busy || region === t.data_residency}
          onClick={() =>
            void act(
              region ? `Pinned to ${region}.` : "Residency pin cleared.",
              () => platformApi.setResidency(t.slug, region),
            )
          }
        >
          Save residency
        </button>
      </div>
    </Section>
  );
}

/* --- Suspension ----------------------------------------------------------- */

function Account({
  t,
  busy,
  act,
}: {
  t: PlatformTenantDetail;
  busy: boolean;
  act: Act;
}) {
  const [reason, setReason] = useState("non_payment");
  const [confirming, setConfirming] = useState(false);

  if (t.suspended) {
    return (
      <Section
        title="Account"
        note={`Suspended ${t.suspended_at ? absoluteTime(t.suspended_at) : ""} for ${(SUSPEND_REASONS.find((r) => r.value === t.suspended_reason)?.label ?? t.suspended_reason.replace(/_/g, " ")).toLowerCase()}. Members are shown that reason.`}
      >
        <div className="platform-actions">
          <Hint text={REINSTATE_HINT}>
            <span className="inline-flex" tabIndex={busy ? 0 : undefined}>
              <button
                type="button"
                className={buttonVariants({ variant: "default", size: "sm" })}
                disabled={busy}
                onClick={() =>
                  void act("Workspace reinstated.", () =>
                    platformApi.unsuspend(t.slug),
                  )
                }
              >
                Reinstate workspace
              </button>
            </span>
          </Hint>
        </div>
      </Section>
    );
  }
  return (
    <Section
      title="Account"
      note="Suspending stops members using the workspace until it is reinstated. They are shown the reason you pick."
    >
      {confirming ? (
        <div className="platform-form-row">
          <div className="field">
            <label htmlFor="sus-reason">Reason shown to the owners</label>
            <Select value={reason} onValueChange={setReason}>
              <Hint text={SUSPEND_REASON_HINT}>
                <SelectTrigger id="sus-reason">
                  <SelectValue />
                </SelectTrigger>
              </Hint>
              <SelectContent>
                  {SUSPEND_REASONS.map((r) => (
                    <SelectItem key={r.value} value={r.value}>
                      {r.label}
                    </SelectItem>
                  ))}
              </SelectContent>
            </Select>
          </div>
          <div className="platform-actions">
            <button
              type="button"
              className={buttonVariants({ variant: "destructive", size: "sm" })}
              disabled={busy}
              onClick={() =>
                void act("Workspace suspended.", () =>
                  platformApi.suspend(t.slug, reason),
                ).then(() => setConfirming(false))
              }
            >
              Suspend {t.name}
            </button>
            <button
              type="button"
              className={buttonVariants({ variant: "outline", size: "sm" })}
              onClick={() => setConfirming(false)}
            >
              Cancel
            </button>
          </div>
        </div>
      ) : (
        <div className="platform-actions">
          <Hint text={SUSPEND_HINT}>
            <span className="inline-flex" tabIndex={busy ? 0 : undefined}>
              <button
                type="button"
                className={buttonVariants({
                  variant: "destructive",
                  size: "sm",
                })}
                disabled={busy}
                onClick={() => setConfirming(true)}
              >
                Suspend workspace…
              </button>
            </span>
          </Hint>
        </div>
      )}
    </Section>
  );
}

/* --- Support access ------------------------------------------------------- */

function Support({ t, busy }: { t: PlatformTenantDetail; busy: boolean }) {
  const [asking, setAsking] = useState(false);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const enter = async (reason: string) => {
    setWorking(true);
    setError(undefined);
    try {
      await platformApi.enter(t.slug, reason);
      // The server set the workspace session cookie; the workspace console is
      // the app's own root.
      window.location.assign(import.meta.env.BASE_URL);
    } catch (err) {
      const message = enterError(err);
      setError(message);
      setWorking(false);
      // Retrying the same reason cannot help until the owner grants access.
      if (message === SUPPORT_NOT_GRANTED) setAsking(false);
    }
  };

  return (
    <Section
      title="Support access"
      note="Signs you in to this workspace as “Dataspace support” for up to one hour, and only while its owner has granted support access: an administrator who cannot view evidence. The workspace's owners see in their own audit log that you entered or tried to, and why."
    >
      {error ? <Notice>{error}</Notice> : null}
      {asking ? (
        <ConfirmReason
          title={`Enter ${t.name}?`}
          body="Say why. This is shown to the workspace's owners and kept on the platform audit log."
          confirmLabel="Enter workspace"
          busy={working}
          onConfirm={(reason) => void enter(reason)}
          onCancel={() => setAsking(false)}
        />
      ) : (
        <div className="platform-actions">
          <button
            type="button"
            className={buttonVariants({ variant: "outline", size: "sm" })}
            disabled={busy}
            onClick={() => setAsking(true)}
          >
            Enter workspace…
          </button>
        </div>
      )}
    </Section>
  );
}
