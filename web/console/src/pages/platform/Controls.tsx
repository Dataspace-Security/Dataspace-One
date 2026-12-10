import { useState, type FormEvent } from "react";
import { useAsync } from "../../lib/useAsync";
import { EditionsCard, FlagsCard } from "./EditionsAndFlags";
import { platformApi } from "../../lib/platformApi";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  featureLabel,
  money,
  parseRupees,
  rupeesInput,
  type FeaturePrice,
} from "../../lib/platform";
import {
  ConfirmButton,
  EmptyState,
  LoadError,
  Loading,
  Notice,
} from "../../components/ui";

/**
 * Platform-wide controls: what the platform earns, the list prices every
 * workspace without a negotiated price is charged, and the kill switches that
 * turn a feature off for everyone at once.
 */
export function Controls({ onSignedOut }: { onSignedOut: () => void }) {
  return (
    <div className="platform-stack">
      <CostCard onSignedOut={onSignedOut} />
      <CatalogueCard onSignedOut={onSignedOut} />
      <KillSwitchCard onSignedOut={onSignedOut} />
      <EditionsCard onSignedOut={onSignedOut} />
      <FlagsCard onSignedOut={onSignedOut} />
    </div>
  );
}

function CostCard({ onSignedOut }: { onSignedOut: () => void }) {
  const cost = useAsync(() => platformApi.cost(), [], {
    onUnauthenticated: onSignedOut,
  });
  const c = cost.data;
  return (
    <section className="card platform-card" aria-label="Spend">
      <h2 className="card-title">Revenue and payments</h2>
      {cost.error ? (
        <LoadError message={cost.error} onRetry={cost.reload} stale={!!c} />
      ) : null}
      {!c ? (
        cost.loading ? (
          <Loading />
        ) : null
      ) : (
        <>
          <dl className="platform-facts">
            <div>
              <dt>Monthly recurring revenue</dt>
              <dd>{money(c.mrr_paise)}</dd>
            </div>
            <div>
              <dt>Workspaces not in that figure</dt>
              <dd title="Enterprise workspaces with no negotiated per-device price are priced per contract, so they are counted here, not summed.">
                {c.unpriced_tenants}
              </dd>
            </div>
            {c.invoices.map((i) => (
              <div key={i.status}>
                <dt>Invoices {i.status}</dt>
                <dd>
                  {i.count} · {money(i.amount_paise)}
                </dd>
              </div>
            ))}
          </dl>
          <p className="tile-note">
            Negotiated per-device prices are included at what each workspace is
            actually charged.
          </p>
        </>
      )}
    </section>
  );
}

function CatalogueCard({ onSignedOut }: { onSignedOut: () => void }) {
  const cat = useAsync(() => platformApi.catalogue(), [], {
    onUnauthenticated: onSignedOut,
  });
  const rows = (cat.data?.features ?? []).filter((f) => !f.is_default);
  const [edit, setEdit] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState<
    { tone: "success" | "error"; text: string } | undefined
  >();
  const [busy, setBusy] = useState(false);

  const save = async (f: FeaturePrice) => {
    const key = `${f.product}/${f.feature}`;
    const paise = parseRupees(edit[key] ?? "");
    if (paise === null) {
      setMsg({
        tone: "error",
        text: `${featureLabel(key)}: a price is rupees, up to two decimals.`,
      });
      return;
    }
    setBusy(true);
    setMsg(undefined);
    try {
      await platformApi.setCataloguePrice(f.product, f.feature, paise);
      setMsg({
        tone: "success",
        text: `${featureLabel(key)} is now ${money(paise)}.`,
      });
      setEdit(({ [key]: _gone, ...rest }) => rest);
      cat.reload();
    } catch (err) {
      setMsg({
        tone: "error",
        text: err instanceof Error ? err.message : "That did not work",
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="card platform-card" aria-label="List prices">
      <h2 className="card-title">List prices for add-on features</h2>
      <p className="tile-note">
        Per device per month, for every workspace without a negotiated price.
        Changing one changes the next invoice of every such workspace.
      </p>
      {msg ? <Notice tone={msg.tone}>{msg.text}</Notice> : null}
      {cat.error ? (
        <LoadError
          message={cat.error}
          onRetry={cat.reload}
          stale={!!cat.data}
        />
      ) : null}
      {cat.loading && !cat.data ? (
        <Loading />
      ) : rows.length === 0 ? (
        <EmptyState>No priced add-on features.</EmptyState>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Feature</th>
                <th>Price per device / month</th>
                <th>
                  <span className="sr-only">Change</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((f) => {
                const key = `${f.product}/${f.feature}`;
                const typed = edit[key];
                return (
                  <tr key={key}>
                    <td>{featureLabel(key)}</td>
                    <td>
                      <label className="sr-only" htmlFor={`cat-${key}`}>
                        Price for {featureLabel(key)} in rupees
                      </label>
                      <Input
                        id={`cat-${key}`}
                        className="input platform-price-input"
                        inputMode="decimal"
                        value={typed ?? rupeesInput(f.price_paise)}
                        onChange={(e) =>
                          setEdit({ ...edit, [key]: e.target.value })
                        }
                      />
                    </td>
                    <td>
                      <button
                        type="button"
                        className={buttonVariants({
                          variant: "outline",
                          size: "sm",
                        })}
                        disabled={busy || typed === undefined}
                        onClick={() => void save(f)}
                      >
                        Save
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function KillSwitchCard({ onSignedOut }: { onSignedOut: () => void }) {
  const switches = useAsync(() => platformApi.killSwitches(), [], {
    onUnauthenticated: onSignedOut,
  });
  const rows = switches.data ?? [];
  const [product, setProduct] = useState("dlp");
  const [feature, setFeature] = useState("");
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState<
    { tone: "success" | "error"; text: string } | undefined
  >();
  const [busy, setBusy] = useState(false);

  const run = async (done: string, change: () => Promise<unknown>) => {
    setBusy(true);
    setMsg(undefined);
    try {
      await change();
      setMsg({ tone: "success", text: done });
      switches.reload();
    } catch (err) {
      setMsg({
        tone: "error",
        text: err instanceof Error ? err.message : "That did not work",
      });
    } finally {
      setBusy(false);
    }
  };

  const switchOff = () => {
    const f = feature.trim();
    if (!f || busy) return;
    void run(
      f === "*"
        ? `Every ${product} feature is off for every workspace.`
        : `${featureLabel(`${product}/${f}`)} is off for every workspace.`,
      () => platformApi.setKillSwitch(product, f, reason.trim()),
    ).then(() => {
      setFeature("");
      setReason("");
    });
  };

  return (
    <section className="card platform-card" aria-label="Kill switches">
      <h2 className="card-title">Kill switches</h2>
      <p className="tile-note">
        Switches a feature off for every workspace at once, whatever they have
        bought. Use <span className="mono">*</span> as the feature to switch a
        whole product off.
      </p>
      {msg ? <Notice tone={msg.tone}>{msg.text}</Notice> : null}
      {switches.error ? (
        <LoadError
          message={switches.error}
          onRetry={switches.reload}
          stale={rows.length > 0}
        />
      ) : null}
      {switches.loading && !switches.data ? (
        <Loading />
      ) : rows.length === 0 ? (
        <EmptyState>Nothing is switched off.</EmptyState>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Switched off</th>
                <th>Reason</th>
                <th>
                  <span className="sr-only">Switch back on</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((k) => (
                <tr key={`${k.product}/${k.feature}`}>
                  <td>
                    {k.feature === "*"
                      ? `All of ${k.product}`
                      : featureLabel(`${k.product}/${k.feature}`)}
                  </td>
                  <td className="muted">{k.reason || "—"}</td>
                  <td>
                    <ConfirmButton
                      className={buttonVariants({
                        variant: "outline",
                        size: "sm",
                      })}
                      label="Switch back on"
                      armedLabel="Confirm: switch on"
                      disabled={busy}
                      onConfirm={() =>
                        void run("Switched back on.", () =>
                          platformApi.clearKillSwitch(k.product, k.feature),
                        )
                      }
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Enter never switches a feature off: the button below asks twice. */}
      <form
        className="platform-form-row platform-ks-form"
        onSubmit={(e: FormEvent) => e.preventDefault()}
      >
        <div className="field">
          <label htmlFor="ks-product">Product</label>
          <Select value={product} onValueChange={(v) => setProduct(v)}>
            <SelectTrigger id="ks-product">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="dlp">DLP</SelectItem>
              <SelectItem value="patcher">Patcher</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="field">
          <label htmlFor="ks-feature">Feature</label>
          <Input
            id="ks-feature"
            className="input mono"
            value={feature}
            placeholder="siem, or * for all"
            onChange={(e) => setFeature(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="ks-reason">Reason</label>
          <Input
            id="ks-reason"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
        </div>
        <div className="platform-actions">
          <ConfirmButton
            className={buttonVariants({ variant: "outline", size: "sm" })}
            danger
            label="Switch off…"
            armedLabel="Confirm: switch off for everyone"
            disabled={busy || !feature.trim()}
            onConfirm={switchOff}
          />
        </div>
      </form>
    </section>
  );
}
