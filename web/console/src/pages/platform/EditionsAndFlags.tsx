import { useState, type FormEvent } from "react";
import { useAsync } from "../../lib/useAsync";
import { platformApi, type FlagOverride } from "../../lib/platformApi";
import { money } from "../../lib/platform";
import {
  crossModuleLabel,
  editionProducts,
  editionSaving,
} from "../../lib/editions";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import { LoadError, Loading, Notice } from "../../components/ui";

/**
 * The editions price sheet (PRD 47): every SKU with its per-endpoint price,
 * Unified included whether or not any workspace can see it yet, and the
 * vulnerability product's feature prices that the editions are built from.
 */
export function EditionsCard({ onSignedOut }: { onSignedOut: () => void }) {
  const ed = useAsync(() => platformApi.editions(), [], {
    onUnauthenticated: onSignedOut,
  });
  const d = ed.data;
  const vuln = d?.products.find((p) => p.product === "vulnerability");
  return (
    <section className="card platform-card" aria-label="Editions">
      <h2 className="card-title">Editions</h2>
      {ed.error ? (
        <LoadError message={ed.error} onRetry={ed.reload} stale={!!d} />
      ) : null}
      {!d ? (
        ed.loading ? (
          <Loading />
        ) : null
      ) : (
        <>
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Edition</th>
                <th scope="col">Products</th>
                <th scope="col">Per endpoint / month</th>
                <th scope="col">Bought one by one</th>
                <th scope="col">Only in this edition</th>
              </tr>
            </thead>
            <tbody>
              {d.editions.map((e) => (
                <tr key={e.sku}>
                  <td>{e.name}</td>
                  <td>{editionProducts(e)}</td>
                  <td>{money(e.price_paise)}</td>
                  <td>
                    {money(e.sum_of_parts_paise)}
                    {editionSaving(e) > 0
                      ? ` (saves ${editionSaving(e)}%)`
                      : ""}
                  </td>
                  <td>
                    {(e.cross_module_features ?? []).length === 0
                      ? "—"
                      : (e.cross_module_features ?? [])
                          .map(crossModuleLabel)
                          .join("; ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {vuln ? (
            <p className="tile-note">
              Vulnerability is priced per feature like the other products:{" "}
              {(vuln.paid ?? [])
                .map(
                  (f) =>
                    `${f.feature.replace(/_/g, " ")} ${money(f.placeholder_paise)}`,
                )
                .join(", ")}
              ; {(vuln.defaults ?? []).join(", ").replace(/_/g, " ")} is
              included. Unified is offered to a workspace only once its
              unified_edition flag is on.
            </p>
          ) : null}
        </>
      )}
    </section>
  );
}

/**
 * Operator feature flags (PRD 23): the release tool, not the price list. Each
 * flag has a default in code; an override here applies to every workspace, or
 * to one workspace when its address is given, and wins over the default.
 */
export function FlagsCard({ onSignedOut }: { onSignedOut: () => void }) {
  const flags = useAsync(() => platformApi.flags(), [], {
    onUnauthenticated: onSignedOut,
  });
  const [tenant, setTenant] = useState("");
  const [note, setNote] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);

  const act = async (fn: () => Promise<unknown>, done: string) => {
    setBusy(true);
    setNote(undefined);
    try {
      await fn();
      setNote(done);
      flags.reload();
    } catch (err) {
      setNote(err instanceof Error ? err.message : "That did not work");
    } finally {
      setBusy(false);
    }
  };

  const d = flags.data;
  const overridesFor = (name: string): FlagOverride[] =>
    (d?.overrides ?? []).filter((o) => o.flag === name);
  const where = tenant.trim()
    ? `workspace ${tenant.trim()}`
    : "every workspace";

  return (
    <section className="card platform-card" aria-label="Feature flags">
      <h2 className="card-title">Feature flags</h2>
      <p className="tile-note">
        Flags decide who sees new code before it is on for everyone. They never
        grant something a workspace has not bought.
      </p>
      <form
        className="field"
        onSubmit={(e: FormEvent) => e.preventDefault()}
        aria-label="Flag scope"
      >
        <label htmlFor="flag-tenant">
          Workspace address (empty for every workspace)
        </label>
        <Input
          id="flag-tenant"
          value={tenant}
          onChange={(e) => setTenant(e.target.value)}
          placeholder="acme-bank"
        />
      </form>
      {note ? <Notice tone="info">{note}</Notice> : null}
      {flags.error ? (
        <LoadError message={flags.error} onRetry={flags.reload} stale={!!d} />
      ) : null}
      {!d ? (
        flags.loading ? (
          <Loading />
        ) : null
      ) : (
        <ul className="platform-list">
          {d.catalogue.map((f) => {
            const ov = overridesFor(f.name);
            return (
              <li key={f.name} aria-label={`Flag ${f.name}`}>
                <div>
                  <strong>{f.name}</strong>{" "}
                  <span className="tile-note">
                    {f.stage === "dark" ? "dark launch" : f.stage}, default{" "}
                    {f.default ? "on" : "off"}
                  </span>
                </div>
                <p className="tile-note">{f.description}</p>
                {ov.length > 0 ? (
                  <p className="tile-note">
                    Overrides:{" "}
                    {ov
                      .map(
                        (o) =>
                          `${o.tenant_slug || "every workspace"} ${o.enabled ? "on" : "off"}`,
                      )
                      .join(", ")}
                  </p>
                ) : null}
                <div className="flex gap-2">
                  <button
                    type="button"
                    className={buttonVariants({
                      variant: "outline",
                      size: "sm",
                    })}
                    disabled={busy}
                    onClick={() =>
                      void act(
                        () =>
                          platformApi.setFlag(f.name, true, tenant.trim(), ""),
                        `${f.name} is on for ${where}.`,
                      )
                    }
                  >
                    Turn on for {where}
                  </button>
                  <button
                    type="button"
                    className={buttonVariants({
                      variant: "outline",
                      size: "sm",
                    })}
                    disabled={busy}
                    onClick={() =>
                      void act(
                        () =>
                          platformApi.setFlag(f.name, false, tenant.trim(), ""),
                        `${f.name} is off for ${where}.`,
                      )
                    }
                  >
                    Turn off for {where}
                  </button>
                  <button
                    type="button"
                    className={buttonVariants({ variant: "ghost", size: "sm" })}
                    disabled={busy}
                    onClick={() =>
                      void act(
                        () => platformApi.clearFlag(f.name, tenant.trim()),
                        `${f.name} follows the default for ${where} again.`,
                      )
                    }
                  >
                    Clear override
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
