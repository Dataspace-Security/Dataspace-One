import { useEffect, useState } from "react";
import { request } from "../lib/api";
import { formatINR } from "../lib/billing";
import {
  crossModuleLabel,
  editionProducts,
  editionSaving,
  type EditionsResponse,
} from "../lib/editions";

/**
 * The editions a workspace can buy, with their per-endpoint prices (PRD 47).
 *
 * Shown on the billing page. It reads its own endpoint and renders nothing if
 * that fails: what the workspace is on and what it is billed for are the rest
 * of the page, and a pricing sheet that cannot load must not take them away.
 * Unified appears only when the operator has turned it on for this workspace
 * (the unified_edition flag), so the server simply leaves it out of the list.
 */
const loadEditions = () =>
  request<EditionsResponse>("/api/v1/billing/editions");

export function EditionsCard({
  load = loadEditions,
}: {
  load?: () => Promise<EditionsResponse>;
}) {
  const [data, setData] = useState<EditionsResponse | undefined>();
  useEffect(() => {
    let cancelled = false;
    load()
      .then((d) => !cancelled && setData(d))
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [load]);

  if (!data || data.editions.length === 0) return null;
  return (
    <section
      className="rounded-lg border border-border bg-card p-5 shadow-sm"
      aria-labelledby="billing-editions-h"
    >
      <h2 id="billing-editions-h" className="text-base font-semibold">
        Editions
      </h2>
      <p className="mt-1 text-sm text-muted-foreground">
        List prices {data.unit}, before tax. Each edition includes every paid
        feature of its products; talk to your account team to move between them.
      </p>
      <ul className="mt-4 grid gap-3 md:grid-cols-3">
        {data.editions.map((e) => {
          const saving = editionSaving(e);
          // A one-product edition is named after its product ("DLP"):
          // saying the product again beside it reads "DLP DLP".
          const products = editionProducts(e);
          return (
            <li
              key={e.sku}
              className="rounded-md border border-border p-4"
              aria-label={`${e.name} edition`}
            >
              <div className="flex items-baseline justify-between gap-2">
                <span className="font-semibold">{e.name}</span>
                {products !== e.name ? (
                  <span className="text-sm text-muted-foreground">
                    {products}
                  </span>
                ) : null}
              </div>
              <p className="mt-2 text-2xl font-semibold tabular-nums">
                {formatINR(e.price_paise)}
                <span className="ml-1 text-sm font-normal text-muted-foreground">
                  per endpoint / month
                </span>
              </p>
              {saving > 0 ? (
                <p className="text-xs text-muted-foreground">
                  {saving}% less than {formatINR(e.sum_of_parts_paise)} for the
                  same features bought one by one
                </p>
              ) : null}
              <p className="mt-2 text-sm">{e.description}</p>
              {e.cross_module_features && e.cross_module_features.length > 0 ? (
                <ul className="mt-2 list-disc pl-5 text-sm">
                  {e.cross_module_features.map((f) => (
                    <li key={f}>{crossModuleLabel(f)}</li>
                  ))}
                </ul>
              ) : null}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
