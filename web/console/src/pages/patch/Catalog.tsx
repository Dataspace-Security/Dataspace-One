import { useState } from "react";
import { api } from "../../lib/api";
import { absoluteTime, formatBytes, relativeTime } from "../../lib/format";
import {
  packageStateTone,
  vendorSignatureLabel,
  vendorSignatureTone,
} from "../../lib/patch";
import { useAsync } from "../../lib/useAsync";
import { EmptyState, Loading, Notice } from "../../components/ui";
import { PanelHead, TABLE_CARD, ToneBadge, type PatchPageProps } from "./shared";

const STATES = ["", "quarantined", "approved", "rejected", "revoked"] as const;

/**
 * Catalogue history, on the Patches page.
 *
 * Packages that intake has accepted, with the vendor signature intake itself
 * verified (a bundle's own claim is never shown as verified). Approval lives
 * on the Approve page.
 */
export function CatalogPanel({ onUnauthenticated }: PatchPageProps) {
  const [state, setState] = useState<string>("");
  const list = useAsync(() => api.patchPackages(state || undefined), [state], {
    onUnauthenticated,
  });
  const packages = list.data?.packages ?? [];

  return (
    <section
      aria-label="Catalogue"
      id="catalogue"
      className="flex min-w-0 flex-col gap-3"
    >
      <PanelHead
        title="Catalogue"
        description="Every package intake accepted, rejected and revoked ones included, with the vendor signature intake verified."
        actions={
          <select
            className="h-9 rounded-md border border-input bg-card px-3 text-sm text-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring"
            aria-label="Filter by state"
            value={state}
            onChange={(e) => setState(e.target.value)}
          >
            {STATES.map((s) => (
              <option key={s} value={s}>
                {s ? s : "All states"}
              </option>
            ))}
          </select>
        }
      />
      {list.loading && !list.data ? <Loading /> : null}
      {list.error && !list.data ? <Notice>{list.error}</Notice> : null}
      {list.data && packages.length === 0 ? (
        <EmptyState>
          No packages{state ? ` in state ${state}` : ""}. Upload a signed bundle
          to populate the catalog.
        </EmptyState>
      ) : null}
      {packages.length > 0 ? (
        <div className={TABLE_CARD}>
          <table className="table-cards">
            <thead>
              <tr>
                <th>Package</th>
                <th>Version</th>
                <th>Severity</th>
                <th>Vendor signature</th>
                <th>State</th>
                <th className="num">Size</th>
                <th>Added</th>
              </tr>
            </thead>
            <tbody>
              {packages.map((p) => (
                <tr key={p.id}>
                  <td data-label="Package">
                    <span className="font-semibold">{p.title}</span>
                    <div className="text-xs text-muted-foreground">
                      {p.vendor}
                      {p.kb ? ` · ${p.kb}` : ""}
                    </div>
                  </td>
                  <td data-label="Version">{p.version}</td>
                  <td data-label="Severity">{p.severity}</td>
                  <td data-label="Vendor signature">
                    <ToneBadge
                      tone={vendorSignatureTone(p.vendor_signature.status)}
                    >
                      {vendorSignatureLabel(p.vendor_signature)}
                    </ToneBadge>
                  </td>
                  <td data-label="State">
                    <ToneBadge
                      tone={packageStateTone(p.state)}
                      title={p.state_reason}
                    >
                      {p.state}
                    </ToneBadge>
                  </td>
                  <td data-label="Size" className="num">
                    {formatBytes(p.size)}
                  </td>
                  <td
                    data-label="Added"
                    className="text-xs whitespace-nowrap text-muted-foreground"
                    title={absoluteTime(p.created_at)}
                  >
                    {relativeTime(p.created_at)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </section>
  );
}
