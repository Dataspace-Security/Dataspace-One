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
          to populate the catalogue.
        </EmptyState>
      ) : null}
      {packages.length > 0 ? (
        <div className={TABLE_CARD}>
          <table className="table-cards" data-cards="lines">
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
                  <td data-label="Package" data-card="title">
                    <span className="font-semibold">{p.title}</span>
                    <div className="text-xs text-muted-foreground">
                      {p.vendor}
                      {p.kb ? ` · ${p.kb}` : ""}
                    </div>
                  </td>
                  <td data-label="Version" data-card="meta">{p.version}</td>
                  <td data-label="Severity" data-card="meta">{p.severity}</td>
                  <td
                    data-label="Vendor signature"
                    data-card="chips"
                    // NEW-4: a long signer name stays inside the phone card.
                    className="max-w-full min-w-0 [&_[data-slot=status-chip]]:max-w-full [&_[data-slot=status-chip]]:overflow-hidden [&_[data-slot=status-chip]]:text-ellipsis [&_[data-slot=status-chip]]:whitespace-nowrap"
                  >
                    <ToneBadge
                      tone={vendorSignatureTone(p.vendor_signature.status)}
                      title={vendorSignatureLabel(p.vendor_signature)}
                    >
                      {vendorSignatureLabel(p.vendor_signature)}
                    </ToneBadge>
                  </td>
                  <td data-label="State" data-card="badge">
                    <ToneBadge
                      tone={packageStateTone(p.state)}
                      title={p.state_reason}
                    >
                      {p.state}
                    </ToneBadge>
                  </td>
                  <td data-label="Size" data-card="meta" className="num">
                    {formatBytes(p.size)}
                  </td>
                  <td
                    data-label="Added" data-card="meta"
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
