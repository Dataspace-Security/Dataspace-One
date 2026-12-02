import { useState } from "react";
import { api, type PatchPackage } from "../../lib/api";
import { absoluteTime, formatBytes, relativeTime } from "../../lib/format";
import {
  packageStateTone,
  vendorSignatureLabel,
  vendorSignatureTone,
} from "../../lib/patch";
import { useAsync } from "../../lib/useAsync";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  ConfirmReason,
  EmptyState,
  Loading,
  Notice,
} from "../../components/ui";
import {
  PanelHead,
  TABLE_CARD,
  ToneBadge,
  type PatchPageProps,
} from "./shared";

const STATES = [
  "",
  "quarantined",
  "approved",
  "rejected",
  "revoked",
  "superseded",
] as const;

const STATE_WORD: Record<string, string> = {
  "": "All states",
  quarantined: "Waiting for approval",
  approved: "Approved",
  rejected: "Rejected",
  revoked: "Revoked",
  superseded: "Replaced by a newer package",
};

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

  // Load deployments to determine which packages are in use.
  const deployments = useAsync(() => api.patchDeployments(), [], {
    onUnauthenticated,
  });

  // Build a set of package_ids that are referenced by an active or paused
  // deployment so the Purge button can be disabled.
  const inUse = new Set<string>();
  for (const d of deployments.data?.deployments ?? []) {
    if (d.state === "active" || d.state === "paused") {
      inUse.add(d.package_id);
    }
  }

  const blocked = useAsync(() => api.patchBlocklist(), [], {
    onUnauthenticated,
  });
  const blockedIds = new Set(
    (blocked.data?.blocked ?? []).map((b) => b.package_id),
  );
  const [pendingPurge, setPendingPurge] = useState<PatchPackage | undefined>();
  const [pendingBlock, setPendingBlock] = useState<PatchPackage | undefined>();
  const [removeToo, setRemoveToo] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [notice, setNotice] = useState<string | undefined>();

  const runPurge = async (reason: string) => {
    if (!pendingPurge) return;
    setBusy(true);
    setError(undefined);
    setNotice(undefined);
    try {
      await api.deletePatchPackage(pendingPurge.package_id, reason);
      setNotice(`${pendingPurge.title} ${pendingPurge.version}: purged.`);
      setPendingPurge(undefined);
      list.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(false);
    }
  };

  const runBlock = async (reason: string) => {
    if (!pendingBlock) return;
    setBusy(true);
    setError(undefined);
    setNotice(undefined);
    try {
      const out = await api.blockPatchPackage(
        pendingBlock.package_id,
        reason,
        removeToo,
      );
      setNotice(
        out.note ||
          `${pendingBlock.title} is blocked. It will not be installed.`,
      );
      setPendingBlock(undefined);
      setRemoveToo(false);
      blocked.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not block the package",
      );
    } finally {
      setBusy(false);
    }
  };

  const canPurge = (p: PatchPackage): boolean =>
    (p.state === "superseded" || p.state === "revoked") &&
    !inUse.has(p.package_id);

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
          <Select
            value={state || "all"}
            onValueChange={(v) => setState(v === "all" ? "" : v)}
          >
            <SelectTrigger aria-label="Package state" className="h-9 bg-card">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {STATES.map((s) => (
                <SelectItem key={s || "all"} value={s || "all"}>
                  {STATE_WORD[s]}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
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
      {error ? <Notice tone="error">{error}</Notice> : null}
      {notice ? <Notice tone="success">{notice}</Notice> : null}
      {pendingPurge ? (
        <ConfirmReason
          title={`Purge ${pendingPurge.title} ${pendingPurge.version}`}
          body="Permanently remove this package from the catalog. The file is moved to .purged for evidence retention."
          confirmLabel="Purge"
          busy={busy}
          onConfirm={(reason) => void runPurge(reason)}
          onCancel={() => setPendingPurge(undefined)}
        />
      ) : null}
      {pendingBlock ? (
        <ConfirmReason
          title={`Block ${pendingBlock.title}`}
          body={
            <span>
              Devices will not install this package, including ones that already
              have a ticket. Assignments that have not started are cancelled.
              <label className="checkbox" style={{ marginTop: 8 }}>
                <input
                  type="checkbox"
                  checked={removeToo}
                  onChange={(e) => setRemoveToo(e.target.checked)}
                />
                Also open a removal for approval
              </label>
            </span>
          }
          confirmLabel="Block"
          busy={busy}
          onConfirm={(reason) => void runBlock(reason)}
          onCancel={() => setPendingBlock(undefined)}
        />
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
                <th />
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
                  <td data-label="Version" data-card="meta">
                    {p.version}
                  </td>
                  <td data-label="Severity" data-card="meta">
                    {p.severity}
                  </td>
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
                    data-label="Added"
                    data-card="meta"
                    className="text-xs whitespace-nowrap text-muted-foreground"
                    title={absoluteTime(p.created_at)}
                  >
                    {relativeTime(p.created_at)}
                  </td>
                  <td data-label="Actions" data-card="full" data-wide>
                    <div className="flex flex-wrap justify-start gap-1.5 min-[900px]:justify-end">
                      {p.state === "approved" &&
                      !blockedIds.has(p.package_id) ? (
                        <Button
                          type="button"
                          size="sm"
                          intent="danger"
                          title="Stop every install of this package. Devices learn about the block at their next check-in, and then refuse a ticket they already hold."
                          onClick={() => {
                            setPendingBlock(p);
                            setRemoveToo(false);
                          }}
                        >
                          Block
                        </Button>
                      ) : null}
                      {blockedIds.has(p.package_id) ? (
                        <Button
                          type="button"
                          size="sm"
                          title="Allow this package to be deployed again. Assignments cancelled by the block stay cancelled."
                          onClick={() => {
                            void api
                              .unblockPatchPackage(p.package_id)
                              .then(() => {
                                setNotice(`${p.title} can be deployed again.`);
                                blocked.reload();
                              })
                              .catch((err: unknown) => {
                                setError(
                                  err instanceof Error
                                    ? err.message
                                    : "Could not unblock",
                                );
                              });
                          }}
                        >
                          Unblock
                        </Button>
                      ) : null}
                      {canPurge(p) ? (
                        <Button
                          type="button"
                          size="sm"
                          intent="danger"
                          title="Permanently remove a superseded or revoked package from the catalog. Packages in active deployments cannot be purged."
                          onClick={() => setPendingPurge(p)}
                        >
                          Purge
                        </Button>
                      ) : null}
                      {!canPurge(p) &&
                      (p.state === "superseded" || p.state === "revoked") ? (
                        <span className="text-xs text-muted-foreground py-1.5">
                          {inUse.has(p.package_id) ? "In use" : "Not purgable"}
                        </span>
                      ) : null}
                    </div>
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
