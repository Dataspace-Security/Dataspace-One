import { useState } from "react";
import { api, type PatchDeployment, type PatchPackage } from "../../lib/api";
import { absoluteTime, relativeTime } from "../../lib/format";
import {
  deploymentStateLabel,
  deploymentStateTone,
  vendorSignatureLabel,
  vendorSignatureTone,
} from "../../lib/patch";
import { useAsync } from "../../lib/useAsync";
import { Button } from "@/components/ui/button";
import {
  ConfirmReason,
  EmptyState,
  Loading,
  Notice,
} from "../../components/ui";
import {
  CARD,
  CardHead,
  PanelHead,
  TABLE_CARD,
  isPatchAdmin,
  ToneBadge,
  type PatchPageProps,
} from "./shared";

type Pending =
  | {
      kind: "package";
      id: string;
      action: "approve" | "reject" | "revoke";
      label: string;
    }
  | {
      kind: "deployment";
      id: string;
      action: "approve" | "reject";
      label: string;
    };

/**
 * Approvals, on the Patches page.
 *
 * The approval queue: quarantined packages and deployments waiting for the
 * two-person rule. Nothing installs that is not verified, approved and
 * entitled (ADR-0004), so this gate is deliberate. Approve, reject and revoke
 * need an owner or admin and a reason; the API enforces both again, and its
 * refusals (for example approving your own deployment) are shown verbatim.
 */
export function ApprovalsPanel({
  session,
  onUnauthenticated,
  onChanged,
}: PatchPageProps & { onChanged?: () => void }) {
  const isAdmin = isPatchAdmin(session);
  const packages = useAsync(() => api.patchPackages(), [], {
    onUnauthenticated,
  });
  const deployments = useAsync(() => api.patchDeployments(), [], {
    onUnauthenticated,
  });
  const [pending, setPending] = useState<Pending | undefined>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [notice, setNotice] = useState<string | undefined>();

  const run = async (reason: string) => {
    if (!pending) return;
    setBusy(true);
    setError(undefined);
    setNotice(undefined);
    try {
      if (pending.kind === "package") {
        await api.patchPackageAction(pending.id, pending.action, reason);
      } else {
        await api.patchDeploymentAction(pending.id, pending.action, reason);
      }
      setNotice(`${pending.label}: done.`);
      setPending(undefined);
      packages.reload();
      deployments.reload();
      onChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(false);
    }
  };

  const all = packages.data?.packages ?? [];
  const quarantined = all.filter((p) => p.state === "quarantined");
  const approved = all.filter((p) => p.state === "approved");
  const waiting = (deployments.data?.deployments ?? []).filter(
    (d) => d.state === "pending_approval",
  );

  if (
    (packages.loading && !packages.data) ||
    (deployments.loading && !deployments.data)
  ) {
    return <Loading />;
  }
  const loadError = packages.error ?? deployments.error;
  if (loadError && !packages.data) return <Notice>{loadError}</Notice>;

  return (
    <section
      aria-label="Approvals"
      id="approvals"
      className="flex min-w-0 flex-col gap-3"
    >
      <PanelHead
        title="Approvals"
        description="Packages and deployments waiting for sign-off, and the approved catalogue (revoke stops every install of a package)."
      />
      {error ? <Notice>{error}</Notice> : null}
      {notice ? <Notice tone="success">{notice}</Notice> : null}
      {!isAdmin ? (
        <p className="m-0 text-[13px] text-foreground-secondary">
          Approving, rejecting and revoking requires an admin role.
        </p>
      ) : null}
      {pending ? (
        <ConfirmReason
          title={pending.label}
          body={
            pending.action === "approve"
              ? "Approval publishes the package for deployment. The reason goes to the audit log."
              : "The reason goes to the audit log."
          }
          confirmLabel={pending.action}
          busy={busy}
          onConfirm={(reason) => void run(reason)}
          onCancel={() => setPending(undefined)}
        />
      ) : null}

      <div className={CARD}>
        <CardHead as="h2" title="Packages awaiting approval" />
        {quarantined.length === 0 ? (
          <EmptyState>
            Nothing awaiting approval. Packages from newly accepted bundles
            appear here.
          </EmptyState>
        ) : (
          <PackageRows
            rows={quarantined}
            isAdmin={isAdmin}
            actions={[
              ["approve", "Approve"],
              ["reject", "Reject"],
            ]}
            onAct={(p, action, label) =>
              setPending({ kind: "package", id: p.package_id, action, label })
            }
          />
        )}
      </div>

      <div className={CARD}>
        <CardHead as="h2" title="Deployments awaiting approval" />
        {waiting.length === 0 ? (
          <EmptyState>No deployment is waiting for approval.</EmptyState>
        ) : (
          <DeploymentRows
            rows={waiting}
            isAdmin={isAdmin}
            onAct={(d, action, label) =>
              setPending({
                kind: "deployment",
                id: d.deployment_id,
                action,
                label,
              })
            }
          />
        )}
      </div>

      <div className={CARD}>
        <CardHead as="h2" title="Approved packages" />
        {approved.length === 0 ? (
          <EmptyState>No approved packages.</EmptyState>
        ) : (
          <PackageRows
            rows={approved}
            isAdmin={isAdmin}
            actions={[["revoke", "Revoke"]]}
            onAct={(p, action, label) =>
              setPending({ kind: "package", id: p.package_id, action, label })
            }
          />
        )}
      </div>
    </section>
  );
}

function PackageRows({
  rows,
  isAdmin,
  actions,
  onAct,
}: {
  rows: PatchPackage[];
  isAdmin: boolean;
  actions: ReadonlyArray<readonly ["approve" | "reject" | "revoke", string]>;
  onAct: (
    p: PatchPackage,
    action: "approve" | "reject" | "revoke",
    label: string,
  ) => void;
}) {
  return (
    <div className={TABLE_CARD}>
      <table className="table-cards" data-cards="lines">
        <thead>
          <tr>
            <th>Package</th>
            <th>Vendor signature</th>
            <th>Approvals</th>
            <th>Since</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {rows.map((p) => (
            <tr key={p.id}>
              <td data-label="Package" data-card="title">
                <span className="font-semibold">{p.title}</span>
                <div className="text-xs text-muted-foreground">
                  {p.vendor} {p.version}
                  {p.kb ? ` · ${p.kb}` : ""}
                </div>
              </td>
              <td
                data-label="Vendor signature" data-card="chips"
                data-wide
                className="[&_[data-slot=status-chip]]:max-w-full [&_[data-slot=status-chip]]:overflow-hidden"
              >
                <ToneBadge
                  tone={vendorSignatureTone(p.vendor_signature.status)}
                >
                  {vendorSignatureLabel(p.vendor_signature)}
                </ToneBadge>
              </td>
              <td data-label="Approvals" data-card="meta">
                {p.approvals.length} of {p.approvals_required}
              </td>
              <td
                data-label="Since" data-card="meta"
                className="text-xs whitespace-nowrap text-muted-foreground"
                title={absoluteTime(p.state_at || p.created_at)}
              >
                {relativeTime(p.state_at || p.created_at)}
              </td>
              <td data-label="Actions" data-card="full" data-wide>
                {isAdmin ? (
                  <div className="flex flex-wrap justify-start gap-1.5 min-[900px]:justify-end">
                    {actions.map(([action, text]) => (
                      <Button
                        key={action}
                        type="button"
                        size="sm"
                        intent={action === "approve" ? "approve" : "danger"}
                        onClick={() =>
                          onAct(p, action, `${text} ${p.title} ${p.version}`)
                        }
                      >
                        {text}
                      </Button>
                    ))}
                  </div>
                ) : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function DeploymentRows({
  rows,
  isAdmin,
  onAct,
}: {
  rows: PatchDeployment[];
  isAdmin: boolean;
  onAct: (
    d: PatchDeployment,
    action: "approve" | "reject",
    label: string,
  ) => void;
}) {
  return (
    <div className={TABLE_CARD}>
      <table className="table-cards" data-cards="lines">
        <thead>
          <tr>
            <th>Deployment</th>
            <th>State</th>
            <th>Approvals</th>
            <th>Created by</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {rows.map((d) => (
            <tr key={d.id}>
              <td data-label="Deployment" data-card="title">
                <span className="font-semibold">{d.name}</span>
                <div className="text-xs text-muted-foreground">
                  {d.operation}
                  {d.emergency ? " · emergency" : ""}
                </div>
              </td>
              <td data-label="State" data-card="badge">
                <ToneBadge tone={deploymentStateTone(d.state)}>
                  {deploymentStateLabel(d.state)}
                </ToneBadge>
              </td>
              <td data-label="Approvals" data-card="meta">
                {d.approvals.length} of {d.approvals_required}
              </td>
              <td data-label="Created by" data-card="meta" className="text-foreground-secondary">
                {d.created_by}
              </td>
              <td data-label="Actions" data-card="full" data-wide>
                {isAdmin ? (
                  <div className="flex flex-wrap justify-start gap-1.5 min-[900px]:justify-end">
                    <Button
                      type="button"
                      size="sm"
                      intent="approve"
                      onClick={() => onAct(d, "approve", `Approve ${d.name}`)}
                    >
                      Approve
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      intent="danger"
                      onClick={() => onAct(d, "reject", `Reject ${d.name}`)}
                    >
                      Reject
                    </Button>
                  </div>
                ) : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
