import { useState } from "react";
import { Link } from "react-router-dom";
import { api, type PatchDeployment, type PatchPackage } from "../../lib/api";
import { absoluteTime, relativeTime } from "../../lib/format";
import {
  deploymentStateLabel,
  deploymentStateTone,
  rebootLabel,
  recoveryLabel,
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
      pkg: PatchPackage;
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
      {isAdmin ? (
        <p className="m-0 text-[12px] text-muted-foreground">
          Expedite-now requests for a known-exploited patch that need a second
          person wait on the{" "}
          <Link
            to="/requests?tab=changes"
            className="text-primary hover:underline"
          >
            Change approvals
          </Link>{" "}
          tab, not here.
        </p>
      ) : null}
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
            pending.kind === "package" && pending.action === "approve"
              ? `Approval publishes the package for deployment. ${recoveryStatement(pending.pkg)} The reason goes to the audit log.`
              : pending.action === "approve"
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
              setPending({
                kind: "package",
                id: p.package_id,
                action,
                label,
                pkg: p,
              })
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
              setPending({
                kind: "package",
                id: p.package_id,
                action,
                label,
                pkg: p,
              })
            }
          />
        )}
      </div>
    </section>
  );
}

/**
 * The approval confirmation's sentence about the way back (PRD Rule 6:
 * never assume rollback): the approver reads the recovery and its
 * limitations before the package is published.
 */
function recoveryStatement(p: PatchPackage): string {
  const parts = [
    `Recovery: ${recoveryLabel(p.recovery, p.recovery_declared)}.`,
  ];
  if (p.recovery?.limitations) parts.push(p.recovery.limitations);
  parts.push(`${rebootLabel(p.reboot)}.`);
  return parts.join(" ");
}

/** The patch record of one package: restart, recovery, CVEs. */
function RecordCell({ p }: { p: PatchPackage }) {
  const cves = p.cves ?? [];
  return (
    <div className="flex flex-col gap-0.5 text-xs">
      <span>{rebootLabel(p.reboot)}</span>
      <span
        className={
          p.recovery?.method === "uninstall" && p.recovery_declared
            ? ""
            : "text-warning-foreground"
        }
      >
        Recovery: {recoveryLabel(p.recovery, p.recovery_declared)}
      </span>
      {p.recovery?.limitations ? (
        <span className="text-muted-foreground">{p.recovery.limitations}</span>
      ) : null}
      {cves.length > 0 ? (
        <span className="text-muted-foreground" title={cves.join(", ")}>
          Fixes {cves.length === 1 ? cves[0] : `${cves.length} CVEs`}
        </span>
      ) : null}
    </div>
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
            <th>Restart &amp; recovery</th>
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
                data-label="Vendor signature"
                data-card="chips"
                data-wide
                className="[&_[data-slot=status-chip]]:max-w-full [&_[data-slot=status-chip]]:overflow-hidden"
              >
                <ToneBadge
                  tone={vendorSignatureTone(p.vendor_signature.status)}
                >
                  {vendorSignatureLabel(p.vendor_signature)}
                </ToneBadge>
              </td>
              <td
                data-label="Restart &amp; recovery"
                data-card="meta"
                data-wide
              >
                <RecordCell p={p} />
              </td>
              <td data-label="Approvals" data-card="meta">
                {p.approvals.length} of {p.approvals_required}
              </td>
              <td
                data-label="Since"
                data-card="meta"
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
            <th>Approvers &amp; comments</th>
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
                {d.rollback_unsupported ? (
                  <div className="text-xs text-warning-foreground bg-warning/10 rounded px-1.5 py-0.5 mt-1">
                    Cannot roll back: {d.rollback_unsupported}
                  </div>
                ) : null}
              </td>
              <td data-label="State" data-card="badge">
                <ToneBadge
                  tone={deploymentStateTone(d.state)}
                  title={d.state_reason}
                >
                  {deploymentStateLabel(d.state)}
                </ToneBadge>
              </td>
              <td data-label="Approvals" data-card="meta">
                {d.approvals.length} of {d.approvals_required}
              </td>
              <td data-label="Approvers &amp; comments" data-card="meta">
                {d.approvals.length === 0 ? (
                  <span className="text-muted-foreground">waiting</span>
                ) : (
                  <ul className="m-0 list-none p-0 space-y-0.5">
                    {d.approvals.map((a, i) => (
                      <li key={i} className="text-xs">
                        <span className="font-medium">{a.by}</span>
                        {a.reason &&
                        a.reason !== "deployment.created" &&
                        a.reason !== "deployment.created_emergency" &&
                        a.reason !== "deployment.created_rollback" ? (
                          <span className="text-muted-foreground">
                            {" "}
                            — {a.reason}
                          </span>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                )}
              </td>
              <td
                data-label="Created by"
                data-card="meta"
                className="text-foreground-secondary"
              >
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
