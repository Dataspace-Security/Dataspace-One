import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { ShieldAlert } from "lucide-react";
import { api } from "../../lib/api";
import { relativeTime } from "../../lib/format";
import { SEVERITIES, severityLabel, severityTone } from "../../lib/patchNeeded";
import {
  CLASSIFICATIONS,
  STATUSES,
  classificationLabel,
  complianceDetail,
  complianceHeadline,
  complianceTone,
  coverageLine,
  filterFromQuery,
  filterToQuery,
  filterUpdates,
  kevLine,
  patchLiveApi,
  rowActions,
  statusCounts,
  statusLabel,
  statusTone,
  type PatchUpdate,
  type UpdateFilter,
} from "../../lib/patchLive";
import { useAsync } from "../../lib/useAsync";
import { Textarea } from "@/components/ui/textarea";
import { buttonVariants } from "@/components/ui/button";
import {
  ConfirmReason,
  EmptyState,
  LoadError,
  Loading,
  Notice,
  PageHead,
  Segmented,
  StatTile,
} from "../../components/ui";
import { ApprovalsPanel } from "./Approve";
import { CatalogPanel } from "./Catalog";
import { DeploymentsPanel } from "./Deploy";
import { ControlsPanel } from "./Controls";
import { AutomationPanel } from "./Automation";
import { isPatchAdmin, ToneBadge, type PatchPageProps } from "./shared";

type RowAction = "approve" | "deploy" | "defer" | "expedite" | "undefer";

/**
 * Patches: one page.
 *
 * The header is the fleet's patch compliance -- the same figure Home shows,
 * read from the same endpoint -- and below it one list of every patch the
 * fleet could need, known-exploited fixes first, filtered by status,
 * severity, classification and device group. Each row is acted on in place:
 * approve, deploy, defer, and for a known-exploited fix, expedite.
 *
 * What used to be four tabs are sections under the list: deployments (with
 * ring promotion and pull-back), approvals, the compensating-controls
 * register, automation (auto-approve rules, the reboot policy, the KEV feed)
 * and the full catalogue. The old addresses land here with their filter.
 */
export function Patches({ session, onUnauthenticated }: PatchPageProps) {
  const isAdmin = isPatchAdmin(session);
  const [params, setParams] = useSearchParams();
  const filter = filterFromQuery(params);
  const setFilter = (f: Partial<UpdateFilter>) =>
    setParams(filterToQuery({ ...filter, ...f }), { replace: true });

  const data = useAsync(
    () => patchLiveApi.updates(filter.group),
    [filter.group],
    {
      refreshMs: 60_000,
      onUnauthenticated,
    },
  );
  const [deployFor, setDeployFor] = useState<string | undefined>();
  const [pending, setPending] = useState<
    { action: RowAction; row: PatchUpdate } | undefined
  >();
  const [deferDays, setDeferDays] = useState(7);
  const [editing, setEditing] = useState<PatchUpdate | undefined>();
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | undefined>();
  const [failure, setFailure] = useState<string | undefined>();

  const rows = useMemo(() => data.data?.updates ?? [], [data.data]);
  const counts = useMemo(() => statusCounts(rows), [rows]);
  const shown = useMemo(() => filterUpdates(rows, filter), [rows, filter]);
  const can = { approve: isAdmin, deploy: isAdmin };

  const head = (
    <PageHead
      title="Patches"
      subtitle="Which approved patches every device has, and what is left to do about the rest."
    />
  );
  if (data.loading && !data.data) return <Loading />;
  if (data.error && !data.data) {
    return (
      <>
        {head}
        <LoadError message={data.error} onRetry={data.reload} />
      </>
    );
  }
  if (!data.data) return null;
  const c = data.data.compliance;

  const act = async (action: RowAction, row: PatchUpdate, reason: string) => {
    setBusy(true);
    setFailure(undefined);
    setNotice(undefined);
    try {
      switch (action) {
        case "approve": {
          const p = await api.patchPackageAction(
            row.package_id,
            "approve",
            reason,
          );
          setNotice(
            p.state === "approved"
              ? `${row.title} approved. Deploy it from its row.`
              : `Your approval of ${row.title} is recorded; it needs ${p.approvals_required} people at this severity.`,
          );
          break;
        }
        case "defer": {
          const until = new Date(
            Date.now() + deferDays * 86_400_000,
          ).toISOString();
          await patchLiveApi.defer(row.package_id, until, reason);
          setNotice(`${row.title} deferred for ${deferDays} days.`);
          break;
        }
        case "undefer":
          await patchLiveApi.clearDeferral(row.package_id, reason);
          setNotice(`${row.title} is no longer deferred.`);
          break;
        case "expedite": {
          const res = await patchLiveApi.expedite(row.package_id, reason);
          setNotice(
            res.approval_id
              ? "Expediting this patch needs a second person: the request is under Settings, Change approvals."
              : `${row.title} is going to every ring now. Machines install it at their next check-in.`,
          );
          break;
        }
        default:
          break;
      }
      setPending(undefined);
      data.reload();
    } catch (err) {
      setFailure(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(false);
    }
  };

  const start = (action: RowAction, row: PatchUpdate) => {
    if (action === "deploy") {
      setDeployFor(row.package_id);
      document
        .getElementById("deployments")
        ?.scrollIntoView({ behavior: "smooth" });
      return;
    }
    setPending({ action, row });
  };

  const groups = data.data.groups;
  const classes = data.data.classifications;

  return (
    <>
      {data.error ? (
        <LoadError message={data.error} onRetry={data.reload} stale />
      ) : null}
      {head}

      <div className="tile-row" aria-label="Patch compliance">
        <StatTile
          label={
            filter.group
              ? `Patch compliance · ${filter.group}`
              : "Patch compliance"
          }
          value={complianceHeadline(c)}
          note={complianceDetail(c)}
          attention={complianceTone(c) === "critical"}
        />
        <StatTile
          label="Fully patched"
          value={c.total === 0 ? "—" : `${c.compliant}/${c.total}`}
          note={`against ${c.approved_packages} approved patch${c.approved_packages === 1 ? "" : "es"}`}
        />
        <StatTile
          label="Not confirmed"
          value={c.unknown}
          note={`no inventory in ${Math.round(c.freshness_hours / 24)} days, or never reported`}
          attention={c.unknown > 0}
        />
        <StatTile
          label="Known exploited, still missing"
          value={c.kev_outstanding}
          note={
            data.data.kev_import
              ? `KEV list ${data.data.kev_import.catalog_version || ""} imported ${relativeTime(data.data.kev_import.imported_at)}`
              : "no KEV list imported yet"
          }
          attention={c.kev_outstanding > 0}
          icon={<ShieldAlert size={16} />}
        />
        <StatTile label="Restart pending" value={c.reboot_pending} />
      </div>

      {notice ? <Notice tone="success">{notice}</Notice> : null}
      {failure ? <Notice>{failure}</Notice> : null}

      <div className="filters" style={{ marginBottom: 12, flexWrap: "wrap" }}>
        <Segmented
          kind="tabs"
          label="Status"
          value={filter.status}
          onChange={(v) => setFilter({ status: v })}
          options={[
            ...STATUSES.map((s) => ({
              value: s as string,
              label: statusLabel(s),
              count: counts[s] ?? 0,
            })),
            { value: "all", label: "All" },
          ]}
        />
        <select
          className="select"
          aria-label="Severity"
          value={filter.severity}
          onChange={(e) => setFilter({ severity: e.target.value })}
        >
          <option value="">Every severity</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {severityLabel(s)}
            </option>
          ))}
        </select>
        <select
          className="select"
          aria-label="Classification"
          value={filter.classification}
          onChange={(e) => setFilter({ classification: e.target.value })}
        >
          <option value="">Every classification</option>
          {classes.map((k) => (
            <option key={k} value={k}>
              {classificationLabel(k)}
            </option>
          ))}
        </select>
        <select
          className="select"
          aria-label="Device group"
          value={filter.group}
          onChange={(e) => setFilter({ group: e.target.value })}
        >
          <option value="">Every device group</option>
          {groups.map((g) => (
            <option key={g} value={g}>
              {g}
            </option>
          ))}
        </select>
      </div>

      {pending ? (
        <ConfirmReason
          title={`${actionLabel(pending.action)}: ${pending.row.title}`}
          body={
            <>
              {actionBody(pending.action, pending.row)}
              {pending.action === "defer" ? (
                <label style={{ display: "block", marginTop: 6 }}>
                  For{" "}
                  <select
                    className="select"
                    aria-label="Defer for"
                    value={deferDays}
                    onChange={(e) => setDeferDays(Number(e.target.value))}
                  >
                    {[1, 3, 7, 14, 30, 60, 90].map((d) => (
                      <option key={d} value={d}>
                        {d} day{d === 1 ? "" : "s"}
                      </option>
                    ))}
                  </select>
                </label>
              ) : null}
            </>
          }
          confirmLabel={actionLabel(pending.action)}
          busy={busy}
          onConfirm={(reason) => void act(pending.action, pending.row, reason)}
          onCancel={() => setPending(undefined)}
        />
      ) : null}

      {editing ? (
        <MetaEditor
          row={editing}
          onDone={(msg) => {
            setEditing(undefined);
            if (msg) {
              setNotice(msg);
              data.reload();
            }
          }}
        />
      ) : null}

      {shown.length === 0 ? (
        <EmptyState>
          {rows.length === 0
            ? "No patches in the catalogue yet. Upload a signed bundle, or let an acquisition host send one."
            : filter.status === "needed"
              ? "Nothing needed matches these filters."
              : "No patch matches these filters."}
        </EmptyState>
      ) : (
        <div className="table-wrap">
          <table className="table-cards">
            <thead>
              <tr>
                <th>Patch</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Devices</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {shown.map((r) => (
                <tr key={r.package_id}>
                  <td data-label="Patch">
                    <strong>{r.title}</strong>
                    {r.kev.length > 0 ? (
                      <>
                        {" "}
                        <ToneBadge tone="critical" title={kevLine(r)}>
                          Known exploited
                        </ToneBadge>
                      </>
                    ) : null}
                    <div className="muted">
                      {[
                        r.kb,
                        r.vendor,
                        classificationLabel(r.classification),
                        r.version,
                      ]
                        .filter(Boolean)
                        .join(" · ")}
                    </div>
                    {r.cves.length > 0 ? (
                      <div className="muted mono">
                        {r.cves.slice(0, 4).join(", ")}
                        {r.cves.length > 4 ? ` +${r.cves.length - 4}` : ""}
                      </div>
                    ) : null}
                  </td>
                  <td data-label="Severity">
                    <ToneBadge tone={severityTone(r.severity)}>
                      {severityLabel(r.severity || "unrated")}
                    </ToneBadge>
                  </td>
                  <td data-label="Status">
                    <ToneBadge
                      tone={statusTone(r.status)}
                      title={r.deployment?.state_reason}
                    >
                      {statusLabel(r.status)}
                    </ToneBadge>
                    <div className="muted">{statusDetail(r)}</div>
                  </td>
                  <td data-label="Devices">
                    {coverageLine(r)}
                    {r.groups.length > 0 ? (
                      <div className="muted">{r.groups.join(", ")}</div>
                    ) : null}
                  </td>
                  <td data-label="Actions">
                    <div className="chips">
                      {rowActions(r, can).map((a) => (
                        <button
                          key={a}
                          type="button"
                          className={
                            a === "expedite"
                              ? "button button-small button-danger"
                              : "button button-small"
                          }
                          disabled={busy}
                          onClick={() => start(a, r)}
                        >
                          {actionLabel(a)}
                        </button>
                      ))}
                      {isAdmin ? (
                        <button
                          type="button"
                          className={buttonVariants({ variant: "outline", size: "sm" })}
                          onClick={() => setEditing(r)}
                          title="What kind of update this is and which CVEs it fixes"
                        >
                          CVEs
                        </button>
                      ) : null}
                      {isAdmin && r.status === "deferred" ? (
                        <button
                          type="button"
                          className={buttonVariants({ variant: "outline", size: "sm" })}
                          disabled={busy}
                          onClick={() => start("undefer", r)}
                        >
                          {actionLabel("undefer")}
                        </button>
                      ) : null}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <DeploymentsPanel
        session={session}
        onUnauthenticated={onUnauthenticated}
        deployFor={deployFor}
        onChanged={data.reload}
      />
      <ApprovalsPanel
        session={session}
        onUnauthenticated={onUnauthenticated}
        onChanged={data.reload}
      />
      <ControlsPanel isAdmin={isAdmin} updates={rows} onChanged={data.reload} />
      {isAdmin ? <AutomationPanel onChanged={data.reload} /> : null}
      <CatalogPanel session={session} onUnauthenticated={onUnauthenticated} />
    </>
  );
}

function actionLabel(a: RowAction): string {
  switch (a) {
    case "approve":
      return "Approve";
    case "deploy":
      return "Deploy";
    case "defer":
      return "Defer";
    case "undefer":
      return "Stop deferring";
    case "expedite":
      return "Expedite now";
  }
}

function actionBody(a: RowAction, r: PatchUpdate): string {
  switch (a) {
    case "approve":
      return `Approval publishes the package for deployment${r.approvals_required > 1 ? `; it needs ${r.approvals_required} people at this severity` : ""}. The reason goes to the audit log.`;
    case "defer":
      return "Auto-approve rules leave it alone until then. It still counts against compliance on the devices that miss it. The reason goes to the audit log.";
    case "undefer":
      return "It goes back on the list as needed. The reason goes to the audit log.";
    case "expedite":
      return "Approves it if it still waits, then sends it through every ring now: no soak, no promotion window, no user deferral, maintenance windows ignored. It still halts if too many installs fail. When your workspace requires two people for this, a second person approves it first.";
    default:
      return "";
  }
}

/** The line under a row's status. */
function statusDetail(r: PatchUpdate): string {
  if (r.status === "deferred" && r.deferred_until) {
    return `until ${new Date(r.deferred_until).toLocaleDateString()}${r.defer_reason ? `: ${r.defer_reason}` : ""}`;
  }
  const d = r.deployment;
  if (d && (r.status === "deploying" || r.status === "failed")) {
    const ring = d.ring_name
      ? `${d.ring_name} ring`
      : `ring ${d.current_ring + 1}`;
    return d.promotion
      ? `${ring}: ${d.promotion.reason}`
      : `${ring} · ${d.state.replace(/_/g, " ")}`;
  }
  if (r.package_state === "quarantined" && r.approvals > 0) {
    return `${r.approvals} of ${r.approvals_required} approvals`;
  }
  if (r.controls > 0)
    return `${r.controls} compensating control${r.controls === 1 ? "" : "s"}`;
  return "";
}

/** Classification and CVE list of one patch: what ranks a KEV fix first. */
function MetaEditor({
  row,
  onDone,
}: {
  row: PatchUpdate;
  onDone: (message?: string) => void;
}) {
  const [cves, setCves] = useState(row.cves.join(", "));
  const [cls, setCls] = useState(row.classification);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  return (
    <form
      className="card"
      style={{ marginBottom: 12 }}
      onSubmit={(e) => {
        e.preventDefault();
        setBusy(true);
        setError(undefined);
        patchLiveApi
          .setMeta(row.package_id, {
            classification: cls,
            cves: cves
              .split(/[\s,]+/)
              .map((c) => c.trim())
              .filter(Boolean),
          })
          .then(() => onDone(`${row.title}: classification and CVEs saved.`))
          .catch((err) =>
            setError(err instanceof Error ? err.message : "Could not save"),
          )
          .finally(() => setBusy(false));
      }}
    >
      <h3 className="card-title">{row.title}</h3>
      {error ? <Notice>{error}</Notice> : null}
      <div className="field">
        <label htmlFor="meta-class">Classification</label>
        <select
          id="meta-class"
          className="select"
          value={cls}
          onChange={(e) => setCls(e.target.value)}
        >
          {CLASSIFICATIONS.map((c) => (
            <option key={c} value={c}>
              {classificationLabel(c)}
            </option>
          ))}
        </select>
      </div>
      <div className="field">
        <label htmlFor="meta-cves">
          CVEs it fixes (comma or space separated; ones in the title always
          count)
        </label>
        <Textarea
          id="meta-cves"
          className="mono"
          rows={2}
          value={cves}
          onChange={(e) => setCves(e.target.value)}
        />
      </div>
      <div className="chips">
        <button type="submit" className={buttonVariants({ variant: "default" })} disabled={busy}>
          {busy ? "Saving…" : "Save"}
        </button>
        <button type="button" className={buttonVariants({ variant: "outline" })} onClick={() => onDone()}>
          Cancel
        </button>
      </div>
    </form>
  );
}
