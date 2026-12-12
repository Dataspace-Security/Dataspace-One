import { useEffect, useRef, useState } from "react";
import {
  api,
  type PatchDeployment,
  type PatchInstallScope,
  type PatchNewDeployment,
  type PatchPrestage,
  type PatchTarget,
} from "../../lib/api";
import { absoluteTime, relativeTime } from "../../lib/format";
import {
  canIgnoreWindow,
  countsSummary,
  deadlineText,
  deploymentStateLabel,
  deploymentStateTone,
  downloadPercent,
  installableCount,
  localToRFC3339,
  overdueCount,
  parseRings,
  prestageStateLabel,
  prestageStateTone,
  targetFailureLine,
  targetStateLabel,
  targetStateTone,
  triggerLabel,
  rebootLabel,
  rolloutActions,
  type RolloutAction,
} from "../../lib/patch";
import { FLEET_RINGS, patchLiveApi } from "../../lib/patchLive";
import { useAsync } from "../../lib/useAsync";
import { cn } from "@/lib/utils";
import { v2Enabled } from "../../lib/v2flag";
import {
  inHours,
  overridesChanged,
  presetOf,
  ReleasePatchForm,
} from "./ReleasePatch";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { DateTimeField, TimeField } from "../../components/date-time";
import {
  ConfirmReason,
  EmptyState,
  Loading,
  Notice,
} from "../../components/ui";
import {
  CARD,
  TABLE_CARD,
  PanelHead,
  isPatchAdmin,
  ToneBadge,
  type PatchPageProps,
} from "./shared";
import {
  ADVANCE_PATCH_THROUGH_RINGS_HINT,
  PromoteThroughRingsButton,
  walkNotice,
} from "../../components/PromoteThroughRings";

/**
 * Deployments, on the Patches page.
 *
 * Deployments, their delivery policy and the two-phase state of every target
 * (download and stage first, install later). Owner/admin can create a
 * deployment and ask staged devices to install now; the API enforces both
 * again. A deployment that end users may defer needs a deadline, so the form
 * says so up front rather than waiting for the server to refuse it. A new
 * deployment travels the fleet rings (pilot first) unless named device-group
 * rings are chosen.
 */
export function DeploymentsPanel({
  session,
  onUnauthenticated,
  deployFor,
  onDeployHandled,
  onChanged,
}: PatchPageProps & {
  /** A package the list asked to deploy: opens the form with it chosen. */
  deployFor?: string;
  /** The form for `deployFor` was created or closed: drop the hand-off. */
  onDeployHandled?: () => void;
  /** Something changed that the patch list should re-read. */
  onChanged?: () => void;
}) {
  const isAdmin = isPatchAdmin(session);
  const list = useAsync(() => api.patchDeployments(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  const [selected, setSelected] = useState<string | undefined>();
  const [creating, setCreating] = useState(false);
  const [notice, setNotice] = useState<string | undefined>();
  useEffect(() => {
    if (deployFor) setCreating(true);
  }, [deployFor]);

  const rows = list.data?.deployments ?? [];

  if (list.loading && !list.data) return <Loading />;
  if (list.error && !list.data) return <Notice>{list.error}</Notice>;

  return (
    <section
      aria-label="Deployments"
      id="deployments"
      className="flex min-w-0 flex-col gap-3"
    >
      <PanelHead
        title="Deployments"
        description="Approved patches rolling out ring by ring, and the history of past deployments."
        actions={
          isAdmin ? (
            <Button
              type="button"
              intent={creating ? "neutral" : "primary"}
              onClick={() => {
                if (creating && deployFor) onDeployHandled?.();
                setCreating((v) => !v);
              }}
            >
              {creating ? "Close form" : "New deployment"}
            </Button>
          ) : null
        }
      />
      {notice ? <Notice tone="success">{notice}</Notice> : null}
      {creating && isAdmin ? (
        <CreateDeployment
          key={deployFor ?? ""}
          initialPackageId={deployFor}
          onCreated={(d) => {
            setCreating(false);
            if (deployFor) onDeployHandled?.();
            setNotice(
              `Deployment ${d.name} created. It waits for approval before any device is told to download.`,
            );
            list.reload();
            onChanged?.();
          }}
        />
      ) : null}

      {rows.length === 0 ? (
        <EmptyState>
          No deployments yet. An approved patch sent to the fleet appears here
          while it rolls out.
        </EmptyState>
      ) : (
        <div className={TABLE_CARD}>
          <table className="table-cards" data-cards="lines">
            <thead>
              <tr>
                <th>Deployment</th>
                <th>State</th>
                <th>Policy</th>
                <th>Targets</th>
                <th>Created</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rows.map((d) => (
                <tr key={d.id}>
                  <td data-label="Deployment" data-card="title">
                    <span className="font-semibold">{d.name}</span>
                    <div className="text-xs text-muted-foreground">
                      {d.operation} · {d.rings[d.current_ring]?.name ?? "ring"}{" "}
                      ({d.current_ring + 1} of {d.rings.length})
                      {d.source && d.source !== "manual"
                        ? ` · ${d.source === "rule" ? "auto-approve rule" : "expedited"}`
                        : ""}
                    </div>
                    {d.methods ? (
                      <div className="mt-0.5 text-xs text-muted-foreground">
                        Find: {d.methods.discovery} Deploy: {d.methods.deploy}{" "}
                        Check: {d.methods.verify || "none"} Recovery:{" "}
                        {d.methods.recovery}
                        {d.methods.reboot
                          ? ` Restart: ${rebootLabel(d.methods.reboot)}.`
                          : ""}
                      </div>
                    ) : null}
                    {d.reboot_warning ? (
                      <div className="mt-1 rounded bg-warning/10 px-1.5 py-0.5 text-xs text-warning-foreground">
                        {d.reboot_warning}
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
                  <td
                    data-label="Policy"
                    data-card="meta"
                    className="text-foreground-secondary"
                  >
                    {d.admin_only ? "Admin only" : "Users may defer"}
                    {d.deadline ? ` · ${deadlineText(d.deadline, false)}` : ""}
                  </td>
                  <td data-label="Targets" data-card="meta">
                    {d.state === "pending_approval" && d.prestage_total
                      ? `${d.prestage_downloaded ?? 0} of ${d.prestage_total} downloaded, waiting for approval`
                      : countsSummary(d.counts) || "none yet"}
                  </td>
                  <td
                    data-label="Created"
                    data-card="meta"
                    className="text-xs whitespace-nowrap text-muted-foreground"
                    title={absoluteTime(d.created_at)}
                  >
                    {relativeTime(d.created_at)}
                  </td>
                  <td data-label="Details" data-card="full">
                    <Button
                      type="button"
                      size="sm"
                      intent="export"
                      onClick={() =>
                        setSelected(
                          selected === d.deployment_id
                            ? undefined
                            : d.deployment_id,
                        )
                      }
                    >
                      {selected === d.deployment_id ? "Hide" : "Details"}
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {selected ? (
        <DeploymentDetail
          id={selected}
          isAdmin={isAdmin}
          onUnauthenticated={onUnauthenticated}
          onChanged={() => {
            list.reload();
            onChanged?.();
          }}
        />
      ) : null}
    </section>
  );
}

/* --- Detail: per-device targets and the admin install action ------------- */

const ROLLOUT_DONE: Record<RolloutAction, string> = {
  pause: "Paused",
  resume: "Resumed",
  cancel: "Cancelled",
  advance: "Advanced to the next ring:",
  "advance-all": "Advanced through the remaining rings:",
};

/** The purpose colours (DESIGN-SYSTEM §4): pause amber, resume and
 *  advance green, cancel red. */
const ROLLOUT_INTENT: Record<RolloutAction, "undo" | "approve" | "danger"> = {
  pause: "undo",
  resume: "approve",
  cancel: "danger",
  advance: "approve",
  "advance-all": "approve",
};

const ROLLOUT_BODY: Record<RolloutAction, string> = {
  pause:
    "No new devices are assigned while it is paused; devices already downloading or staged carry on. The reason goes to the audit log.",
  resume:
    "Assignment continues from where it stopped. The reason goes to the audit log.",
  cancel:
    "Ends the deployment: nothing further is assigned and it cannot be restarted — create a new one to try again. The reason goes to the audit log.",
  advance: "",
  "advance-all": "",
};

function DeploymentDetail({
  id,
  isAdmin,
  onUnauthenticated,
  onChanged,
}: {
  id: string;
  isAdmin: boolean;
  onUnauthenticated: () => void;
  onChanged: () => void;
}) {
  const detail = useAsync(() => api.patchDeployment(id), [id], {
    refreshMs: 15_000,
    onUnauthenticated,
  });
  const [notice, setNotice] = useState<string | undefined>();
  const [failure, setFailure] = useState<string | undefined>();
  // The control waiting for a reason (every one but "advance"), and whether a
  // request is in flight.
  const [pending, setPending] = useState<RolloutAction | undefined>();
  const [working, setWorking] = useState(false);
  const [pullTo, setPullTo] = useState<number | undefined>();

  if (detail.loading && !detail.data) return <Loading />;
  if (detail.error && !detail.data) return <Notice>{detail.error}</Notice>;
  if (!detail.data) return null;

  const { deployment: d, targets } = detail.data;
  const prestage = detail.data.prestage ?? [];
  const installable = installableCount(targets);
  const overdue = overdueCount(targets);
  const controls = isAdmin ? rolloutActions(d) : [];
  const pendingControl = controls.find((c) => c.action === pending);

  const run = async (action: RolloutAction, reason: string) => {
    setWorking(true);
    setFailure(undefined);
    setNotice(undefined);
    try {
      if (action === "advance-all") {
        const { walk } = await api.advancePatchDeploymentThroughRings(
          d.deployment_id,
        );
        setNotice(walkNotice(d.name, walk));
      } else {
        await api.patchDeploymentAction(d.deployment_id, action, reason);
        setNotice(`${ROLLOUT_DONE[action]} ${d.name}.`);
      }
      setPending(undefined);
      detail.reload();
      onChanged();
    } catch (err) {
      // The server's own words ("can only pause an active deployment (is
      // paused)") are the explanation; the list is stale if it got here.
      setFailure(err instanceof Error ? err.message : "Could not do that");
      detail.reload();
    } finally {
      setWorking(false);
    }
  };

  return (
    <div className={cn(CARD, "flex min-w-0 flex-col gap-3")}>
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="m-0 text-[15px] font-semibold tracking-tight">
          {d.name}
        </h2>
        <ToneBadge tone={deploymentStateTone(d.state)} title={d.state_reason}>
          {deploymentStateLabel(d.state)}
        </ToneBadge>
      </div>
      <p className="m-0 text-[13px] text-foreground-secondary">
        {countsSummary(d.counts) || "No targets yet"}
        {overdue > 0 ? ` · ${overdue} overdue` : ""}. Bandwidth{" "}
        {d.bandwidth_kbps > 0 ? `${d.bandwidth_kbps} kbps` : "uncapped"}, reboot{" "}
        {d.reboot_policy.replace(/_/g, " ")}, defer step {d.defer_step_minutes}{" "}
        min
        {d.window_start ? `, window ${d.window_start}-${d.window_end} UTC` : ""}
        .
      </p>
      <div className="flex flex-wrap gap-2">
        <ToneBadge tone="info" title="Operation">
          {d.operation}
        </ToneBadge>
        {d.emergency ? (
          <ToneBadge tone="critical" title="Emergency deployment">
            emergency
          </ToneBadge>
        ) : null}
        {d.ring_mode === "fleet" ? (
          <ToneBadge tone="info" title="Ring mode">
            fleet · {d.speed || "standard"}
          </ToneBadge>
        ) : null}
        {d.max_concurrent > 0 ? (
          <ToneBadge tone="info" title="Concurrency cap">
            {d.max_concurrent} concurrent
          </ToneBadge>
        ) : (
          <ToneBadge tone="info" title="Concurrency">
            unlimited
          </ToneBadge>
        )}
        {d.keep_apps_open ? (
          <ToneBadge tone="info" title="Keep apps open">
            apps open
          </ToneBadge>
        ) : null}
        {d.ignore_windows ? (
          <ToneBadge tone="good" title="Ignores windows">
            ignore windows
          </ToneBadge>
        ) : null}
        {d.admin_only ? (
          <ToneBadge tone="good" title="Admin only">
            admin only
          </ToneBadge>
        ) : null}
        {d.auto_advance ? (
          <ToneBadge tone="good" title="Auto advance">
            auto advance
          </ToneBadge>
        ) : null}
      </div>
      {d.deadline ? (
        <p className="m-0 text-xs text-muted-foreground">
          Deadline: {deadlineText(d.deadline, false)}
        </p>
      ) : null}
      {d.approvals.length > 0 ? (
        <div className="text-xs">
          <span className="font-semibold">Approvals:</span>
          <ul className="m-0 mt-0.5 list-disc list-inside text-muted-foreground">
            {d.approvals.map((a, i) => (
              <li key={i}>
                <span className="text-foreground">{a.by}</span>
                {a.reason &&
                a.reason !== "deployment.created" &&
                a.reason !== "deployment.created_emergency" &&
                a.reason !== "deployment.created_rollback" ? (
                  <span> — {a.reason}</span>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {d.promotion ? (
        <p className="m-0 rounded-md bg-selection px-3 py-2 text-[13px] text-selection-foreground">
          <span className="font-semibold">
            {d.promotion.ring_name || `Ring ${d.current_ring + 1}`}:
          </span>{" "}
          {d.promotion.reason}
        </p>
      ) : null}
      {notice ? <Notice tone="success">{notice}</Notice> : null}
      {failure ? <Notice>{failure}</Notice> : null}

      {isAdmin &&
      (d.state === "active" || d.state === "paused") &&
      d.current_ring > 0 ? (
        <div className="flex flex-wrap items-center gap-2">
          <label
            htmlFor="pull-ring"
            className="text-sm text-foreground-secondary"
          >
            Pull back to
          </label>
          <Select
            value={pullTo === undefined ? undefined : String(pullTo)}
            onValueChange={(v) => setPullTo(Number(v))}
          >
            <SelectTrigger id="pull-ring">
              <SelectValue placeholder="Choose an earlier ring" />
            </SelectTrigger>
            <SelectContent>
              {d.rings.slice(0, d.current_ring).map((r, i) => (
                <SelectItem key={i} value={String(i)}>
                  {r.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      ) : null}
      {pullTo !== undefined ? (
        <ConfirmReason
          title={`Pull ${d.name} back to ${d.rings[pullTo]?.name ?? "that ring"}`}
          body="It pauses there, and machines in the later rings that have not started installing are cancelled; a device that already downloaded the patch is told to drop it. Installs already running or done stay. The reason goes to the audit log."
          confirmLabel="Pull back"
          busy={working}
          onConfirm={(reason) => {
            setWorking(true);
            setFailure(undefined);
            patchLiveApi
              .pull(d.deployment_id, pullTo, reason)
              .then((res) => {
                setNotice(
                  `Pulled back: ${res.cancelled} pending install${res.cancelled === 1 ? "" : "s"} cancelled${res.kept ? `, ${res.kept} already started or done` : ""}.`,
                );
                setPullTo(undefined);
                detail.reload();
                onChanged();
              })
              .catch((err) =>
                setFailure(
                  err instanceof Error ? err.message : "Could not pull back",
                ),
              )
              .finally(() => setWorking(false));
          }}
          onCancel={() => setPullTo(undefined)}
        />
      ) : null}

      {controls.length > 0 ? (
        <div
          className="flex flex-wrap items-center gap-2"
          role="group"
          aria-label="Rollout controls"
        >
          {isAdmin &&
          (d.state === "active" || d.state === "paused") &&
          (d.counts?.failed ?? 0) > 0 ? (
            <Button
              type="button"
              size="sm"
              intent="approve"
              disabled={working}
              onClick={async () => {
                setWorking(true);
                setFailure(undefined);
                setNotice(undefined);
                try {
                  const res = await api.retryFailedPatch(d.deployment_id);
                  setNotice(
                    `Retried ${res.retried} failed machine${res.retried === 1 ? "" : "s"}.`,
                  );
                  detail.reload();
                  onChanged();
                } catch (err) {
                  setFailure(
                    err instanceof Error ? err.message : "Could not retry",
                  );
                } finally {
                  setWorking(false);
                }
              }}
              title="Re-assign failed machines back to assigned with a fresh attempt count"
            >
              Retry failed
            </Button>
          ) : null}
          {controls.map((c) =>
            c.action === "advance-all" ? (
              <PromoteThroughRingsButton
                key={c.action}
                label={c.label}
                hint={ADVANCE_PATCH_THROUGH_RINGS_HINT}
                busy={false}
                disabled={working}
                size="sm"
                onClick={() => void run(c.action, "")}
              />
            ) : (
              <Button
                key={c.action}
                type="button"
                size="sm"
                intent={ROLLOUT_INTENT[c.action]}
                disabled={working}
                onClick={() =>
                  c.needsReason ? setPending(c.action) : void run(c.action, "")
                }
              >
                {c.label}
              </Button>
            ),
          )}
        </div>
      ) : null}

      {pendingControl ? (
        <ConfirmReason
          title={`${pendingControl.label}: ${d.name}`}
          body={ROLLOUT_BODY[pendingControl.action]}
          confirmLabel={pendingControl.label}
          busy={working}
          onConfirm={(reason) => void run(pendingControl.action, reason)}
          onCancel={() => setPending(undefined)}
        />
      ) : null}

      {isAdmin && d.state === "active" ? (
        <InstallStaged
          deployment={d}
          installable={installable}
          onDone={(msg) => {
            setNotice(msg);
            detail.reload();
            onChanged();
          }}
        />
      ) : null}

      {prestage.length > 0 &&
      (d.state === "pending_approval" ||
        prestage.some((p) => p.state === "discarded")) ? (
        <PrestageTable rows={prestage} />
      ) : null}

      {targets.length === 0 ? (
        d.state === "pending_approval" ? null : (
          <EmptyState>No devices are targeted yet.</EmptyState>
        )
      ) : (
        <TargetTable
          targets={targets}
          rollbackUnsupported={d.rollback_unsupported}
        />
      )}
    </div>
  );
}

function TargetTable({
  targets,
  rollbackUnsupported,
}: {
  targets: PatchTarget[];
  rollbackUnsupported: string;
}) {
  return (
    <div className={TABLE_CARD}>
      <table className="table-cards" data-cards="lines">
        <thead>
          <tr>
            <th>Device</th>
            <th>Ring</th>
            <th>State</th>
            <th>Exit code</th>
            <th>Deadline</th>
            <th>Deferred until</th>
            <th>Staged</th>
          </tr>
        </thead>
        <tbody>
          {targets.map((t) => {
            const pct = downloadPercent(t.bytes_done, t.bytes_total);
            const failure = targetFailureLine(
              t.state,
              t.detail,
              rollbackUnsupported,
            );
            return (
              <tr key={`${t.deployment_id}:${t.endpoint_id}`}>
                <td data-label="Device" data-card="title">
                  {t.hostname || t.endpoint_id}
                  {failure ? (
                    <div className="text-xs text-muted-foreground">
                      {failure}
                    </div>
                  ) : t.detail ? (
                    <div className="text-xs text-muted-foreground">
                      {t.detail}
                    </div>
                  ) : null}
                </td>
                <td data-label="Ring" data-card="meta" className="num">
                  {t.ring + 1}
                </td>
                <td data-label="State" data-card="badge">
                  <ToneBadge tone={targetStateTone(t.state)}>
                    {targetStateLabel(t.state)}
                    {t.state === "downloading" && pct !== undefined
                      ? ` ${pct}%`
                      : ""}
                  </ToneBadge>
                  {t.trigger ? (
                    <div className="text-xs text-muted-foreground">
                      {triggerLabel(t.trigger)}
                      {t.trigger_by ? ` (${t.trigger_by})` : ""}
                    </div>
                  ) : null}
                </td>
                <td data-label="Exit code" data-card="meta">
                  {t.exit_code !== 0 ||
                  t.state === "failed" ||
                  t.state === "installed" ||
                  t.state === "verified" ? (
                    <span
                      className={
                        t.exit_code === 0 ? "text-foreground" : "text-critical"
                      }
                    >
                      {t.exit_code !== 0 ? t.exit_code : "0"}
                    </span>
                  ) : (
                    <span className="text-muted-foreground">-</span>
                  )}
                </td>
                <td data-label="Deadline" data-card="chips">
                  {t.overdue ? (
                    <ToneBadge tone="critical">
                      {deadlineText(t.deadline, true)}
                    </ToneBadge>
                  ) : (
                    <span className="text-muted-foreground">
                      {deadlineText(t.deadline, false)}
                    </span>
                  )}
                </td>
                <td
                  data-label="Deferred until"
                  data-card="meta"
                  className="text-muted-foreground"
                >
                  {t.deferred_until
                    ? `${relativeTime(t.deferred_until)}${t.defer_count ? ` (x${t.defer_count})` : ""}`
                    : "-"}
                </td>
                <td
                  data-label="Staged"
                  data-card="meta"
                  className="text-muted-foreground"
                  title={absoluteTime(t.staged_at)}
                >
                  {t.staged_at ? relativeTime(t.staged_at) : "-"}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/**
 * Per-device download before approval: while the deployment waits for
 * approval, each device in its scope fetches the package and checks it
 * against the signed hash; it installs only once the deployment is approved.
 */
function PrestageTable({ rows }: { rows: PatchPrestage[] }) {
  const ready = rows.filter((r) => r.state === "downloaded").length;
  const live = rows.filter(
    (r) => r.state !== "discarded" && r.state !== "converted",
  ).length;
  return (
    <div className={TABLE_CARD}>
      <div className="px-3 pt-3 text-sm">
        <strong>Download before approval</strong>
        <span className="ml-2 text-muted-foreground">
          {ready} of {live} device{live === 1 ? "" : "s"} downloaded. Nothing
          installs until the deployment is approved.
        </span>
      </div>
      <table className="table-cards" data-cards="lines">
        <thead>
          <tr>
            <th>Device</th>
            <th>Download</th>
            <th>Updated</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={`${r.deployment_id}:${r.endpoint_id}`}>
              <td data-label="Device" data-card="title">
                {r.hostname || r.endpoint_id}
                {r.detail && r.state !== "downloaded" ? (
                  <div className="text-xs text-muted-foreground">
                    {r.detail}
                  </div>
                ) : null}
              </td>
              <td data-label="Download" data-card="badge">
                <ToneBadge tone={prestageStateTone(r.state)}>
                  {prestageStateLabel(
                    r.state,
                    r.sent,
                    r.bytes_done,
                    r.bytes_total,
                  )}
                </ToneBadge>
              </td>
              <td
                data-label="Updated"
                data-card="meta"
                className="text-muted-foreground"
                title={absoluteTime(r.updated_at)}
              >
                {r.updated_at ? relativeTime(r.updated_at) : "-"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/**
 * The admin "install staged now" action. Rendered for owner/admin only. It
 * touches staged or deferred devices only; a reason is required; the window
 * override is offered only when the deployment allows ignoring windows.
 */
function InstallStaged({
  deployment,
  installable,
  onDone,
}: {
  deployment: PatchDeployment;
  installable: number;
  onDone: (message: string) => void;
}) {
  const [scopeKind, setScopeKind] = useState<"all" | "ring" | "devices">("all");
  const [ring, setRing] = useState(1);
  const [devices, setDevices] = useState("");
  const [ignoreWindow, setIgnoreWindow] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const ids = devices
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const scopeReady =
    scopeKind === "all" ||
    (scopeKind === "ring" && ring >= 1) ||
    (scopeKind === "devices" && ids.length > 0);

  const submit = async () => {
    const scope: PatchInstallScope = {};
    if (scopeKind === "all") scope.all = true;
    if (scopeKind === "ring") scope.ring = ring - 1;
    if (scopeKind === "devices") scope.endpoint_ids = ids;
    if (canIgnoreWindow(deployment) && ignoreWindow) scope.ignore_window = true;
    setBusy(true);
    setError(undefined);
    try {
      const res = await api.installStagedPatch(
        deployment.deployment_id,
        scope,
        reason.trim(),
      );
      setReason("");
      onDone(
        `Install requested on ${res.requested} ${res.requested === 1 ? "device" : "devices"}.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (scopeReady && reason.trim()) void submit();
      }}
    >
      <fieldset className="fieldset">
        <legend>Install staged now</legend>
        <p className="mt-0 mb-3 text-[13px] text-foreground-secondary">
          Asks devices that have already downloaded the patch to install it now.
          Only staged or deferred devices are affected ({installable} right
          now).
        </p>
        {error ? <Notice>{error}</Notice> : null}
        <div className="field">
          <label htmlFor="install-scope">Which devices install now</label>
          <Select
            value={scopeKind}
            onValueChange={(v) => setScopeKind(v as "all" | "ring" | "devices")}
          >
            <SelectTrigger id="install-scope" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">
                Every device that has the patch staged
              </SelectItem>
              <SelectItem value="ring">One ring</SelectItem>
              <SelectItem value="devices">Devices I name</SelectItem>
            </SelectContent>
          </Select>
        </div>
        {scopeKind === "ring" ? (
          <div className="field">
            <label htmlFor="install-ring">Ring number (1 is the first)</label>
            <Input
              id="install-ring"
              type="number"
              className="max-w-[120px]"
              min={1}
              max={Math.max(1, deployment.rings.length)}
              value={ring}
              onChange={(e) => setRing(Number(e.target.value))}
            />
          </div>
        ) : null}
        {scopeKind === "devices" ? (
          <div className="field">
            <label htmlFor="install-devices">
              Endpoint ids (separated by commas or spaces)
            </label>
            <Input
              id="install-devices"
              value={devices}
              onChange={(e) => setDevices(e.target.value)}
            />
          </div>
        ) : null}
        {canIgnoreWindow(deployment) ? (
          <label className="checkbox">
            <input
              type="checkbox"
              checked={ignoreWindow}
              onChange={(e) => setIgnoreWindow(e.target.checked)}
            />
            Install outside the maintenance window
          </label>
        ) : null}
        <div className="field">
          <label htmlFor="install-reason">Reason</label>
          <Input
            id="install-reason"
            required
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Required, and written to the audit log."
          />
        </div>
        <Button
          type="submit"
          intent="approve"
          disabled={busy || !scopeReady || !reason.trim()}
        >
          {busy ? "Requesting…" : "Install staged now"}
        </Button>
      </fieldset>
    </form>
  );
}

/* --- Create -------------------------------------------------------------- */

function CreateDeployment({
  onCreated,
  initialPackageId,
}: {
  onCreated: (d: PatchDeployment) => void;
  initialPackageId?: string;
}) {
  const approved = useAsync(() => api.patchPackages("approved"), []);
  const existingDeps = useAsync(() => api.patchDeployments(), []);
  const [packageId, setPackageId] = useState(initialPackageId ?? "");
  const [name, setName] = useState("");
  const [ringMode, setRingMode] = useState<"fleet" | "groups" | "servers">(
    "fleet",
  );
  const [speed, setSpeed] = useState("standard");
  const [operation, setOperation] = useState("install");
  const [ringsText, setRingsText] = useState("");
  const [windowStart, setWindowStart] = useState("");
  const [windowEnd, setWindowEnd] = useState("");
  const [deadline, setDeadline] = useState("");
  const [rebootPolicy, setRebootPolicy] = useState("never");
  const [bandwidth, setBandwidth] = useState(0);
  const [deferStep, setDeferStep] = useState(240);
  const [adminOnly, setAdminOnly] = useState(false);
  const [ignoreWindows, setIgnoreWindows] = useState(false);
  const [autoAdvance, setAutoAdvance] = useState(false);
  const [emergency, setEmergency] = useState(false);
  const [keepAppsOpen, setKeepAppsOpen] = useState(false);
  // undefined: the workspace default (on unless turned off in settings).
  const [preDownload, setPreDownload] = useState<boolean | undefined>();
  const general = useAsync(() => patchLiveApi.patchSettings(), []);
  const preDownloadDefault = general.data?.pre_download !== false;
  const [maxConcurrent, setMaxConcurrent] = useState(0);
  const [prerequisiteId, setPrerequisiteId] = useState("");
  const [healthChecks, setHealthChecks] = useState<
    Array<{ type: "service_running" | "tcp_listening"; name: string }>
  >([]);
  const [justification, setJustification] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();

  // Auto-fill when a package is pre-selected via initialPackageId.
  useEffect(() => {
    if (initialPackageId && approved.data?.packages) {
      const pkg = approved.data.packages.find(
        (p) => p.package_id === initialPackageId,
      );
      if (pkg && name === "") {
        setName(pkg.title + " — " + new Date().toLocaleString());
        // The field holds local time; toISOString would be UTC.
        setDeadline(inHours(24 * 7));
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialPackageId, approved.data]);

  // v2: picking a package names the deployment after it and sets the
  // usual 7-day deadline, so the three choices are all it takes.
  useEffect(() => {
    if (!v2Enabled() || !packageId) return;
    const pkg = approved.data?.packages.find((p) => p.package_id === packageId);
    if (pkg && name === "") setName(`${pkg.title} ${pkg.version}`.trim());
    if (deadline === "") setDeadline(inHours(24 * 7));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [packageId, approved.data]);

  const rings = parseRings(ringsText);
  const rollback = operation === "rollback";
  const forcedAdminOnly = rollback || adminOnly;
  const needsDeadline =
    (operation === "install" || operation === "repair") &&
    !forcedAdminOnly &&
    !deadline;
  const fleet = ringMode === "fleet";
  const servers = ringMode === "servers";
  const serversSet = useRef({ reboot: false, concurrent: false });
  const needsJustification = emergency || rollback;
  const ready =
    packageId !== "" &&
    name.trim() !== "" &&
    (fleet || servers || rings.length > 0) &&
    (!servers || (windowStart !== "" && windowEnd !== "")) &&
    !needsDeadline &&
    (!needsJustification || justification.trim() !== "");

  const submit = async () => {
    const body: PatchNewDeployment = {
      package_id: packageId,
      name: name.trim(),
      rings: fleet || servers ? [] : rings,
      ring_mode: ringMode,
      speed: fleet ? speed : "",
      max_failure_pct: 20,
      max_retries: 2,
      window_start: windowStart,
      window_end: windowEnd,
      emergency: emergency,
      justification: justification.trim(),
      deadline: localToRFC3339(deadline),
      max_concurrent: maxConcurrent,
      reboot_policy: rebootPolicy,
      ignore_windows: ignoreWindows,
      operation,
      auto_advance: autoAdvance,
      keep_apps_open: keepAppsOpen,
      admin_only: forcedAdminOnly,
      bandwidth_kbps: bandwidth,
      defer_step_minutes: deferStep,
      health_checks: healthChecks
        .filter((h) => h.name.trim() !== "")
        .map((h) => ({ type: h.type, name: h.name.trim() })),
      prerequisite_deployment_id: prerequisiteId || undefined,
      pre_download: rollback ? undefined : preDownload,
    };
    setBusy(true);
    setError(undefined);
    try {
      onCreated(await api.createPatchDeployment(body));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(false);
    }
  };

  const packageField = (
    <>
      <div className="field">
        <label htmlFor="dep-package">Approved package</label>
        <Select value={packageId || undefined} onValueChange={setPackageId}>
          <SelectTrigger id="dep-package" className="w-full">
            <SelectValue placeholder="Choose an approved package" />
          </SelectTrigger>
          <SelectContent>
            {(approved.data?.packages ?? []).map((p) => (
              <SelectItem key={p.id} value={p.package_id}>
                {p.title} {p.version}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
    </>
  );
  const detailFields = (
    <>
      <div className="grid items-start gap-x-4 gap-y-3 sm:grid-cols-2">
        <div className="field">
          <label htmlFor="dep-name">Name</label>
          <Input
            id="dep-name"
            className="h-9"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="dep-op">Operation</label>
          <Select value={operation} onValueChange={(v) => setOperation(v)}>
            <SelectTrigger id="dep-op" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="install">Install</SelectItem>
              <SelectItem value="repair">
                Repair (re-run the installer)
              </SelectItem>
              <SelectItem value="rollback">Roll back (admin only)</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="field">
          <label htmlFor="dep-ringmode">Rings</label>
          <Select
            value={ringMode}
            onValueChange={(v) =>
              setRingMode(v as "fleet" | "groups" | "servers")
            }
          >
            <SelectTrigger id="dep-ringmode" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="fleet">
                Fleet rings: {FLEET_RINGS.join(", ")}
              </SelectItem>
              <SelectItem value="groups">
                Named rings of device groups
              </SelectItem>
              <SelectItem value="servers">
                Servers: machines tagged server, one at a time
              </SelectItem>
            </SelectContent>
          </Select>
        </div>
        {servers ? (
          <p className="text-xs text-muted-foreground sm:col-span-2">
            Only machines tagged server. One install at a time unless
            concurrency is raised. A maintenance window is required. This does
            not drain members from a load balancer; for that, declare the
            cluster under Settings, Servers and start a rolling run there. A
            database backup stays manual and is recorded on the change.
          </p>
        ) : null}
        {fleet ? (
          <div className="field">
            <label htmlFor="dep-speed">Speed</label>
            <Select value={speed} onValueChange={(v) => setSpeed(v)}>
              <SelectTrigger id="dep-speed" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="standard">
                  Standard: a day in each ring, widens when 90% installed
                </SelectItem>
                <SelectItem value="cautious">
                  Cautious: same gates, a person widens every ring
                </SelectItem>
                <SelectItem value="emergency">
                  Emergency: no ring waits, still halts on failures
                </SelectItem>
              </SelectContent>
            </Select>
          </div>
        ) : (
          <div className="field">
            <label htmlFor="dep-rings">
              Rings: one per line, as name: group, group
            </label>
            <Textarea
              id="dep-rings"
              rows={3}
              value={ringsText}
              onChange={(e) => setRingsText(e.target.value)}
              placeholder={"Pilot: it-staff\nEveryone: all-devices"}
            />
          </div>
        )}
      </div>
      <div className="grid items-start gap-x-4 gap-y-3 sm:grid-cols-2">
        <DateTimeField
          id="dep-deadline"
          label={
            needsDeadline
              ? "Install deadline (required if users may defer)"
              : "Install deadline"
          }
          value={deadline}
          onChange={setDeadline}
        />
        <div className="field !mb-0">
          <label htmlFor="dep-reboot">Reboot</label>
          <Select value={rebootPolicy} onValueChange={setRebootPolicy}>
            <SelectTrigger id="dep-reboot" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="never">Never reboot</SelectItem>
              <SelectItem value="in_window">
                Reboot inside the window
              </SelectItem>
              <SelectItem value="at_deadline">
                Reboot at the deadline
              </SelectItem>
            </SelectContent>
          </Select>
        </div>
        <TimeField
          id="dep-ws"
          label="Window start (UTC)"
          value={windowStart}
          onChange={setWindowStart}
        />
        <TimeField
          id="dep-we"
          label="Window end (UTC)"
          value={windowEnd}
          onChange={setWindowEnd}
        />
        <div className="field !mb-0">
          <label htmlFor="dep-bw">Download limit (kbps, 0 = none)</label>
          <Input
            id="dep-bw"
            type="number"
            className="h-9 max-w-[140px]"
            min={0}
            value={bandwidth}
            onChange={(e) => setBandwidth(Number(e.target.value))}
          />
        </div>
        <div className="field !mb-0">
          <label htmlFor="dep-defer">Longest postponement (minutes)</label>
          <Input
            id="dep-defer"
            type="number"
            className="h-9 max-w-[140px]"
            min={5}
            max={10080}
            value={deferStep}
            onChange={(e) => setDeferStep(Number(e.target.value))}
          />
        </div>
        <div className="field !mb-0">
          <label
            htmlFor="dep-max-concurrent"
            title="Machines updating at the same time. 0 means no limit."
          >
            Machines at once (0 = no limit)
          </label>
          <Input
            id="dep-max-concurrent"
            type="number"
            className="h-9 max-w-[140px]"
            min={0}
            value={maxConcurrent}
            onChange={(e) => setMaxConcurrent(Number(e.target.value))}
          />
        </div>
      </div>
      <div className="my-3 grid gap-2 sm:grid-cols-2">
        <label className="flex items-start gap-2 text-sm">
          <Checkbox
            checked={forcedAdminOnly}
            disabled={rollback}
            onCheckedChange={(v) => setAdminOnly(v === true)}
          />
          End users cannot defer or start the install
        </label>
        <label className="flex items-start gap-2 text-sm">
          <Checkbox
            checked={ignoreWindows}
            onCheckedChange={(v) => setIgnoreWindows(v === true)}
          />
          Admins may install outside the window
        </label>
        {fleet ? null : (
          <label className="flex items-start gap-2 text-sm">
            <Checkbox
              checked={autoAdvance}
              onCheckedChange={(v) => setAutoAdvance(v === true)}
            />
            Advance to the next ring on its own
          </label>
        )}
        <label
          className="flex items-start gap-2 text-sm"
          title="Uses the emergency speed. It still waits for approval."
        >
          <Checkbox
            checked={emergency}
            onCheckedChange={(v) => setEmergency(v === true)}
          />
          Emergency speed
        </label>
        <label
          className="flex items-start gap-2 text-sm"
          title="Leave applications open while the patch installs."
        >
          <Checkbox
            checked={keepAppsOpen}
            onCheckedChange={(v) => setKeepAppsOpen(v === true)}
          />
          Keep applications open during install
        </label>
        {rollback ? null : (
          <label
            className="flex items-start gap-2 text-sm"
            title="Each device downloads the package while this deployment waits for approval, so it can install as soon as it is approved. Nothing installs before approval."
          >
            <Checkbox
              checked={preDownload ?? preDownloadDefault}
              onCheckedChange={(v) => setPreDownload(v === true)}
            />
            Download on devices before approval
          </label>
        )}
      </div>
      <div className="field">
        <label
          htmlFor="dep-prereq"
          title="Optional deployment that must finish before this deployment can start."
        >
          Wait for another deployment
        </label>
        <Select
          value={prerequisiteId || "none"}
          onValueChange={(v) => setPrerequisiteId(v === "none" ? "" : v)}
        >
          <SelectTrigger id="dep-prereq" className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="none">
              None. This one can start on its own.
            </SelectItem>
            {(existingDeps.data?.deployments ?? []).map((dep) => (
              <SelectItem key={dep.deployment_id} value={dep.deployment_id}>
                {dep.name} ({dep.state})
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <div className="field">
        <div className="flex items-center justify-between gap-2">
          <span
            className="text-sm font-medium"
            title="Fixed post-install checks the agent verifies after installing the update."
          >
            Post-install health checks
          </span>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() =>
              setHealthChecks([
                ...healthChecks,
                { type: "service_running", name: "" },
              ])
            }
            title="Add a service or TCP port check that must succeed after install."
          >
            Add check
          </Button>
        </div>
        {healthChecks.map((hc, idx) => (
          <div key={idx} className="mt-2 flex flex-wrap items-center gap-2">
            <Select
              value={hc.type}
              onValueChange={(v) => {
                const next = [...healthChecks];
                next[idx] = {
                  ...hc,
                  type: v as "service_running" | "tcp_listening",
                };
                setHealthChecks(next);
              }}
            >
              <SelectTrigger
                aria-label={`Health check ${idx + 1} type`}
                className="w-[220px]"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="service_running">
                  A Windows service is running
                </SelectItem>
                <SelectItem value="tcp_listening">
                  A TCP port is accepting connections
                </SelectItem>
              </SelectContent>
            </Select>
            <Input
              aria-label={`Health check ${idx + 1} target`}
              className="max-w-[220px]"
              placeholder={
                hc.type === "service_running"
                  ? "Service name (e.g. wuauserv)"
                  : "Port (e.g. 443)"
              }
              value={hc.name}
              onChange={(e) => {
                const next = [...healthChecks];
                next[idx] = { ...hc, name: e.target.value };
                setHealthChecks(next);
              }}
              title="Service name or TCP port number to verify after install."
            />
            <Button
              type="button"
              size="sm"
              intent="danger"
              onClick={() =>
                setHealthChecks(healthChecks.filter((_, j) => j !== idx))
              }
              title="Remove this post-install health check."
            >
              Remove
            </Button>
          </div>
        ))}
      </div>
    </>
  );
  const justificationField = (
    <>
      {needsJustification ? (
        <div className="field">
          <label htmlFor="dep-just">
            {rollback
              ? "Justification (required for a rollback)"
              : "Emergency justification (required)"}
          </label>
          <Input
            id="dep-just"
            value={justification}
            onChange={(e) => setJustification(e.target.value)}
            placeholder={
              rollback
                ? "Why is this rollback needed?"
                : "Why is this emergency?"
            }
          />
        </div>
      ) : null}
    </>
  );
  const submitRow = (
    <>
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={busy || !ready}>
          {busy ? "Creating…" : "Create deployment"}
        </Button>
        {initialPackageId && ready ? (
          <Button
            type="button"
            intent="approve"
            disabled={busy}
            onClick={() => void submit()}
            title="Create this deployment immediately using the pre-filled fleet and deadline defaults."
          >
            Patch now with defaults
          </Button>
        ) : null}
      </div>
    </>
  );

  if (v2Enabled())
    return (
      <ReleasePatchForm
        error={error}
        packageField={packageField}
        detailFields={detailFields}
        justificationField={justificationField}
        pkg={(approved.data?.packages ?? []).find(
          (p) => p.package_id === packageId,
        )}
        preset={presetOf(ringMode, speed, emergency)}
        onPreset={(next) => {
          if (next === "servers") {
            setRingMode("servers");
            setEmergency(false);
            // Remember what the preset itself set, so leaving it undoes
            // exactly that and nothing the person chose.
            serversSet.current = {
              reboot: rebootPolicy !== "in_window",
              concurrent: maxConcurrent === 0,
            };
            setRebootPolicy("in_window");
            if (maxConcurrent === 0) setMaxConcurrent(1);
            return;
          }
          if (ringMode === "servers") {
            if (serversSet.current.reboot) setRebootPolicy("never");
            if (serversSet.current.concurrent) setMaxConcurrent(0);
            serversSet.current = { reboot: false, concurrent: false };
          }
          setRingMode("fleet");
          setSpeed(next);
          setEmergency(next === "emergency");
          // Emergency means a 24 h deadline: bring a later one in.
          if (
            next === "emergency" &&
            (!deadline ||
              new Date(deadline).getTime() >
                Date.now() + 24 * 3600_000 + 60_000)
          )
            setDeadline(inHours(24));
        }}
        deadline={deadline}
        onDeadline={setDeadline}
        rebootPolicy={rebootPolicy}
        changed={overridesChanged({
          operation: operation !== "install",
          reboot: rebootPolicy !== "never",
          window: windowStart !== "" || windowEnd !== "",
          bandwidth: bandwidth !== 0,
          deferral: deferStep !== 240 || forcedAdminOnly,
          "machines at once": maxConcurrent !== 0,
          "pre-download": preDownload !== undefined,
          dependencies: prerequisiteId !== "",
          "health checks": healthChecks.length > 0,
        })}
        busy={busy}
        ready={ready}
        notReadyReason={
          servers && (windowStart === "" || windowEnd === "")
            ? "Servers patch inside a maintenance window: set its start and end under Overrides."
            : undefined
        }
        onSubmit={() => void submit()}
      />
    );

  return (
    <form
      className={`${CARD} flex flex-col gap-3 [&_.field]:mb-0`}
      onSubmit={(e) => {
        e.preventDefault();
        if (ready) void submit();
      }}
    >
      <h2 className="m-0 mb-3 text-[15px] font-semibold tracking-tight">
        New deployment
      </h2>
      {error ? <Notice>{error}</Notice> : null}
      {packageField}
      {detailFields}
      {justificationField}
      {submitRow}
    </form>
  );
}
