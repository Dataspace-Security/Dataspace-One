import { useEffect, useState } from "react";
import {
  api,
  type PatchDeployment,
  type PatchInstallScope,
  type PatchNewDeployment,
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
  targetStateLabel,
  targetStateTone,
  triggerLabel,
  rolloutActions,
  type RolloutAction,
} from "../../lib/patch";
import { FLEET_RINGS, patchLiveApi } from "../../lib/patchLive";
import { useAsync } from "../../lib/useAsync";
import { cn } from "@/lib/utils";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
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
                  </td>
                  <td data-label="State" data-card="badge">
                    <ToneBadge
                      tone={deploymentStateTone(d.state)}
                      title={d.state_reason}
                    >
                      {deploymentStateLabel(d.state)}
                    </ToneBadge>
                  </td>
                  <td data-label="Policy" data-card="meta" className="text-foreground-secondary">
                    {d.admin_only ? "Admin only" : "Users may defer"}
                    {d.deadline ? ` · ${deadlineText(d.deadline, false)}` : ""}
                  </td>
                  <td data-label="Targets" data-card="meta">
                    {countsSummary(d.counts) || "none yet"}
                  </td>
                  <td
                    data-label="Created" data-card="meta"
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
        <h2 className="m-0 text-[15px] font-semibold tracking-tight">{d.name}</h2>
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
          <label htmlFor="pull-ring" className="text-sm text-foreground-secondary">
            Pull back to
          </label>
          <select
            id="pull-ring"
            className="select"
            value={pullTo ?? ""}
            onChange={(e) =>
              setPullTo(
                e.target.value === "" ? undefined : Number(e.target.value),
              )
            }
          >
            <option value="">choose a ring</option>
            {d.rings.slice(0, d.current_ring).map((r, i) => (
              <option key={i} value={i}>
                {r.name}
              </option>
            ))}
          </select>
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

      {targets.length === 0 ? (
        <EmptyState>No devices are targeted yet.</EmptyState>
      ) : (
        <TargetTable targets={targets} />
      )}
    </div>
  );
}

function TargetTable({ targets }: { targets: PatchTarget[] }) {
  return (
    <div className={TABLE_CARD}>
      <table className="table-cards" data-cards="lines">
        <thead>
          <tr>
            <th>Device</th>
            <th>Ring</th>
            <th>State</th>
            <th>Deadline</th>
            <th>Deferred until</th>
            <th>Staged</th>
          </tr>
        </thead>
        <tbody>
          {targets.map((t) => {
            const pct = downloadPercent(t.bytes_done, t.bytes_total);
            return (
              <tr key={`${t.deployment_id}:${t.endpoint_id}`}>
                <td data-label="Device" data-card="title">
                  {t.hostname || t.endpoint_id}
                  {t.detail ? <div className="text-xs text-muted-foreground">{t.detail}</div> : null}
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
                <td data-label="Deferred until" data-card="meta" className="text-muted-foreground">
                  {t.deferred_until
                    ? `${relativeTime(t.deferred_until)}${t.defer_count ? ` (x${t.defer_count})` : ""}`
                    : "-"}
                </td>
                <td
                  data-label="Staged" data-card="meta"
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
          <label htmlFor="install-scope">Scope</label>
          <select
            id="install-scope"
            className="select"
            value={scopeKind}
            onChange={(e) =>
              setScopeKind(e.target.value as "all" | "ring" | "devices")
            }
          >
            <option value="all">Every staged device</option>
            <option value="ring">One ring</option>
            <option value="devices">Selected devices</option>
          </select>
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
  const [packageId, setPackageId] = useState(initialPackageId ?? "");
  const [name, setName] = useState("");
  const [ringMode, setRingMode] = useState<"fleet" | "groups">("fleet");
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
  const [justification, setJustification] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const rings = parseRings(ringsText);
  const rollback = operation === "rollback";
  const forcedAdminOnly = rollback || adminOnly;
  const needsDeadline = operation === "install" && !adminOnly && !deadline;
  const fleet = ringMode === "fleet";
  const ready =
    packageId !== "" &&
    name.trim() !== "" &&
    (fleet || rings.length > 0) &&
    !needsDeadline &&
    (!rollback || justification.trim() !== "");

  const submit = async () => {
    const body: PatchNewDeployment = {
      package_id: packageId,
      name: name.trim(),
      rings: fleet ? [] : rings,
      ring_mode: ringMode,
      speed: fleet ? speed : "",
      max_failure_pct: 20,
      max_retries: 2,
      window_start: windowStart,
      window_end: windowEnd,
      emergency: false,
      justification: justification.trim(),
      deadline: localToRFC3339(deadline),
      max_concurrent: 0,
      reboot_policy: rebootPolicy,
      ignore_windows: ignoreWindows,
      operation,
      auto_advance: autoAdvance,
      keep_apps_open: false,
      admin_only: forcedAdminOnly,
      bandwidth_kbps: bandwidth,
      defer_step_minutes: deferStep,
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

  return (
    <form
      className={CARD}
      onSubmit={(e) => {
        e.preventDefault();
        if (ready) void submit();
      }}
    >
      <h2 className="m-0 mb-3 text-[15px] font-semibold tracking-tight">
        New deployment
      </h2>
      {error ? <Notice>{error}</Notice> : null}
      <div className="field">
        <label htmlFor="dep-package">Approved package</label>
        <select
          id="dep-package"
          className="select"
          value={packageId}
          onChange={(e) => setPackageId(e.target.value)}
        >
          <option value="">Choose a package</option>
          {(approved.data?.packages ?? []).map((p) => (
            <option key={p.id} value={p.package_id}>
              {p.title} {p.version}
            </option>
          ))}
        </select>
      </div>
      <div className="field">
        <label htmlFor="dep-name">Name</label>
        <Input
          id="dep-name"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor="dep-op">Operation</label>
        <Select
          value={operation}
          onValueChange={(v) => setOperation(v)}
        >
          <SelectTrigger id="dep-op">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="install">
              Install
            </SelectItem>
            <SelectItem value="rollback">
              Roll back (admin only)
            </SelectItem>
          </SelectContent>
        </Select>
      </div>
      <div className="field">
        <label htmlFor="dep-ringmode">Rings</label>
        <Select
          value={ringMode}
          onValueChange={(v) => setRingMode(v as "fleet" | "groups")}
        >
          <SelectTrigger id="dep-ringmode">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="fleet">
              Fleet rings: {FLEET_RINGS.join(", ")}
            </SelectItem>
            <SelectItem value="groups">
              Named rings of device groups
            </SelectItem>
          </SelectContent>
        </Select>
      </div>
      {fleet ? (
        <div className="field">
          <label htmlFor="dep-speed">Speed</label>
          <Select
            value={speed}
            onValueChange={(v) => setSpeed(v)}
          >
            <SelectTrigger id="dep-speed">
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
      <div className="field">
        <label htmlFor="dep-deadline">
          Install deadline
          {needsDeadline ? " (required when users may defer)" : ""}
        </label>
        <Input
          id="dep-deadline"
          type="datetime-local"
          value={deadline}
          onChange={(e) => setDeadline(e.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor="dep-ws">Maintenance window start (UTC, HH:MM)</label>
        <Input
          id="dep-ws"
          type="time"
          value={windowStart}
          onChange={(e) => setWindowStart(e.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor="dep-we">Maintenance window end (UTC, HH:MM)</label>
        <Input
          id="dep-we"
          type="time"
          value={windowEnd}
          onChange={(e) => setWindowEnd(e.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor="dep-reboot">Reboot policy</label>
        <Select
          value={rebootPolicy}
          onValueChange={(v) => setRebootPolicy(v)}
        >
          <SelectTrigger id="dep-reboot">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="never">
              Never reboot
            </SelectItem>
            <SelectItem value="in_window">
              Reboot inside the window
            </SelectItem>
            <SelectItem value="at_deadline">
              Reboot at the deadline
            </SelectItem>
          </SelectContent>
        </Select>
      </div>
      <div className="field">
        <label htmlFor="dep-bw">
          Download bandwidth limit (kbps, 0 = none)
        </label>
        <Input
          id="dep-bw"
          type="number"
          className="max-w-[120px]"
          min={0}
          value={bandwidth}
          onChange={(e) => setBandwidth(Number(e.target.value))}
        />
      </div>
      <div className="field">
        <label htmlFor="dep-defer">
          Longest single postponement (minutes, 5 to 10080)
        </label>
        <Input
          id="dep-defer"
          type="number"
          className="max-w-[120px]"
          min={5}
          max={10080}
          value={deferStep}
          onChange={(e) => setDeferStep(Number(e.target.value))}
        />
      </div>
      <label className="checkbox">
        <input
          type="checkbox"
          checked={forcedAdminOnly}
          disabled={rollback}
          onChange={(e) => setAdminOnly(e.target.checked)}
        />
        Admin only: end users cannot defer or start the install
      </label>
      <label className="checkbox">
        <input
          type="checkbox"
          checked={ignoreWindows}
          onChange={(e) => setIgnoreWindows(e.target.checked)}
        />
        Allow administrators to install outside the maintenance window
      </label>
      {fleet ? null : (
        <label className="checkbox">
          <input
            type="checkbox"
            checked={autoAdvance}
            onChange={(e) => setAutoAdvance(e.target.checked)}
          />
          Advance to the next ring automatically
        </label>
      )}
      {rollback ? (
        <div className="field">
          <label htmlFor="dep-just">
            Justification (required for a rollback)
          </label>
          <Input
            id="dep-just"
            value={justification}
            onChange={(e) => setJustification(e.target.value)}
          />
        </div>
      ) : null}
      <Button type="submit" disabled={busy || !ready}>
        {busy ? "Creating…" : "Create deployment"}
      </Button>
    </form>
  );
}
