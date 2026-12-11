import { useState } from "react";
import { Link } from "react-router-dom";
import { absoluteTime, relativeTime } from "../lib/format";
import { patchLiveApi, rebootLine } from "../lib/patchLive";
import { prestageStateLabel } from "../lib/patch";
import { useAsync } from "../lib/useAsync";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
// Maps the domain tone names (lib/*.ts) onto shadcn badge variants, so a
// status badge keeps its meaning on the new primitives.
function badgeVariant(
  tone: string,
): "success" | "warning" | "destructive" | "muted" | "secondary" | "info" {
  switch (tone) {
    case "good":
    case "success":
      return "success";
    case "warning":
    case "serious":
      return "warning";
    case "critical":
      return "destructive";
    case "info":
      return "info";
    default:
      return "muted";
  }
}

const STATE_WORDS: Record<string, [string, string]> = {
  compliant: ["Fully patched", "good"],
  missing: ["Missing patches", "critical"],
  updates_available: ["Updates available", "info"],
  out_of_support: ["Out of support", "critical"],
  restart_needed: ["Restart needed", "warning"],
  failed: ["Failed", "critical"],
  not_compliant: ["Not compliant", "critical"],
  offline: ["Offline", "warning"],
  inventory_stale: ["Inventory stale", "warning"],
  lost_after_install: ["Lost after install", "critical"],
  drifted: ["Drifted", "critical"],
  waiting_first_checkin: ["Waiting for check-in", "warning"],
  retired: ["Retired", "info"],
  unknown: ["Not confirmed", "warning"],
};

/**
 * "Patches", in the device drawer (tenants with Patcher): whether this device
 * has every approved patch -- the same per-device state the compliance figure
 * is counted from -- which ones it misses, and whether a restart is pending,
 * how often the user put it off and whether one is scheduled.
 */
export function DevicePatches({ deviceId }: { deviceId: string }) {
  const st = useAsync(() => patchLiveApi.device(deviceId), [deviceId], {
    refreshMs: 60_000,
  });
  const hist = useAsync(
    () => patchLiveApi.deviceHistory(deviceId),
    [deviceId],
    {
      refreshMs: 60_000,
    },
  );
  const [restartMsg, setRestartMsg] = useState<string | undefined>();
  const [restarting, setRestarting] = useState(false);
  // "Restart computer…" restarts the whole machine, so it asks first.
  const [confirmRestart, setConfirmRestart] = useState(false);
  const d = st.data;
  if (!d) {
    return st.error ? (
      <section aria-label="Patches" style={{ marginTop: 12 }}>
        <h3 className="card-title">Patches</h3>
        <p className="text-xs text-muted-foreground mt-1.5">{st.error}</p>
      </section>
    ) : null;
  }
  const [word, tone] = STATE_WORDS[d.state] ?? [d.state, "neutral"];
  const requestRestart = async () => {
    setRestarting(true);
    setRestartMsg(undefined);
    try {
      await patchLiveApi.requestDeviceRestart(
        deviceId,
        "Requested from device details",
      );
      setRestartMsg(
        "Computer restart requested: at its next check-in the device warns the person signed in and restarts 10 minutes later.",
      );
    } catch (err) {
      setRestartMsg(
        err instanceof Error ? err.message : "Could not request restart",
      );
    } finally {
      setRestarting(false);
    }
  };
  const historyRows = (hist.data ?? []).slice(0, 8);
  return (
    <section aria-label="Patches" style={{ marginTop: 12 }}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="card-title">Patches</h3>
        <div className="flex flex-wrap items-center gap-2">
          <a
            href={`/api/v1/patch/devices/${encodeURIComponent(deviceId)}/history?format=csv`}
            className="text-xs text-primary underline-offset-4 hover:underline"
            title="Download this endpoint's full patch transition history as a CSV file."
          >
            Export history CSV
          </a>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={restarting}
            onClick={() => setConfirmRestart(true)}
            title="Restart the whole computer, for example to finish installing patches. To restart only the DSS ONE agent, use Restart agent on the Agent tab."
          >
            {restarting ? "Requesting…" : "Restart computer…"}
          </Button>
          <Dialog open={confirmRestart} onOpenChange={setConfirmRestart}>
            <DialogContent className="sm:max-w-md">
              <DialogHeader>
                <DialogTitle>Restart this computer?</DialogTitle>
                <DialogDescription>
                  The whole computer restarts, not just the agent. At its next
                  check-in the device warns the person signed in, then restarts
                  10 minutes later; unsaved work in open apps can be lost. To
                  restart only the DSS ONE agent, use Restart agent on the Agent
                  tab instead.
                </DialogDescription>
              </DialogHeader>
              <DialogFooter className="mt-2">
                <Button
                  variant="outline"
                  type="button"
                  onClick={() => setConfirmRestart(false)}
                >
                  Cancel
                </Button>
                <Button
                  type="button"
                  variant="destructive"
                  onClick={() => {
                    setConfirmRestart(false);
                    void requestRestart();
                  }}
                >
                  Restart computer
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </div>
      </div>
      {restartMsg ? (
        <p className="mt-1 text-xs text-muted-foreground">{restartMsg}</p>
      ) : null}
      <dl className="device-fields">
        <div>
          <dt>Patch state</dt>
          <dd>
            <Badge
              variant={badgeVariant(tone)}
              className="rounded-full border-0"
              title={d.reason}
            >
              <span
                className="size-1.5 shrink-0 rounded-full bg-current"
                aria-hidden="true"
              />
              {word}
            </Badge>
          </dd>
        </div>
        <div>
          <dt>Restart</dt>
          <dd
            title={
              d.reboot_pending_since
                ? `pending since ${absoluteTime(d.reboot_pending_since)}`
                : undefined
            }
          >
            {rebootLine(d)}
            {d.reboot_pending && d.reboot_pending_since
              ? ` (${relativeTime(d.reboot_pending_since)})`
              : ""}
          </dd>
        </div>
        <div>
          <dt>Inventory</dt>
          <dd>
            {d.inventory_at ? relativeTime(d.inventory_at) : "never reported"}
          </dd>
        </div>
        <div className="full">
          <dt>Missing</dt>
          <dd className="wrap">
            {d.missing_patches.length === 0
              ? "nothing approved"
              : d.missing_patches.map((p) => p.title).join(", ")}
            {d.excepted_patches.length > 0
              ? ` · ${d.excepted_patches.length} under a compensating control`
              : ""}{" "}
            <Link to="/patches/needed">Patches</Link>
          </dd>
        </div>
        {(d.prestage ?? []).length > 0 ? (
          <div className="full">
            <dt title="Packages of deployments waiting for approval, downloaded to this device ahead of time. Nothing installs until a deployment is approved.">
              Before approval
            </dt>
            <dd className="wrap">
              {(d.prestage ?? [])
                .map(
                  (p) =>
                    `${p.deployment_name || p.package_id}: ${prestageStateLabel(
                      p.state,
                      p.sent,
                      p.bytes_done,
                      p.bytes_total,
                    )}`,
                )
                .join(" · ")}
            </dd>
          </div>
        ) : null}
      </dl>
      {historyRows.length > 0 ? (
        <div className="mt-3">
          <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            Recent patch history
          </h4>
          <ul className="mt-1 space-y-1 text-xs">
            {historyRows.map((h) => (
              <li
                key={h.id}
                className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 py-1 last:border-b-0"
              >
                <span>
                  <strong>{h.package_id || h.deployment_id || "update"}</strong>{" "}
                  · {h.state}
                  {h.exit_code ? ` (exit ${h.exit_code})` : ""}
                  {h.detail ? ` — ${h.detail}` : ""}
                </span>
                <span
                  className="text-muted-foreground"
                  title={absoluteTime(h.reported_at)}
                >
                  {relativeTime(h.reported_at)}
                </span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}
