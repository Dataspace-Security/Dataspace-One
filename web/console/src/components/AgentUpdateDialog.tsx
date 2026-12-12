import { useState } from "react";
import { Link } from "react-router-dom";
import { Checkbox } from "@/components/ui/checkbox";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  agentUpdateApi,
  type AgentUpdateSpeed,
  type AgentUpdateStatus,
} from "../lib/agentUpdate";

/** How the fleet takes the release: the pilot ring first, or everyone. */
export type AgentUpdateScope = "pilot" | "all";

/** The speed each scope starts with (agentupdate.Service.Start): standard
 *  widens ring by ring after an hour's healthy soak; emergency widens as
 *  soon as each ring is checked. Both halt on failures. */
export function speedForScope(scope: AgentUpdateScope): AgentUpdateSpeed {
  return scope === "all" ? "emergency" : "standard";
}

/** Devices that will take the release: every device the rings count that
 *  is not already on it. */
export function devicesToUpdate(
  s: Pick<AgentUpdateStatus, "rings">,
  version: string,
): number {
  let n = 0;
  for (const r of s.rings ?? []) {
    for (const v of r.versions) if (v.version !== version) n += v.devices;
  }
  return n;
}

/** Package-installed agents too old to update themselves (state
 *  "managed"): they need one manual install, then follow every update. */
export function devicesNeedingManualInstall(
  s: Pick<AgentUpdateStatus, "states">,
): number {
  return (s.states ?? [])
    .filter((x) => x.state === "managed")
    .reduce((n, x) => n + x.devices, 0);
}

/**
 * The pop-up the "Update the agents" action opens, wherever it is shown
 * (the strip on every page, the agent card): it says what will happen and
 * starts the update in one step, instead of sending the person to Rollout
 * to find the controls.
 */
export function AgentUpdateDialog({
  open,
  onOpenChange,
  version,
  current,
  status,
  onStarted,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  version: string;
  current?: string;
  status?: AgentUpdateStatus;
  onStarted?: () => void;
}) {
  const [scope, setScope] = useState<AgentUpdateScope>("pilot");
  const autoOn = !!status?.auto?.enabled;
  const [turnOnAuto, setTurnOnAuto] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [done, setDone] = useState(false);

  const total = status ? devicesToUpdate(status, version) : undefined;
  const manual = status ? devicesNeedingManualInstall(status) : 0;
  const pilot = status?.rings?.[0];

  const start = async () => {
    setBusy(true);
    setError(undefined);
    try {
      await agentUpdateApi.start(version, speedForScope(scope));
      if (turnOnAuto && !autoOn) await agentUpdateApi.setAuto(true);
      setDone(true);
      onStarted?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const close = (o: boolean) => {
    if (!o) {
      setDone(false);
      setError(undefined);
    }
    onOpenChange(o);
  };

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Update the DSS ONE agent to {version}</DialogTitle>
          <DialogDescription>
            {current ? <>Your devices run {current}. </> : null}
            Each device downloads the new agent, checks its signature and
            installs it the way it was installed (Windows installer, .deb, .rpm
            or macOS package). Nobody has to do anything on the device.
          </DialogDescription>
        </DialogHeader>

        {done ? (
          <div className="notice notice-success" role="status">
            The update to {version} has started.{" "}
            {scope === "pilot"
              ? `The pilot devices take it first; the rest follow once they stay healthy.`
              : `Every device takes it at its next check-in.`}{" "}
            <Link to="/releases" onClick={() => close(false)}>
              Follow it on Rollout
            </Link>
          </div>
        ) : (
          <div className="flex flex-col gap-3">
            {total !== undefined ? (
              <p className="m-0 text-sm">
                <strong>{total}</strong> {total === 1 ? "device" : "devices"}{" "}
                will be updated.
              </p>
            ) : null}
            <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
              <legend className="mb-1 text-sm font-medium">
                Which devices first
              </legend>
              <label className="flex items-start gap-2 text-sm">
                <input
                  type="radio"
                  name="agent-update-scope"
                  checked={scope === "pilot"}
                  onChange={() => setScope("pilot")}
                />
                <span>
                  <strong>Pilot devices first (recommended)</strong>
                  <br />
                  {pilot
                    ? `${pilot.devices} pilot ${pilot.devices === 1 ? "device takes" : "devices take"} it now; the rest follow automatically after an hour if they stay healthy.`
                    : "The pilot ring takes it now; the rest follow automatically after an hour if it stays healthy."}
                </span>
              </label>
              <label className="flex items-start gap-2 text-sm">
                <input
                  type="radio"
                  name="agent-update-scope"
                  checked={scope === "all"}
                  onChange={() => setScope("all")}
                />
                <span>
                  <strong>All devices now</strong>
                  <br />
                  Every ring takes it as soon as the one before is checked. It
                  still stops by itself if devices fail to update.
                </span>
              </label>
            </fieldset>
            {!autoOn ? (
              <label className="flex items-start gap-2 text-sm">
                <Checkbox
                  checked={turnOnAuto}
                  onCheckedChange={(v) => setTurnOnAuto(v === true)}
                  aria-label="Update future versions automatically"
                />
                <span>
                  Update future versions automatically (pilot first, then
                  everyone)
                </span>
              </label>
            ) : (
              <p className="m-0 text-sm text-muted-foreground">
                Automatic updates are on: future versions start by themselves.
              </p>
            )}
            {manual > 0 ? (
              <p className="m-0 text-sm text-muted-foreground">
                {manual} {manual === 1 ? "device runs" : "devices run"} an agent
                older than self-updating packages: install the new version on{" "}
                {manual === 1 ? "it" : "them"} once, and{" "}
                {manual === 1 ? "it updates itself" : "they update themselves"}{" "}
                from then on.
              </p>
            ) : null}
            {error ? (
              <p className="m-0 text-sm text-destructive" role="alert">
                Could not start the update: {error}
              </p>
            ) : null}
          </div>
        )}

        <DialogFooter className="mt-2">
          {done ? (
            <Button variant="default" onClick={() => close(false)}>
              Done
            </Button>
          ) : (
            <>
              <Button variant="outline" onClick={() => close(false)}>
                Not now
              </Button>
              <Button variant="default" onClick={start} disabled={busy}>
                {busy ? "Starting…" : `Update to ${version}`}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
