import { useState } from "react";
import {
  agentSecurityApi,
  deviceTamperHeadline,
  hasUninstallCode,
  tamperKindLabel,
  tamperKindTone,
  type RevealedCode,
} from "../lib/agentSecurity";
import {
  agentUpdateApi,
  deviceNextUpdate,
  deviceUpdateLine,
  updateStateLabel,
  updateStateTone,
  type DeviceAgentUpdate,
  type DeviceUpdateMode,
} from "../lib/agentUpdate";
import { Segmented } from "./ui";
import { relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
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

/**
 * "Agent" and "Tamper protection", for the device drawer: the agent's
 * version and where its update stands, whether it is protected against
 * removal, what it has reported, and -- for those who may take protection
 * off a machine -- this device's uninstall code.
 *
 * The code is shown once, after a reason, and the reveal is audited with
 * that reason; the code itself is never logged. Retired devices are
 * included on purpose: a retired machine cannot be told protection is off,
 * so its code is the only way to remove the agent from it.
 */
export function DeviceAgentSecurity({
  deviceId,
  os,
  canReveal,
  canReadTamper = true,
  canUpdate,
}: {
  deviceId: string;
  os: string;
  /** Owners and admins (rollout.manage): Update now and the update mode. */
  canUpdate?: boolean;
  /** Owners and admins: revealing a code takes protection off a machine. */
  canReveal?: boolean;
  /**
   * Owners, admins and auditors: the server answers anyone else's request
   * for tamper state with 403, so the section is left out rather than shown
   * as an error.
   */
  canReadTamper?: boolean;
}) {
  const upd = useAsync(() => agentUpdateApi.device(deviceId), [deviceId], {
    refreshMs: 60_000,
  });
  const tam = useAsync(
    () =>
      canReadTamper
        ? agentSecurityApi.deviceTamper(deviceId)
        : Promise.resolve(undefined),
    [deviceId, canReadTamper],
    {
      refreshMs: 60_000,
    },
  );

  const t = tam.data;
  const headline = t ? deviceTamperHeadline(t, os) : undefined;
  const open = (t?.reports ?? []).filter(
    (r) => !r.acknowledged_at && r.kind !== "uninstall_authorized",
  );

  return (
    <section aria-label="Agent and tamper protection" style={{ marginTop: 12 }}>
      <h3 className="card-title">Agent</h3>
      {upd.data ? (
        <p
          className="text-xs text-muted-foreground mt-1.5"
          style={{ margin: 0 }}
        >
          {upd.data.state ? (
            <Badge
              variant={badgeVariant(updateStateTone(upd.data.state))}
              className="rounded-full border-0"
              style={{ marginRight: 6 }}
            >
              <span
                className="size-1.5 shrink-0 rounded-full bg-current"
                aria-hidden="true"
              />
              {updateStateLabel(upd.data.state)}
            </Badge>
          ) : null}
          {deviceUpdateLine(upd.data)}
          {upd.data.state === "failed" && upd.data.detail
            ? ` ${upd.data.detail}`
            : ""}
        </p>
      ) : upd.error ? (
        <p
          className="text-xs font-semibold text-destructive mt-1.5"
          style={{ margin: 0 }}
        >
          Could not read this device's agent update: {upd.error}
        </p>
      ) : null}
      {upd.data ? (
        <AgentUpdateActions
          deviceId={deviceId}
          data={upd.data}
          canUpdate={canUpdate ?? false}
          onChanged={upd.reload}
        />
      ) : null}

      {canReadTamper ? (
        <>
          <h3 className="card-title" style={{ marginTop: 12 }}>
            Tamper protection
            {headline ? (
              <Badge
                variant={badgeVariant(headline.tone)}
                className="rounded-full border-0"
                style={{ marginLeft: 8 }}
              >
                <span
                  className="size-1.5 shrink-0 rounded-full bg-current"
                  aria-hidden="true"
                />
                {headline.label}
              </Badge>
            ) : null}
          </h3>
          {tam.error && !t ? (
            <p
              className="text-xs font-semibold text-destructive mt-1.5"
              style={{ margin: 0 }}
            >
              Could not read this device's tamper state: {tam.error}
            </p>
          ) : null}
          {t && headline ? (
            <>
              <p
                className="text-xs text-muted-foreground mt-1.5"
                style={{ margin: 0 }}
              >
                {headline.note}
              </p>
              {open.length > 0 ? (
                <ul
                  className="text-xs text-muted-foreground mt-1.5"
                  style={{ margin: "6px 0 0", paddingLeft: 18 }}
                >
                  {open.slice(0, 3).map((r) => (
                    <li key={r.id}>
                      <Badge
                        variant={badgeVariant(tamperKindTone(r.kind))}
                        className="rounded-full border-0"
                      >
                        <span
                          className="size-1.5 shrink-0 rounded-full bg-current"
                          aria-hidden="true"
                        />
                        {tamperKindLabel(r.kind)}
                      </Badge>{" "}
                      {relativeTime(r.occurred_at)}
                      {r.detail ? ` — ${r.detail}` : ""}
                    </li>
                  ))}
                </ul>
              ) : null}
              {canReveal && open.length > 0 ? (
                <Acknowledge deviceId={deviceId} onDone={tam.reload} />
              ) : null}
              {canReveal && hasUninstallCode(t) ? (
                <UninstallCode deviceId={deviceId} />
              ) : null}
            </>
          ) : null}
        </>
      ) : null}
    </section>
  );
}

function Acknowledge({
  deviceId,
  onDone,
}: {
  deviceId: string;
  onDone: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  return (
    <p
      className="text-xs text-muted-foreground mt-1.5"
      style={{ margin: "6px 0 0" }}
    >
      <button
        type="button"
        className="linklike"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          setError(undefined);
          try {
            await agentSecurityApi.acknowledge(deviceId);
            onDone();
          } catch (err) {
            setError(
              err instanceof Error ? err.message : "Could not acknowledge",
            );
          } finally {
            setBusy(false);
          }
        }}
      >
        Mark these reports as dealt with
      </button>
      {error ? <span className="attention"> {error}</span> : null}
    </p>
  );
}

/** "Show uninstall code": confirm with a reason, show once, copy. */
export function UninstallCode({ deviceId }: { deviceId: string }) {
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [code, setCode] = useState<RevealedCode>();
  const [copied, setCopied] = useState(false);

  const reveal = async () => {
    setBusy(true);
    setError(undefined);
    try {
      setCode(await agentSecurityApi.revealCode(deviceId, reason.trim()));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not show the code");
    } finally {
      setBusy(false);
    }
  };

  const done = () => {
    setCode(undefined);
    setOpen(false);
    setReason("");
    setCopied(false);
  };

  if (!open) {
    return (
      <p
        className="text-xs text-muted-foreground mt-1.5"
        style={{ margin: "8px 0 0" }}
      >
        <button
          type="button"
          className="linklike"
          onClick={() => setOpen(true)}
        >
          Show uninstall code
        </button>{" "}
        — removes the agent from this device; recorded in the audit log.
      </p>
    );
  }

  if (code) {
    return (
      <section aria-label="Uninstall code" style={{ marginTop: 8 }}>
        <p
          className="text-xs text-muted-foreground mt-1.5"
          style={{ margin: 0 }}
        >
          This code removes the agent from this device only. It is not shown
          again; rotating agent secrets in Security controls replaces it.
        </p>
        <p
          className="mono"
          data-testid="uninstall-code"
          style={{ fontSize: 20, letterSpacing: "0.08em", margin: "6px 0" }}
        >
          {code.code}
        </p>
        {code.note ? (
          <p
            className="text-xs font-semibold text-destructive mt-1.5"
            style={{ margin: "0 0 6px" }}
          >
            {code.note}
          </p>
        ) : null}
        <Button
          variant="outline"
          size="sm"
          type="button"
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(code.code);
              setCopied(true);
            } catch {
              // No clipboard permission: the code is still selectable above.
            }
          }}
        >
          {copied ? "Copied" : "Copy"}
        </Button>{" "}
        <Button variant="outline" size="sm" type="button" onClick={done}>
          Done
        </Button>
      </section>
    );
  }

  return (
    <form
      className="notice notice-warning confirm-inline"
      aria-label="Show uninstall code"
      style={{ marginTop: 8 }}
      onSubmit={(e) => {
        e.preventDefault();
        if (reason.trim() && !busy) void reveal();
      }}
    >
      <strong>Show this device's uninstall code?</strong>
      <span>
        Anyone with the code and administrator rights on this device can remove
        its agent. Your reason is written to the audit log; the code is not.
      </span>
      <div className="confirm-inline-row">
        <Input
          type="text"
          aria-label="Reason (recorded in the audit log)"
          placeholder="Reason (recorded in the audit log)"
          maxLength={500}
          autoFocus
          value={reason}
          onChange={(e) => setReason(e.target.value)}
        />
        <Button
          variant="destructive"
          size="sm"
          type="submit"
          disabled={busy || !reason.trim()}
        >
          {busy ? "Working…" : "Show code"}
        </Button>
        <Button variant="outline" size="sm" type="button" onClick={done}>
          Cancel
        </Button>
      </div>
      {error ? (
        <span className="attention" role="alert">
          {error}
        </span>
      ) : null}
    </form>
  );
}

const MODE_OPTIONS: readonly {
  value: DeviceUpdateMode;
  label: string;
  hint: string;
}[] = [
  {
    value: "follow",
    label: "Follow workspace",
    hint: "Takes a new version when the update reaches this device's ring, started by hand or by automatic agent updates.",
  },
  {
    value: "auto",
    label: "Always automatic",
    hint: "Takes every new version as soon as the server has it, without waiting for its ring, unless that version was halted or rolled back.",
  },
  {
    value: "hold",
    label: "Hold",
    hint: "Stays on its version: no ring offers it anything until you choose Update now or switch back.",
  },
];

/**
 * What this device gets next and when, its update mode, and Update now: one
 * action for every install (the binary, or the .deb, .rpm, .msi or .pkg it
 * came from, which the agent installs with the system installer).
 */
function AgentUpdateActions({
  deviceId,
  data,
  canUpdate,
  onChanged,
}: {
  deviceId: string;
  data: DeviceAgentUpdate;
  canUpdate: boolean;
  onChanged: () => void;
}) {
  const [busy, setBusy] = useState<string>();
  const [message, setMessage] = useState<{ ok: boolean; text: string }>();
  // The "Update to X" confirmation pop-up.
  const [confirmNow, setConfirmNow] = useState(false);
  // The "Restart agent" confirmation pop-up.
  const [confirmRestart, setConfirmRestart] = useState(false);
  const mode = data.mode ?? "follow";
  const run = async (label: string, fn: () => Promise<string>) => {
    setBusy(label);
    setMessage(undefined);
    try {
      setMessage({ ok: true, text: await fn() });
      onChanged();
    } catch (err) {
      setMessage({
        ok: false,
        text: err instanceof Error ? err.message : "Something went wrong",
      });
    } finally {
      setBusy(undefined);
    }
  };
  const latest = data.latest;
  const canUpdateNow =
    canUpdate &&
    !!latest &&
    latest !== data.agent_version &&
    data.direct_offer !== latest;
  return (
    <div style={{ marginTop: 6 }}>
      <p className="text-xs text-muted-foreground" style={{ margin: 0 }}>
        {deviceNextUpdate(data)}
      </p>
      {canUpdate ? (
        <div
          className="flex flex-wrap items-center gap-2"
          style={{ marginTop: 6 }}
        >
          <Segmented<DeviceUpdateMode>
            label="Agent updates for this device"
            value={mode}
            options={MODE_OPTIONS}
            onChange={(next) => {
              if (next === mode || busy) return;
              void run("mode", async () => {
                await agentUpdateApi.setDeviceMode(deviceId, next);
                return next === "hold"
                  ? "Held: this device stays on its version until you update it here."
                  : next === "auto"
                    ? "This device now takes every new version as soon as the server has it."
                    : "This device now follows the workspace's agent updates.";
              });
            }}
          />
          {canUpdateNow ? (
            <>
              <Button
                size="sm"
                type="button"
                disabled={busy !== undefined}
                onClick={() => setConfirmNow(true)}
              >
                {busy === "now" ? "Updating…" : `Update to ${latest}`}
              </Button>
              <Dialog open={confirmNow} onOpenChange={setConfirmNow}>
                <DialogContent className="sm:max-w-md">
                  <DialogHeader>
                    <DialogTitle>Update this device to {latest}?</DialogTitle>
                    <DialogDescription>
                      The device downloads {latest} at its next check-in (about
                      a minute while it is online), checks it against the signed
                      release and installs it the way it was installed. The
                      agent restarts once; nobody has to do anything on the
                      device. If the install fails, the current agent keeps
                      running and the reason shows here.
                    </DialogDescription>
                  </DialogHeader>
                  <DialogFooter className="mt-2">
                    <Button
                      variant="outline"
                      type="button"
                      onClick={() => setConfirmNow(false)}
                    >
                      Not now
                    </Button>
                    <Button
                      type="button"
                      onClick={() => {
                        setConfirmNow(false);
                        void run("now", async () => {
                          const r = await agentUpdateApi.deviceNow(deviceId);
                          return `Updating to ${r.version}: the device downloads it at its next check-in, checks it against the signed release, and installs it the way it was installed.`;
                        });
                      }}
                    >
                      Update to {latest}
                    </Button>
                  </DialogFooter>
                </DialogContent>
              </Dialog>
            </>
          ) : null}
          <Button
            size="sm"
            variant="outline"
            type="button"
            disabled={busy !== undefined}
            onClick={() => setConfirmRestart(true)}
          >
            {busy === "restart" ? "Restarting…" : "Restart agent"}
          </Button>
          <Dialog open={confirmRestart} onOpenChange={setConfirmRestart}>
            <DialogContent className="sm:max-w-md">
              <DialogHeader>
                <DialogTitle>Restart the DSS ONE agent?</DialogTitle>
                <DialogDescription>
                  Only the DSS ONE agent restarts, at the device&apos;s next
                  check-in (about a minute while it is online). The computer
                  does not restart, and nobody&apos;s work is interrupted;
                  protection is back within seconds.
                </DialogDescription>
              </DialogHeader>
              <DialogFooter className="mt-2">
                <Button
                  variant="outline"
                  type="button"
                  onClick={() => setConfirmRestart(false)}
                >
                  Not now
                </Button>
                <Button
                  type="button"
                  onClick={() => {
                    setConfirmRestart(false);
                    void run("restart", async () => {
                      await agentUpdateApi.restartAgent(deviceId);
                      return "Restarting the agent at the device's next check-in. The computer does not restart.";
                    });
                  }}
                >
                  Restart agent
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </div>
      ) : null}
      {message ? (
        <p
          className={
            message.ok
              ? "text-xs text-muted-foreground"
              : "text-xs font-semibold text-destructive"
          }
          role={message.ok ? "status" : "alert"}
          style={{ margin: "4px 0 0" }}
        >
          {message.text}
        </p>
      ) : null}
    </div>
  );
}
