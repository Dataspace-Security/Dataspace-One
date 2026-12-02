import { useState } from "react";
import { Link } from "react-router-dom";
import type { SessionInfo } from "../lib/api";
import {
  REMOTE_STATE_HINT,
  REMOTE_STATE_LABEL,
  remoteApi,
  remoteConnectState,
  type RemoteConnectState,
  type RemoteSettings,
} from "../lib/remote";
import { itOpsApi } from "../lib/itOps";
import { absoluteTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { LoadError, Notice, Switch } from "./ui";
import { MonitorSmartphone } from "lucide-react";
import { ToneTile } from "./SettingsTile";
import { StatusChip, type StatusTone } from "@/components/ui/status-chip";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";

const STATE_TONE: Record<RemoteConnectState, StatusTone> = {
  off: "neutral",
  on: "success",
  capability_off: "warning",
};

/** The tooltip on the switch while the capability is off. */
export const CAPABILITY_FIRST =
  "Turn on the Remote connect capability above first";

/**
 * Remote connect, on Security controls. Off until the owner turns it on --
 * and while it is off no role can start a session, the owner's included.
 * Turning it (or unattended access) on asks for step-up; turning it off ends
 * every session in progress.
 *
 * It is the second of two switches: the Remote connect capability, under
 * Risky capabilities above, has to be on as well, or the server refuses
 * every session (409 capability_off). So while the capability is off this
 * switch cannot be turned on, and a chip says which of the three states the
 * workspace is in. `capsVersion` changes when the capability card saves, so
 * the two read the same.
 */
export function RemoteConnectSettings({
  session,
  capsVersion = 0,
}: {
  session: SessionInfo;
  capsVersion?: number;
}) {
  const settings = useAsync(() => remoteApi.settings(), []);
  const caps = useAsync(() => itOpsApi.capabilities(), [capsVersion]);
  const capabilityOn = caps.data?.capabilities.find(
    (c) => c.name === "remote_connect",
  )?.enabled;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const owner = session.role === "owner";

  const save = async (patch: Partial<RemoteSettings>) => {
    if (!settings.data) return;
    setBusy(true);
    setError(undefined);
    try {
      const s = settings.data;
      await remoteApi.saveSettings({
        enabled: patch.enabled ?? s.enabled,
        unattended_enabled: patch.unattended_enabled ?? s.unattended_enabled,
        recording_enabled: false,
        recording_retention_days: s.recording_retention_days,
      });
      settings.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  const s = settings.data;
  const state = s ? remoteConnectState(s.enabled, capabilityOn) : undefined;
  // Off can always be turned off; on waits for the capability.
  const needsCapability = !!s && !s.enabled && capabilityOn === false;
  const allowSwitch = s ? (
    <Switch
      checked={s.enabled}
      disabled={!owner || busy || !s.available || needsCapability}
      title={
        owner || needsCapability
          ? undefined
          : "Only the workspace owner can change this."
      }
      onChange={(on) => void save({ enabled: on })}
      label="Allow remote connect in this workspace"
    />
  ) : null;
  return (
    <section
      role="region"
      aria-label="Remote connect"
      className="rounded-xl border border-border bg-card shadow-sm"
    >
      <div className="flex items-start gap-4 px-5 py-4">
        <ToneTile tone="primary">
          <MonitorSmartphone />
        </ToneTile>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-sm leading-[21px] font-semibold text-foreground">
              Remote connect
            </h2>
            {state ? (
              <Tooltip>
                <TooltipTrigger asChild>
                  <StatusChip
                    tone={STATE_TONE[state]}
                    tabIndex={0}
                    data-testid="remote-connect-state"
                    className="h-auto min-h-5 py-0.5 whitespace-normal"
                  >
                    {REMOTE_STATE_LABEL[state]}
                  </StatusChip>
                </TooltipTrigger>
                <TooltipContent>{REMOTE_STATE_HINT[state]}</TooltipContent>
              </Tooltip>
            ) : null}
          </div>
          <p className="mt-0.5 text-[13px] leading-[1.5] text-foreground-secondary">
            Lets a technician see a device's screen to help its user — only
            after that person sees who is asking and why, and says yes. No
            answer in a minute means no. Control of the mouse and keyboard is a
            second question the person answers during the session, and a banner
            with Disconnect stays on their screen throughout. Who may ask is set
            per person with the remote.* permissions under{" "}
            <Link
              to="/roles"
              className="text-link underline-offset-2 hover:underline"
            >
              Roles
            </Link>
            .
          </p>
        </div>
      </div>
      <div className="flex flex-col gap-3 border-t border-border px-5 py-4 pl-[72px]">
        {settings.error ? (
          <LoadError message={settings.error} onRetry={settings.reload} />
        ) : null}
        {error ? <Notice>{error}</Notice> : null}
        {s && !s.available ? (
          <Notice tone="warning">
            This deployment cannot sign session grants (no key encryption key),
            so remote connect cannot be used here.
          </Notice>
        ) : null}
        {/* M-3: two switches, both needed; say how they relate where they
          are flipped, not only in the chip's tooltip. */}
        <div
          className="rounded-md border border-border bg-muted/40 px-3 py-2 text-[12.5px] leading-[1.5] text-foreground-secondary"
          data-testid="remote-connect-two-switches"
        >
          <b className="font-semibold text-foreground">
            Remote connect needs two switches, both on.
          </b>{" "}
          <span>
            1. The Remote connect capability under Risky capabilities above:
            every device holds it in its signed settings and refuses a session
            while it is off.{" "}
          </span>
          <span>
            2. Allow remote connect in this workspace, below: the console&apos;s
            own switch for starting sessions.{" "}
          </span>
          <span>
            Turn the capability on first. Turning either one off ends every
            session in progress.
          </span>
          {capabilityOn !== undefined ? (
            <span className="mt-1 block">
              Now: capability {capabilityOn ? "on" : "off"}, workspace switch{" "}
              {s?.enabled ? "on" : "off"}.
            </span>
          ) : null}
        </div>
        {s ? (
          <>
            {needsCapability ? (
              <Tooltip>
                <TooltipTrigger asChild>
                  {/* A disabled input gets no pointer events: the wrapper
                    carries the tooltip, and takes focus so a keyboard user
                    hears it too. */}
                  <span
                    className="inline-flex w-fit"
                    tabIndex={0}
                    data-testid="remote-connect-switch-wrap"
                  >
                    {allowSwitch}
                  </span>
                </TooltipTrigger>
                <TooltipContent>{CAPABILITY_FIRST}</TooltipContent>
              </Tooltip>
            ) : (
              allowSwitch
            )}
            <Switch
              checked={s.unattended_enabled}
              disabled={!owner || busy || !s.enabled}
              title={
                owner ? undefined : "Only the workspace owner can change this."
              }
              onChange={(on) => void save({ unattended_enabled: on })}
              label="Allow unattended sessions on devices tagged server or kiosk (each one approved by a second person)"
            />
            <Switch
              checked={false}
              disabled
              title="Not available yet"
              onChange={() => {}}
              label="Record sessions — not available yet"
            />
            {s.enabled && !s.turn ? (
              <p className="text-[12.5px] text-muted-foreground">
                No TURN relay is configured, so only devices your browser can
                reach directly will connect. See the remote connect deployment
                guide.
              </p>
            ) : null}
            {s.updated_at ? (
              <p className="text-[12.5px] text-muted-foreground">
                Last changed {absoluteTime(s.updated_at)}
                {s.updated_by_email ? ` by ${s.updated_by_email}` : ""}.{" "}
                <Link
                  to="/remote"
                  className="text-link underline-offset-2 hover:underline"
                >
                  Session history
                </Link>
              </p>
            ) : null}
          </>
        ) : null}
      </div>
    </section>
  );
}
