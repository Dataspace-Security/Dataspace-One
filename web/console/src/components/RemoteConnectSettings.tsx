import { useState } from "react";
import { Link } from "react-router-dom";
import type { SessionInfo } from "../lib/api";
import { remoteApi, type RemoteSettings } from "../lib/remote";
import { absoluteTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { LoadError, Notice, Switch } from "./ui";
import { Card } from "@/components/ui/card";

/**
 * Remote connect, on Security controls. Off until the owner turns it on --
 * and while it is off no role can start a session, the owner's included.
 * Turning it (or unattended access) on asks for step-up; turning it off ends
 * every session in progress.
 */
export function RemoteConnectSettings({ session }: { session: SessionInfo }) {
  const settings = useAsync(() => remoteApi.settings(), []);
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
  return (
    <Card className="card" role="region" aria-label="Remote connect">
      <h2 className="card-title">Remote connect</h2>
      <p className="text-xs text-muted-foreground mt-1.5" style={{ marginTop: 0 }}>
        Lets a technician see a device's screen to help its user — only after
        that person sees who is asking and why, and says yes. No answer in a
        minute means no. Control of the mouse and keyboard is a second question
        the person answers during the session, and a banner with Disconnect
        stays on their screen throughout. Who may ask is set per person with the
        remote.* permissions under <Link to="/roles">Roles</Link>.
      </p>
      {settings.error ? (
        <LoadError message={settings.error} onRetry={settings.reload} />
      ) : null}
      {error ? <Notice>{error}</Notice> : null}
      {s && !s.available ? (
        <Notice tone="warning">
          This deployment cannot sign session grants (no key encryption key), so
          remote connect cannot be used here.
        </Notice>
      ) : null}
      {s ? (
        <>
          <Switch
            checked={s.enabled}
            disabled={!owner || busy || !s.available}
            title={
              owner ? undefined : "Only the workspace owner can change this."
            }
            onChange={(on) => void save({ enabled: on })}
            label="Allow remote connect in this workspace"
          />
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
            <p className="text-xs text-muted-foreground mt-1.5">
              No TURN relay is configured, so only devices your browser can
              reach directly will connect. See the remote connect deployment
              guide.
            </p>
          ) : null}
          {s.updated_at ? (
            <p className="text-xs text-muted-foreground mt-1.5">
              Last changed {absoluteTime(s.updated_at)}
              {s.updated_by_email ? ` by ${s.updated_by_email}` : ""}.{" "}
              <Link to="/remote">Session history</Link>
            </p>
          ) : null}
        </>
      ) : null}
    </Card>
  );
}
