import { useState } from "react";
import { api } from "../../lib/api";
import { patchLiveApi } from "../../lib/patchLive";
import { useAsync } from "../../lib/useAsync";
import { EmptyState, Notice } from "../../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { CARD, CardHead, TABLE_CARD } from "./shared";

/**
 * Patch relays (feature 35): a device at a site that serves package bytes
 * to the other devices there, so a branch office downloads each update
 * once. Devices try their site's relay first, then the site origin, then
 * the server; every package is still checked against its signed hash, so a
 * relay cannot change what is installed. A gateway relay also fetches what
 * it does not hold, for devices that cannot reach the internet.
 */
export function RelaysCard({
  isAdmin,
  onUnauthenticated,
}: {
  isAdmin: boolean;
  onUnauthenticated: () => void;
}) {
  const relays = useAsync(() => patchLiveApi.relays(), [], {
    onUnauthenticated,
  });
  const devices = useAsync(
    () => (isAdmin ? api.devices() : Promise.resolve([])),
    [isAdmin],
    {
      onUnauthenticated,
    },
  );
  const [device, setDevice] = useState("");
  const [gateway, setGateway] = useState(false);
  const [port, setPort] = useState(8743);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [notice, setNotice] = useState<string>();

  const add = async () => {
    setBusy(true);
    setError(undefined);
    setNotice(undefined);
    try {
      const r = await patchLiveApi.setRelay(device, { port, gateway });
      setNotice(
        `${r.hostname || "The device"} will serve packages to site ${r.site} within a few minutes, on port ${r.port}.`,
      );
      setDevice("");
      relays.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not make it a relay",
      );
    } finally {
      setBusy(false);
    }
  };

  const remove = async (id: string) => {
    setError(undefined);
    try {
      await patchLiveApi.removeRelay(id);
      relays.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not remove the relay",
      );
    }
  };

  const rows = relays.data?.relays ?? [];
  const list = Array.isArray(devices.data) ? devices.data : [];
  return (
    <div className="flex flex-col gap-3" aria-label="Patch relays">
      {error ? <Notice>{error}</Notice> : null}
      {notice ? <Notice tone="success">{notice}</Notice> : null}
      {isAdmin ? (
        <div className={CARD}>
          <CardHead
            title="Patch relays"
            description="A device that serves packages to the other devices at its site, so each update crosses the site's internet link once. Devices try their relay first, then the site origin, then the server. Every package is still checked against its signed hash. A gateway also fetches what it does not have, for devices with no internet access."
          />
          <div className="flex flex-wrap items-end gap-3">
            <div className="field min-w-64">
              <Label htmlFor="relay-device">Device</Label>
              <Select value={device} onValueChange={setDevice}>
                <SelectTrigger id="relay-device" className="w-full">
                  <SelectValue placeholder="Choose a device…" />
                </SelectTrigger>
                <SelectContent>
                  {list
                    .filter((d) => !rows.some((r) => r.device_id === d.ID))
                    .map((d) => (
                      <SelectItem key={d.ID} value={d.ID}>
                        {d.Hostname}
                      </SelectItem>
                    ))}
                </SelectContent>
              </Select>
            </div>
            <div className="field w-28">
              <Label htmlFor="relay-port">Port</Label>
              <Input
                id="relay-port"
                type="number"
                min={1024}
                max={65535}
                value={port}
                onChange={(e) => setPort(Number(e.target.value))}
              />
            </div>
            <label className="checkbox">
              <input
                type="checkbox"
                checked={gateway}
                onChange={(e) => setGateway(e.target.checked)}
              />
              Gateway (fetch for devices without internet)
            </label>
            <Button
              type="button"
              intent="approve"
              disabled={busy || !device}
              onClick={() => void add()}
            >
              {busy ? "Saving…" : "Make relay"}
            </Button>
          </div>
        </div>
      ) : null}
      <div className={TABLE_CARD}>
        {rows.length === 0 ? (
          <EmptyState>
            No patch relays. Devices download from the site origin or the
            server.
          </EmptyState>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left">
                <th>Relay</th>
                <th>Site</th>
                <th>Serves at</th>
                <th>Gateway</th>
                <th>Cache</th>
                {isAdmin ? <th /> : null}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.device_id} className="border-t">
                  <td>{r.hostname || r.device_id.slice(0, 8)}</td>
                  <td>{r.site}</td>
                  <td>
                    {r.url ? (
                      <code className="text-xs">{r.url}</code>
                    ) : (
                      <span className="text-muted-foreground">
                        waiting for the device to report its address
                      </span>
                    )}
                  </td>
                  <td>{r.gateway ? "Yes" : "No"}</td>
                  <td>{Math.round(r.cache_mb / 1024)} GB</td>
                  {isAdmin ? (
                    <td className="text-right">
                      <Button
                        size="sm"
                        variant="outline"
                        type="button"
                        onClick={() => void remove(r.device_id)}
                      >
                        Remove
                      </Button>
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

/**
 * Device-to-device sharing (0429): at a site where it is on, every device
 * serves the packages it has downloaded to the others, so the site's first
 * download is the only one over the internet link. The same checks as a
 * relay: certificates both ways, and every package against its signed hash.
 */
export function PeerSharingCard({
  isAdmin,
  onUnauthenticated,
}: {
  isAdmin: boolean;
  onUnauthenticated: () => void;
}) {
  const sharing = useAsync(() => patchLiveApi.peerSharing(), [], {
    onUnauthenticated,
  });
  const [site, setSite] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  const turnOn = async () => {
    setBusy(true);
    setError(undefined);
    try {
      await patchLiveApi.setPeerSharing(site.trim(), {});
      setSite("");
      sharing.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not turn sharing on",
      );
    } finally {
      setBusy(false);
    }
  };
  const turnOff = async (s: string) => {
    setError(undefined);
    try {
      await patchLiveApi.removePeerSharing(s);
      sharing.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not turn sharing off",
      );
    }
  };

  const rows = sharing.data?.sites ?? [];
  return (
    <div className="flex flex-col gap-3" aria-label="Device-to-device sharing">
      {error ? <Notice>{error}</Notice> : null}
      {isAdmin ? (
        <div className={CARD}>
          <CardHead
            title="Share packages between devices"
            description="At a site where this is on, every device passes on the updates it has downloaded to the other devices there, so each update crosses the site's internet link about once. Each device keeps up to 4 GB for its neighbours. Every package is still checked against its signed hash."
          />
          <div className="flex flex-wrap items-end gap-3">
            <div className="field min-w-48">
              <Label htmlFor="share-site">Site name</Label>
              <Input
                id="share-site"
                placeholder="bangalore"
                value={site}
                onChange={(e) => setSite(e.target.value)}
              />
            </div>
            <Button
              type="button"
              intent="approve"
              disabled={busy || !site.trim()}
              onClick={() => void turnOn()}
            >
              Turn on for this site
            </Button>
          </div>
        </div>
      ) : null}
      <div className={TABLE_CARD}>
        {rows.length === 0 ? (
          <EmptyState>
            Devices do not share packages with each other at any site.
          </EmptyState>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left">
                <th>Site</th>
                <th>Devices</th>
                <th>Port</th>
                <th>Kept per device</th>
                {isAdmin ? <th /> : null}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.site} className="border-t">
                  <td>{r.site}</td>
                  <td>{r.devices}</td>
                  <td>{r.port}</td>
                  <td>{Math.round(r.cache_mb / 1024)} GB</td>
                  {isAdmin ? (
                    <td className="text-right">
                      <Button
                        size="sm"
                        variant="outline"
                        type="button"
                        onClick={() => void turnOff(r.site)}
                      >
                        Turn off
                      </Button>
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
