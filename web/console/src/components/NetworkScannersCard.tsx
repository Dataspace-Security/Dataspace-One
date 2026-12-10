import { useState } from "react";
import { api, ApiError, type NetworkScanRun } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { Notice } from "./ui";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

/** Plain names for discovery sources, for the machines-without-agent table. */
export const SOURCE_LABELS: Record<string, string> = {
  csv: "Inventory import",
  intune: "Intune",
  jamf: "Jamf",
  entra: "Entra ID",
  azure: "Azure",
  aws: "AWS",
  gcp: "Google Cloud",
  ldap: "Active Directory",
  network: "Seen on the network (passive)",
  network_scan: "Found on the network, no agent",
  dhcp: "DHCP leases",
  sccm: "SCCM",
};

export function sourceLabel(source: string): string {
  return SOURCE_LABELS[source] ?? source;
}

function lastScanLine(s: NetworkScanRun | undefined): string {
  if (!s)
    return "Not scanned yet. The first scan starts within a few minutes of the device picking up its assignment.";
  const when = new Date(s.finished_at).toLocaleString();
  const what =
    `${s.subnets.join(", ") || "no subnet"}: ${s.probed} addresses tried, ${s.found} machines found, ` +
    `${s.new_without_agent} new without the agent`;
  const icmp = s.icmp
    ? ""
    : " Echo requests were not available, so only open ports and the ARP table found machines.";
  return `Last scan ${when}. ${what}.${icmp}${s.error ? ` Stopped early: ${s.error}` : ""}`;
}

/**
 * Active network discovery (PRD 33, 0480): the devices that scan the subnets
 * they are on for machines without the agent. Two separate yeses: the owner
 * switches "Network discovery scan" on under Security controls, and someone
 * holding network_scan.manage picks the scanner devices here. The scan is
 * rate-limited, private ranges only, at most a /22 per run.
 */
export function NetworkScannersCard({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const scan = useAsync(() => api.networkScanners(), [], { onUnauthenticated });
  const devices = useAsync(() => api.devices(), [], { onUnauthenticated });
  const [pick, setPick] = useState("");
  const [error, setError] = useState<string>();
  const set = async (id: string, on: boolean) => {
    setError(undefined);
    try {
      await api.setNetworkScanner(id, on);
      scan.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That did not work.");
    }
  };
  const data = scan.data;
  const list = data?.scanners ?? [];
  const taken = new Set(list.map((s) => s.device_id));
  const choices = (devices.data ?? []).filter((d) => !taken.has(d.ID));
  return (
    <section className="space-y-2" aria-label="Network scanners">
      <h2 className="text-base font-semibold">Network discovery scan</h2>
      <p className="text-sm text-muted-foreground">
        Scanner devices try every address on the private subnets they are on (at
        most a /{data?.max_prefix ?? 22} per run) with an echo request and a
        connection attempt to ports{" "}
        {(data?.ports ?? [22, 135, 445, 548, 3389, 5985]).join(", ")}, at no
        more than {data?.rate_per_second ?? 10} probes a second, every{" "}
        {data?.interval_hours ?? 24} hours. What they find with no agent appears
        below as "Found on the network, no agent". Tell your network team first:
        an intrusion sensor may notice the scan.
      </p>
      {error && <Notice>{error}</Notice>}
      {scan.error && <Notice tone="error">{scan.error}</Notice>}
      {data && !data.enabled && (
        <Notice>
          Scanning is off for this workspace. The owner switches on "Network
          discovery scan" under Settings, Security controls; until then chosen
          devices do not scan.
        </Notice>
      )}
      {list.length > 0 && (
        <ul className="space-y-1 text-sm">
          {list.map((s) => (
            <li key={s.device_id} className="flex flex-wrap items-center gap-2">
              <span className="font-medium">{s.hostname}</span>
              <span className="text-muted-foreground">
                {lastScanLine(s.last_scan)}
              </span>
              {data?.can_designate && (
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => void set(s.device_id, false)}
                >
                  Stop scanning
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      {data?.can_designate ? (
        <div className="flex items-center gap-2 text-sm">
          <Select
            value={pick || "__choose__"}
            onValueChange={(v) => setPick(v === "__choose__" ? "" : v)}
          >
            <SelectTrigger
              size="sm"
              aria-label="Device to scan from"
              className="w-fit min-w-[180px]"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__choose__">Choose a device</SelectItem>
              {choices.map((d) => (
                <SelectItem key={d.ID} value={d.ID}>
                  {d.Hostname}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button
            size="sm"
            disabled={!pick}
            onClick={() => void set(pick, true).then(() => setPick(""))}
          >
            Scan from this device
          </Button>
        </div>
      ) : (
        data && (
          <p className="text-xs text-muted-foreground">
            Choosing scanner devices needs the network_scan.manage permission
            (the owner's by default).
          </p>
        )
      )}
    </section>
  );
}
