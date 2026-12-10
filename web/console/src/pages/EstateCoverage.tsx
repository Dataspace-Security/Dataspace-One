import { PushAgentCard } from "../components/PushAgentCard";
import {
  DiscoverySourcesCard,
  NetworkObserversCard,
} from "../components/DiscoverySourcesCard";
import {
  NetworkScannersCard,
  sourceLabel,
} from "../components/NetworkScannersCard";
import { useState } from "react";
import {
  api,
  ApiError,
  type SessionInfo,
  type DiscoveredAsset,
  type EstateCounts,
  type EstateSlice,
} from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

/**
 * PRD 33: how much of the estate is covered. Every machine the workspace
 * knows of -- enrolled, or named by the directory, the MDM, a cloud account
 * or an imported inventory -- with the ones that have no agent, overall and
 * by OS, department and location, worst first.
 */
export function EstateCoverage({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const isAdmin = session.role === "owner" || session.role === "admin";
  const estate = useAsync(() => api.discoveryEstate(), [], {
    onUnauthenticated,
  });
  const unmanaged = useAsync(
    () => api.discoveredAssets({ unmanaged: true }),
    [],
    {
      onUnauthenticated,
    },
  );
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();
  const [replace, setReplace] = useState(false);

  const reload = () => {
    estate.reload();
    unmanaged.reload();
  };

  const onFile = async (file: File | undefined) => {
    if (!file) return;
    setError(undefined);
    setNote(undefined);
    try {
      const out = await api.importDiscovery(await file.text(), replace);
      setNote(
        `Imported ${out.imported} machines (${out.skipped} rows skipped); ` +
          `${out.new_without_agent} new without the agent.`,
      );
      reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "The import failed.");
    }
  };

  const onDHCP = async (file: File | undefined) => {
    if (!file) return;
    setError(undefined);
    setNote(undefined);
    try {
      // The file is sent as its bytes: a Windows export may be UTF-16,
      // which the server decodes.
      const out = await api.importDHCP(file, replace);
      setNote(
        `Imported ${out.imported} active leases (${out.skipped} skipped); ` +
          `${out.new_without_agent} new without the agent.`,
      );
      reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "The import failed.");
    }
  };

  const decide = async (
    a: DiscoveredAsset,
    state: "deploy_requested" | "dismissed" | "new",
  ) => {
    let reason = "";
    if (state === "dismissed") {
      reason =
        window.prompt(
          `Why is ${a.hostname || a.source_ref} not getting the agent?`,
        ) ?? "";
      if (!reason.trim()) return;
    }
    setError(undefined);
    try {
      await api.setDiscoveredState(a.id, state, reason);
      reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That did not save.");
    }
  };

  const t = estate.data?.total;
  return (
    <div className="space-y-6">
      <PageHeader
        title="Coverage"
        description="Every machine the workspace knows of, and which ones have no agent."
        actions={
          isAdmin ? (
            <a
              className="text-sm underline"
              href="/api/v1/discovery/unmanaged.csv"
            >
              Export machines without the agent
            </a>
          ) : undefined
        }
      />
      {error && <Notice tone="error">{error}</Notice>}
      {note && <Notice tone="success">{note}</Notice>}
      {estate.error && <Notice tone="error">{estate.error}</Notice>}

      {t && (
        <section
          aria-label="Estate"
          className="grid grid-cols-2 gap-4 md:grid-cols-5"
        >
          <Stat
            label="Coverage"
            value={`${t.coverage_percent}%`}
            hint="enrolled / known"
          />
          <Stat
            label="Protected"
            value={`${t.protected_percent}%`}
            hint="enrolled, no gaps"
          />
          <Stat label="Known machines" value={t.known} />
          <Stat
            label="No agent"
            value={t.no_agent}
            hint={`${t.deploy_requested} being deployed`}
          />
          <Stat label="Unhealthy agents" value={t.unhealthy} />
        </section>
      )}

      {estate.data && (
        <div className="grid gap-6 lg:grid-cols-3">
          <Breakdown title="By OS" rows={estate.data.by_os} />
          <Breakdown title="By department" rows={estate.data.by_department} />
          <Breakdown title="By location" rows={estate.data.by_location} />
        </div>
      )}

      {isAdmin && (
        <section className="space-y-2">
          <h2 className="text-base font-semibold">Import an inventory</h2>
          <p className="text-sm text-muted-foreground">
            A CSV with a header row: Get-ADComputer, an SCCM collection, DHCP
            leases or a CMDB export. Columns named hostname, name or dnshostname
            (or mac) are required; os, ip, department and location are read when
            present.
          </p>
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={replace}
              onChange={(e) => setReplace(e.target.checked)}
            />
            This file is the whole list (remove machines earlier imports named
            that it does not)
          </label>
          <Input
            type="file"
            accept=".csv,text/csv"
            aria-label="Inventory CSV"
            className="max-w-sm"
            onChange={(e) => void onFile(e.target.files?.[0])}
          />
          <h3 className="pt-2 text-sm font-semibold">DHCP leases</h3>
          <p className="text-sm text-muted-foreground">
            The DHCP server's leases: ISC dhcpd's dhcpd.leases file, Windows
            DHCP Server's Export-DhcpServer -Leases XML, or
            Get-DhcpServerv4Lease | Export-Csv. Active leases only.
          </p>
          <Input
            type="file"
            accept=".leases,.xml,.csv,.txt"
            aria-label="DHCP leases file"
            className="max-w-sm"
            onChange={(e) => void onDHCP(e.target.files?.[0])}
          />
        </section>
      )}

      {isAdmin && (
        <DiscoverySourcesCard onUnauthenticated={onUnauthenticated} />
      )}
      {isAdmin && (
        <NetworkObserversCard onUnauthenticated={onUnauthenticated} />
      )}
      {isAdmin && <NetworkScannersCard onUnauthenticated={onUnauthenticated} />}
      {isAdmin && <PushAgentCard />}

      <section className="space-y-2">
        <h2 className="text-base font-semibold">Machines without the agent</h2>
        {unmanaged.data && unmanaged.data.assets.length === 0 && (
          <p className="text-sm text-muted-foreground">
            None: every machine a source names has the agent, or was dismissed.
          </p>
        )}
        {unmanaged.data && unmanaged.data.assets.length > 0 && (
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left">
                <th>Machine</th>
                <th>OS</th>
                <th>Department</th>
                <th>Location</th>
                <th>Source</th>
                <th>Status</th>
                {isAdmin && <th />}
              </tr>
            </thead>
            <tbody>
              {unmanaged.data.assets.map((a) => (
                <tr key={a.id} className="border-t">
                  <td>{a.hostname || a.mac_address || a.source_ref}</td>
                  <td>{a.os}</td>
                  <td>{a.department}</td>
                  <td>{a.location}</td>
                  <td>{sourceLabel(a.source)}</td>
                  <td>
                    {a.state === "deploy_requested" ? "Deploying" : "New"}
                  </td>
                  {isAdmin && (
                    <td className="space-x-2 text-right">
                      {a.state === "new" ? (
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => void decide(a, "deploy_requested")}
                        >
                          Mark deploying
                        </Button>
                      ) : (
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => void decide(a, "new")}
                        >
                          Undo
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => void decide(a, "dismissed")}
                      >
                        Dismiss
                      </Button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}

function Stat({
  label,
  value,
  hint,
}: {
  label: string;
  value: string | number;
  hint?: string;
}) {
  return (
    <div className="rounded-lg border p-3">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="text-2xl font-semibold">{value}</div>
      {hint && <div className="text-xs text-muted-foreground">{hint}</div>}
    </div>
  );
}

function Breakdown({ title, rows }: { title: string; rows: EstateSlice[] }) {
  return (
    <section aria-label={title}>
      <h2 className="mb-2 text-base font-semibold">{title}</h2>
      <table className="w-full text-sm">
        <thead>
          <tr className="text-left">
            <th>Name</th>
            <th className="text-right">Coverage</th>
            <th className="text-right">No agent</th>
            <th className="text-right">Known</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.name} className="border-t">
              <td>{r.name}</td>
              <td className="text-right">{pct(r)}</td>
              <td className="text-right">{r.no_agent}</td>
              <td className="text-right">{r.known}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function pct(c: EstateCounts): string {
  return `${c.coverage_percent}%`;
}
