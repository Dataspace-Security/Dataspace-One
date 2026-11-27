import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Boxes, FolderCheck, Layers3, Package } from "lucide-react";
import { motion } from "motion/react";
import type { LegacyColumnDef } from "@tanstack/react-table/legacy";
import { api, type SoftwareRow } from "../lib/api";
import { relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  StaggerChildVariants,
  useStaggerContainer,
} from "@/lib/motion";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { DataTable } from "../components/DataTable";
import { InfoTooltip } from "../components/InfoTooltip";
import { IconTile } from "@/components/ui/icon-tile";
import { Button } from "@/components/ui/button";

/**
 * Fleet visibility's first slice: what is actually installed, and on which
 * devices.
 *
 * Every other page here answers a question about data in motion or at rest.
 * This is the more basic fleet question the product could not answer at all
 * before: what does a device have on it. A search by name is deliberately
 * the whole interaction -- "who has this installed" is what turns a single
 * CVE into a scoped remediation list instead of a fleet-wide fire drill, and
 * that is a search box, not a dashboard.
 *
 * The page aggregates the agent's per-device rows client-side: one line per
 * app, its installed versions, and the devices that carry it. What is
 * deliberately not here: the unapproved-software card, a risk rating, and
 * "outdated" -- the fleet has no software catalogue policy or risk
 * catalogue yet, so the page shows the raw inventory only and says so,
 * instead of inventing the categories the server does not carry.
 */

/** One line of the app table: an app, its versions and the devices under it. */
interface AppAgg {
  key: string;
  name: string;
  publisher: string;
  /** version → how many devices run exactly that build */
  versions: { version: string; count: number }[];
  deviceCount: number;
  /** The rows under the app (the expanded row's device list). */
  devices: { hostname: string; version: string; first_seen: string }[];
}

/** Group the agent's per-device rows by app, memoised per fetch. */
function aggregateApps(rows: SoftwareRow[]): AppAgg[] {
  const byApp = new Map<string, AppAgg>();
  for (const r of rows) {
    const key = `${r.name.toLowerCase()}${(r.publisher || "").toLowerCase()}`;
    let app = byApp.get(key);
    if (!app) {
      app = {
        key,
        name: r.name,
        publisher: r.publisher || "",
        versions: [],
        deviceCount: 0,
        devices: [],
      };
      byApp.set(key, app);
    }
    const version = r.version || "—";
    const found = app.versions.find((v) => v.version === version);
    if (found) found.count += 1;
    else app.versions.push({ version, count: 1 });
    app.versions.sort((a, b) => b.version.localeCompare(a.version));
    app.deviceCount += 1;
    app.devices.push({
      hostname: r.hostname || r.device_id,
      version,
      first_seen: r.first_seen,
    });
  }
  // Most devices first: the question the page answers is "who has this".
  return [...byApp.values()].sort((a, b) => b.deviceCount - a.deviceCount);
}

/** The CSV the Export action downloads: every app, version and device row. */
function inventoryCsv(rows: SoftwareRow[]): string {
  const head = ["app", "version", "publisher", "device", "first_seen", "last_seen"];
  const q = (s: string) =>
    /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  const lines = rows.map((r) =>
    [
      r.name,
      r.version || "",
      r.publisher || "",
      r.hostname || r.device_id,
      r.first_seen,
      r.last_seen,
    ].map(q),
  );
  return [head.join(","), ...lines.map((l) => l.join(","))].join("\n");
}

export function Software({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const [query, setQuery] = useState("");
  // The request follows the box a beat after typing stops, not every
  // keystroke: each one was a 500-row fetch.
  const [sent, setSent] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setSent(query), 250);
    return () => clearTimeout(t);
  }, [query]);

  const software = useAsync(
    () => api.software({ name: sent, limit: 500 }),
    [sent],
    { onUnauthenticated },
  );

  const rows = software.data ?? [];
  const apps = useMemo(() => aggregateApps(rows), [rows]);
  const deviceCount = useMemo(
    () => new Set(rows.map((r) => r.device_id)).size,
    [rows],
  );
  const loading = software.loading && !software.data;
  const stagger = useStaggerContainer();

  const versionCount = apps.reduce((n, a) => n + a.versions.length, 0);
  const cells = useMemo<StatCell[]>(
    () => [
      {
        key: "apps",
        icon: <Package aria-hidden="true" />,
        tileTone: "emerald",
        value: apps.length,
        label: "apps in the fleet",
        hint: "Distinct app names, aggregated from the devices' daily scans.",
      },
      {
        key: "versions",
        icon: <Layers3 aria-hidden="true" />,
        tileTone: "sky",
        value: versionCount,
        label: "versions installed",
        hint: "Every distinct app version across the fleet.",
      },
      {
        key: "devices",
        icon: <Boxes aria-hidden="true" />,
        tileTone: "indigo",
        value: deviceCount,
        label: "devices reporting",
        hint: "How many different devices sent a software list.",
      },
      {
        key: "entries",
        icon: <FolderCheck aria-hidden="true" />,
        tileTone: "emerald",
        value: rows.length,
        label: "inventory entries",
        hint: "One entry per app per device, straight from the agents' scans.",
      },
    ],
    [apps, versionCount, deviceCount, rows.length],
  );

  const columns = useMemo<LegacyColumnDef<AppAgg>[]>(
    () => [
      {
        id: "app",
        meta: { label: "App" },
        header: "App",
        cell: ({ row }) => {
          const app = row.original as AppAgg;
          return (
            <div className="flex items-center gap-3">
              <IconTile tone="sky" size="sm">
                <Package aria-hidden="true" />
              </IconTile>
              <div className="min-w-0">
                <div className="truncate text-sm font-medium text-foreground">
                  {app.name}
                </div>
                <div className="truncate text-[12.5px] text-foreground-secondary">
                  {app.publisher || "—"}
                </div>
              </div>
            </div>
          );
        },
      },
      {
        id: "versions",
        meta: { label: "Installed versions" },
        header: "Installed versions",
        cell: ({ row }) => {
          const app = row.original as AppAgg;
          return (
            <div className="flex flex-col gap-0.5">
              {app.versions.map((v) => (
                <span
                  key={v.version}
                  className="font-mono text-[12px] text-foreground-secondary tabular-nums"
                >
                  {v.version} · {v.count}
                </span>
              ))}
            </div>
          );
        },
      },
      {
        id: "devices",
        meta: { label: "Devices" },
        header: "Devices",
        enableSorting: true,
        accessorFn: (row) => (row as unknown as AppAgg).deviceCount,
        cell: ({ row }) => (
          <span className="tabular-nums">
            {(row.original as AppAgg).deviceCount}
          </span>
        ),
      },
    ],
    [],
  );

  const empty =
    rows.length === 0
      ? query
        ? {
            title: `No installed software matching "${query}".`,
            hint: "Try a shorter name, or clear the search.",
          }
        : {
            title: "Nothing reported yet.",
            hint: "Devices send their app list once a day — the first inventory appears within 24 hours of enrollment.",
          }
      : undefined;

  const download = () => {
    const blob = new Blob([inventoryCsv(rows)], {
      type: "text/csv;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "software-inventory.csv";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <motion.div {...stagger} className="flex flex-col gap-4">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Software"
          description="Every app installed across the fleet, from the agent's daily scan. Versions only; no usage is recorded."
          actions={
            <InfoTooltip text="Downloads every app, version and device as CSV.">
              <Button intent="export" size="sm" onClick={download}>
                Export
              </Button>
            </InfoTooltip>
          }
        />
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        <StatBand cells={cells} loading={loading} />
      </motion.div>

      <motion.div variants={StaggerChildVariants} className="min-w-0">
        <DataTable
          columns={columns}
          data={apps}
          getRowId={(r) => r.key}
          search={{
            value: query,
            placeholder: "Filter apps or publishers…",
            onSearch: setQuery,
          }}
          // The server caps the list at 500; one page of 500 keeps every
          // row on screen, the way the page worked before.
          pageSizes={[500]}
          defaultPageSize={500}
          loading={loading}
          error={software.error ? "software" : undefined}
          onRetry={software.reload}
          emptyTitle={empty?.title}
          emptyHint={empty?.hint}
          rowActions={(app) => (
            <div
              className="max-h-64 overflow-auto p-3"
              role="region"
              aria-label={`Devices with ${app.name}`}
            >
              {(app as AppAgg).devices.map((d, i) => (
                <div
                  key={i}
                  className="flex items-baseline gap-2 py-0.5 text-[13px]"
                >
                  <Link to={`/devices?q=${encodeURIComponent(d.hostname)}`}>
                    {d.hostname}
                  </Link>
                  <span className="font-mono text-[12px] text-foreground-secondary">
                    {d.version}
                  </span>
                  <span className="ml-auto text-[12px] text-foreground-secondary">
                    first seen {relativeTime(d.first_seen)}
                  </span>
                </div>
              ))}
            </div>
          )}
          renderRowCard={(app) => <SoftwareRowCard app={app as AppAgg} />}
        />
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        <p className="flex items-start gap-2 text-[13px] text-foreground-secondary">
          <FolderCheck className="mt-0.5 size-4 shrink-0 text-foreground-secondary" aria-hidden="true" />
          Unapproved, outdated and risk categories are not shown: the fleet has
          no software catalogue policy yet, so the page reports what the
          agents scan instead of rating it.
        </p>
      </motion.div>
    </motion.div>
  );
}

/** The phone view: one card per app, the table hidden below 768. */
function SoftwareRowCard({ app }: { app: AppAgg }) {
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-baseline gap-2">
        <span className="text-sm font-medium">{app.name}</span>
        <span className="ml-auto font-mono text-xs text-foreground-secondary tabular-nums">
          {app.versions.length} version{app.versions.length === 1 ? "" : "s"}
        </span>
      </div>
      <div className="text-[13px] text-foreground-secondary">
        {app.publisher || "—"} · {app.deviceCount} device
        {app.deviceCount === 1 ? "" : "s"}
      </div>
      <div className="font-mono text-xs text-foreground-secondary tabular-nums">
        {app.versions.map((v) => v.version).join(" · ")}
      </div>
    </div>
  );
}
