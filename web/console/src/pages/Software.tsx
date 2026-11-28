import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  Boxes,
  Download,
  FolderCheck,
  Info,
  Layers3,
  Package,
  Search,
} from "lucide-react";
import { motion } from "motion/react";
import type { LegacyColumnDef } from "@tanstack/react-table/legacy";
import { api, type SoftwareRow } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  StaggerChildVariants,
  useStaggerContainer,
} from "@/lib/motion";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { DataTable } from "../components/DataTable";
import { InfoTooltip } from "../components/InfoTooltip";
import { ErrorState } from "../components/ErrorState";
import { IconTile } from "@/components/ui/icon-tile";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { csvCell } from "../lib/csv";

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
  devices: {
    hostname: string;
    version: string;
    first_seen: string;
    last_seen: string;
  }[];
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
      last_seen: r.last_seen,
    });
  }
  // Most devices first: the question the page answers is "who has this".
  return [...byApp.values()].sort((a, b) => b.deviceCount - a.deviceCount);
}

/** The CSV the Export action downloads: every app, version and device row. */
function inventoryCsv(rows: SoftwareRow[]): string {
  const head = ["app", "version", "publisher", "device", "first_seen", "last_seen"];
  const lines = rows.map((r) =>
    [
      r.name,
      r.version || "",
      r.publisher || "",
      r.hostname || r.device_id,
      r.first_seen,
      r.last_seen,
    // App and publisher come from the devices' scans: the shared guard.
    ].map(csvCell),
  );
  return [head.join(","), ...lines.map((l) => l.join(","))].join("\n");
}

/** How many installs (one app on one device) the page reads at most. */
const SOFTWARE_LIMIT = 500;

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
    () => api.software({ name: sent, limit: SOFTWARE_LIMIT }),
    [sent],
    { onUnauthenticated },
  );

  const rows = software.data ?? [];
  // At the read's limit the figures are over the installs returned, not
  // the whole fleet: the band and the export say so.
  const capped = rows.length >= SOFTWARE_LIMIT;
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
        label: capped ? `apps in the first ${SOFTWARE_LIMIT} installs` : "apps in the fleet",
        hint: capped
          ? `Distinct app names among the first ${SOFTWARE_LIMIT} installs the server returned; search by name to narrow the list.`
          : "Distinct app names, aggregated from the devices' daily scans.",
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
    [apps, versionCount, deviceCount, rows.length, capped],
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
                <div className="truncate text-sm font-semibold text-foreground">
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
            <div className="flex items-center gap-3">
              {app.versions.length > 1 ? (
                <span className="inline-flex h-[22px] shrink-0 items-center rounded-[6px] border border-border bg-card px-2 text-xs font-medium text-foreground-secondary">
                  {app.versions.length} versions
                </span>
              ) : null}
              <div className="flex flex-col gap-0.5">
                {app.versions.map((v) => (
                  <span
                    key={v.version}
                    className="font-mono text-[12px] whitespace-nowrap text-foreground-secondary tabular-nums"
                  >
                    {v.version} · {v.count}
                  </span>
                ))}
              </div>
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
          <span className="text-sm font-medium tabular-nums">
            {(row.original as AppAgg).deviceCount}
          </span>
        ),
      },
      {
        // Every device that has the app, on screen without opening a menu,
        // as the pre-revamp table listed every device row.
        id: "where",
        meta: { label: "Installed on" },
        header: "Installed on",
        cell: ({ row }) => {
          const app = row.original as AppAgg;
          return (
            <div
              className="min-w-[300px]"
              role="region"
              aria-label={`Devices with ${app.name}`}
            >
              <AppDevices app={app} />
            </div>
          );
        },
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
          title="Software inventory"
          description="Every app installed across the fleet, from the agent's daily scan. Versions only; no usage is recorded."
          actions={
            <InfoTooltip
              text={
                capped
                  ? `Downloads the apps, versions and devices listed here as CSV: the first ${SOFTWARE_LIMIT} installs the server returned.`
                  : "Downloads the apps, versions and devices listed here as CSV."
              }
            >
              <Button intent="export" onClick={download}>
                <Download aria-hidden="true" />
                Export
              </Button>
            </InfoTooltip>
          }
        />
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        <StatBand cells={cells} loading={loading} />
      </motion.div>

      <motion.div
        variants={StaggerChildVariants}
        className="grid min-w-0 items-start gap-4 lg:grid-cols-[minmax(0,1fr)_320px]"
      >
      <div className="min-w-0">
        {/* The name search sits above the table rather than in its toolbar:
            it keeps its own accessible name, and stays usable while a load
            error stands in for the list (the server matches names only). */}
        <div className="relative mb-3 w-full max-w-[280px]">
          <Search
            size={14}
            aria-hidden="true"
            className="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground"
          />
          <Input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={'Search by name, e.g. "chrome"'}
            aria-label="Search installed software by name"
            className="h-[34px] rounded-lg border-input bg-card pl-8 text-[13px] shadow-none"
          />
        </div>
        {software.error ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <ErrorState
              what="software"
              onRetry={software.reload}
              hint={software.error}
            />
          </div>
        ) : (
          <DataTable
            columns={columns}
            data={apps}
            getRowId={(r) => r.key}
            viewMenu={false}
            // Every row on screen, the way the page worked before; the
            // server caps the list at 500.
            paginate={false}
            loading={loading}
            emptyTitle={empty?.title}
            emptyHint={empty?.hint}
            rowActions={(app) => (
              <div
                className="max-h-64 overflow-auto p-3"
                role="region"
                aria-label={`Devices with ${app.name}`}
              >
                <AppDevices app={app as AppAgg} />
              </div>
            )}
            renderRowCard={(app) => <SoftwareRowCard app={app as AppAgg} />}
          />
        )}
      </div>
        {/* software.html's side card. Its slot stays, saying honestly why
            nothing is listed as unapproved. */}
        <section
          aria-label="Unapproved software"
          className="rounded-xl border border-border bg-card p-5 shadow-sm"
        >
          <div className="mb-3 flex items-baseline justify-between gap-2">
            <h3 className="text-[15px] leading-[22.5px] font-semibold tracking-[-0.01em]">
              Unapproved software
            </h3>
            <span className="text-xs text-muted-foreground">—</span>
          </div>
          <p className="m-0 flex items-start gap-2 rounded-[10px] bg-tone-info-bg px-4 py-3 text-[13px] leading-relaxed text-tone-info-fg">
            <Info className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
            Unapproved, outdated and risk categories are not shown: the fleet
            has no software catalogue policy yet, so the page reports what the
            agents scan instead of rating it.
          </p>
        </section>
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
      {/* Which devices have it: every device row, as the pre-revamp table
          listed them, so a phone answers "who has this installed" too. */}
      <div
        className="mt-1 border-t border-border/60 pt-1"
        role="region"
        aria-label={`Devices with ${app.name}`}
      >
        <AppDevices app={app} />
      </div>
    </div>
  );
}

/** The devices that carry an app: host, version, first and last seen. */
function AppDevices({ app }: { app: AppAgg }) {
  return (
    <ul className="m-0 list-none p-0">
      {app.devices.map((d, i) => (
        <li
          key={i}
          className="flex flex-wrap items-baseline gap-x-2 py-px text-[13px] leading-[18px]"
          data-testid="software-device"
        >
          <Link
            to={`/devices?q=${encodeURIComponent(d.hostname)}`}
            className="font-medium text-link hover:underline"
          >
            {d.hostname}
          </Link>
          <span className="flex flex-wrap gap-x-1.5 text-[12px] text-foreground-secondary">
            <span className="font-mono">{d.version}</span>
            <span aria-hidden="true">·</span>
            <span title={absoluteTime(d.first_seen)}>
              first seen {relativeTime(d.first_seen)}
            </span>
            <span aria-hidden="true">·</span>
            <span title={absoluteTime(d.last_seen)}>
              last seen {relativeTime(d.last_seen)}
            </span>
          </span>
        </li>
      ))}
    </ul>
  );
}
