import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Boxes,
  ChevronDown,
  Download,
  Info,
  Layers3,
  LayoutGrid,
  Package,
  PlusCircle,
  ScanLine,
  Search,
  SlidersHorizontal,
  X,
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
import { isUninstalled } from "../lib/deviceActions";
import { OS_LABELS, osFamily, type OsFamily } from "../lib/devicesTable";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { cn } from "@/lib/utils";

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
    device_id: string;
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
      device_id: r.device_id,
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

/** Distinct devices whose scan was seen today (local day), of the rows given. */
export function scannedToday(rows: SoftwareRow[], now = new Date()): Set<string> {
  const today = now.toDateString();
  return new Set(
    rows
      .filter((r) => r.last_seen && new Date(r.last_seen).toDateString() === today)
      .map((r) => r.device_id),
  );
}

/** The columns View can hide (the App column always shows). */
const HIDEABLE = [
  ["versions", "Installed versions"],
  ["devices", "Devices"],
  ["where", "Installed on"],
] as const;

export function Software({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  // Search and the OS facet live in the address (software.md §6).
  const [params, setParams] = useSearchParams();
  const [query, setQueryState] = useState(() => params.get("q") ?? "");
  const setQuery = (q: string) => {
    setQueryState(q);
    const p = new URLSearchParams(params);
    if (q) p.set("q", q);
    else p.delete("q");
    setParams(p, { replace: true });
  };
  const osApplied = (params.get("os") ?? "")
    .split(",")
    .filter((x): x is OsFamily => x in OS_LABELS);
  const setOs = (next: OsFamily[]) => {
    const p = new URLSearchParams(params);
    if (next.length) p.set("os", next.join(","));
    else p.delete("os");
    setParams(p, { replace: true });
  };
  const [hidden, setHidden] = useState<Set<string>>(new Set());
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

  // The fleet's devices: each install's OS (the OS facet), and the live
  // devices "scanned today" is out of.
  const fleet = useAsync(() => api.devices(), [], { onUnauthenticated });
  const osById = useMemo(
    () => new Map((fleet.data ?? []).map((d) => [d.ID, osFamily(d.OS)])),
    [fleet.data],
  );
  const liveDevices = (fleet.data ?? []).filter(
    (d) => !d.RetiredAt && !isUninstalled(d),
  ).length;

  const allRows = useMemo(() => software.data ?? [], [software.data]);
  const osCounts = useMemo(() => {
    const out: Partial<Record<OsFamily, number>> = {};
    const seen = new Set<string>();
    for (const r of allRows) {
      if (seen.has(r.device_id)) continue;
      seen.add(r.device_id);
      const o = osById.get(r.device_id);
      if (o) out[o] = (out[o] ?? 0) + 1;
    }
    return out;
  }, [allRows, osById]);
  const rows = useMemo(
    () =>
      osApplied.length === 0
        ? allRows
        : allRows.filter((r) => {
            const o = osById.get(r.device_id);
            return !!o && osApplied.includes(o);
          }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [allRows, osById, osApplied.join(",")],
  );
  const scanned = useMemo(() => scannedToday(allRows).size, [allRows]);
  // At the read's limit the figures are over the installs returned, not
  // the whole fleet: the band and the export say so.
  const capped = allRows.length >= SOFTWARE_LIMIT;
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
        icon: <LayoutGrid aria-hidden="true" />,
        tileTone: "c1",
        value: apps.length,
        label: capped ? `apps in the first ${SOFTWARE_LIMIT} installs` : "apps across the fleet",
        hint: capped
          ? `Distinct app names among the first ${SOFTWARE_LIMIT} installs the server returned; search by name to narrow the list.`
          : "Distinct app names, aggregated from the devices' daily scans.",
      },
      {
        key: "versions",
        icon: <Layers3 aria-hidden="true" />,
        tileTone: "c2",
        value: versionCount,
        label: "versions installed",
        hint: "Every distinct app version across the fleet.",
      },
      {
        key: "devices",
        icon: <Boxes aria-hidden="true" />,
        tileTone: "slate",
        value: deviceCount,
        label: "devices reporting",
        note: `${rows.length} inventory entr${rows.length === 1 ? "y" : "ies"}`,
        hint: "How many different devices sent a software list; under it, one entry per app per device, straight from the agents' scans.",
      },
      {
        key: "scanned",
        icon: <ScanLine aria-hidden="true" />,
        tileTone: "ok",
        valueLabel: fleet.data ? `${scanned}/${liveDevices}` : `${scanned}`,
        label: "devices scanned today",
        hint: capped
          ? `Devices whose app list arrived today, among the first ${SOFTWARE_LIMIT} installs the server returned, of the live fleet.`
          : "Devices whose app list arrived today, of the live fleet (retired and uninstalled devices left out).",
      },
    ],
    [apps, versionCount, deviceCount, rows.length, capped, scanned, liveDevices, fleet.data],
  );

  const columns = useMemo<LegacyColumnDef<AppAgg>[]>(
    () => [
      {
        id: "app",
        meta: { label: "App" },
        header: "App",
        enableSorting: true,
        accessorFn: (row) => (row as unknown as AppAgg).name.toLowerCase(),
        cell: ({ row }) => {
          const app = row.original as AppAgg;
          return (
            <div className="flex items-center gap-3">
              <IconTile tone="slate" size="sm" className="bg-muted shadow-none">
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
              <AppDevices app={app} collapsible />
            </div>
          );
        },
      },
    ],
    [],
  );
  const shownColumns = useMemo(
    () => columns.filter((c) => !hidden.has(c.id ?? "")),
    [columns, hidden],
  );

  const empty =
    rows.length === 0
      ? query
        ? {
            title: `No installed software matching "${query}".`,
            hint: "Try a shorter name, or clear the search.",
          }
        : osApplied.length > 0 && allRows.length > 0
          ? {
              title: "No app on devices running the chosen systems.",
              hint: "Clear the OS filter to see every app.",
            }
          : {
              title:
                "Devices send their app list once a day. Nothing has arrived yet.",
              hint: "The first inventory appears within 24 hours of enrolment.",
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
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <div className="relative w-full sm:w-[340px]">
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
              className="h-[34px] rounded-[8px] border-input bg-card pl-8 text-[13px] shadow-none md:text-[13px]"
            />
          </div>
          <OsFacet
            counts={osCounts}
            applied={osApplied}
            onToggle={(v) =>
              setOs(
                osApplied.includes(v)
                  ? osApplied.filter((x) => x !== v)
                  : [...osApplied, v],
              )
            }
            onClear={() => setOs([])}
          />
          {query || osApplied.length > 0 ? (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                setQueryState("");
                const p = new URLSearchParams(params);
                p.delete("q");
                p.delete("os");
                setParams(p, { replace: true });
              }}
              className="h-[30px] bg-primary/10 px-2.5 text-[13px] font-medium text-link"
            >
              Reset
              <X size={13} aria-hidden="true" />
            </Button>
          ) : null}
          <DropdownMenu>
            <InfoTooltip text="Choose which columns the table shows.">
              <DropdownMenuTrigger asChild>
                <Button intent="neutral" size="sm" className="ml-auto">
                  <SlidersHorizontal aria-hidden="true" />
                  View
                </Button>
              </DropdownMenuTrigger>
            </InfoTooltip>
            <DropdownMenuContent align="end" collisionPadding={8}>
              <DropdownMenuLabel>Columns</DropdownMenuLabel>
              {HIDEABLE.map(([id, label]) => (
                <DropdownMenuCheckboxItem
                  key={id}
                  checked={!hidden.has(id)}
                  onSelect={(e) => e.preventDefault()}
                  onCheckedChange={() =>
                    setHidden((cur) => {
                      const next = new Set(cur);
                      if (next.has(id)) next.delete(id);
                      else next.add(id);
                      return next;
                    })
                  }
                >
                  {label}
                </DropdownMenuCheckboxItem>
              ))}
            </DropdownMenuContent>
          </DropdownMenu>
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
            columns={shownColumns}
            data={apps}
            getRowId={(r) => r.key}
            viewMenu={false}
            // software.html's footer: "Rows per page" and the pager; every
            // app is a page away (the server caps the read at 500 installs).
            pageSizes={[10, 25, 50, 100]}
            defaultPageSize={10}
            className="shadow-sm"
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

/**
 * The devices that carry an app: host (a link to its Device 360), version,
 * first and last seen. `collapsible`: in the table, the first two show and
 * the rest open in place (software.html's expanding row), so a row stays
 * one line tall until asked.
 */
function AppDevices({ app, collapsible = false }: { app: AppAgg; collapsible?: boolean }) {
  const [open, setOpen] = useState(false);
  const fold = collapsible && app.devices.length > 2;
  const list = fold && !open ? app.devices.slice(0, 2) : app.devices;
  return (
    <ul
      className={cn(
        "m-0 list-none p-0",
        fold && open && "border-l-[3px] border-primary pl-2",
      )}
    >
      {list.map((d, i) => (
        <li
          key={i}
          className="flex flex-wrap items-baseline gap-x-2 py-px text-[13px] leading-[18px]"
          data-testid="software-device"
        >
          <Link
            to={`/devices/${encodeURIComponent(d.device_id)}?tab=software`}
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
      {fold ? (
        <li>
          <button
            type="button"
            className="mt-0.5 inline-flex cursor-pointer items-center gap-1 border-0 bg-transparent p-0 text-[12.5px] font-medium text-link"
            aria-expanded={open}
            onClick={() => setOpen((v) => !v)}
          >
            <ChevronDown
              aria-hidden="true"
              className={cn("size-3.5 transition-transform", open && "rotate-180")}
            />
            {open ? "Show fewer" : `Show all ${app.devices.length} devices`}
          </button>
        </li>
      ) : null}
    </ul>
  );
}

/** software.html's OS facet: devices' systems, from the fleet's device list. */
function OsFacet({
  counts,
  applied,
  onToggle,
  onClear,
}: {
  counts: Partial<Record<OsFamily, number>>;
  applied: OsFamily[];
  onToggle: (v: OsFamily) => void;
  onClear: () => void;
}) {
  const on = applied.length > 0;
  const values = Object.keys(counts) as OsFamily[];
  return (
    <DropdownMenu>
      <InfoTooltip text="Shows only apps installed on devices running the chosen systems.">
        <DropdownMenuTrigger asChild>
          <button
            type="button"
            className={cn(
              "inline-flex h-[34px] cursor-pointer items-center gap-1.5 rounded-[8px] border px-2.5 text-[13px] font-medium whitespace-nowrap text-foreground [&_svg]:size-3.5",
              on
                ? "border-primary/55 bg-primary/[0.06] [&>svg]:text-primary"
                : "border-dashed border-input bg-card hover:bg-muted",
            )}
          >
            <PlusCircle aria-hidden="true" />
            OS
            {on ? (
              <span className="ml-1 flex gap-1 border-l border-border pl-2">
                {applied.map((v) => (
                  <span
                    key={v}
                    className="rounded-[4px] bg-selection px-1.5 text-xs text-selection-foreground"
                  >
                    {OS_LABELS[v]}
                  </span>
                ))}
              </span>
            ) : null}
          </button>
        </DropdownMenuTrigger>
      </InfoTooltip>
      <DropdownMenuContent align="start" collisionPadding={8} className="min-w-48">
        <DropdownMenuLabel>OS</DropdownMenuLabel>
        {values.length === 0 ? (
          <DropdownMenuItem disabled>No device systems read yet</DropdownMenuItem>
        ) : null}
        {values.map((v) => (
          <DropdownMenuCheckboxItem
            key={v}
            checked={applied.includes(v)}
            onSelect={(e) => e.preventDefault()}
            onCheckedChange={() => onToggle(v)}
          >
            <span className="flex-1">{OS_LABELS[v]}</span>
            <span className="ml-3 text-xs text-muted-foreground tabular-nums">
              {counts[v]}
            </span>
          </DropdownMenuCheckboxItem>
        ))}
        {on ? (
          <>
            <DropdownMenuSeparator />
            <DropdownMenuItem onSelect={onClear}>Clear filter</DropdownMenuItem>
          </>
        ) : null}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
