import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Check,
  ChevronDown,
  CircleCheck,
  Download,
  History,
  LayoutGrid,
  ListChecks,
  Package,
  Pencil,
  PlusCircle,
  ScanLine,
  Search,
  ShieldX,
  SlidersHorizontal,
  X,
} from "lucide-react";
import { motion } from "motion/react";
import type { LegacyColumnDef } from "@tanstack/react-table/legacy";
import { ApiError, type SoftwareRow } from "../lib/api";
import {
  fleetApi,
  softwareStatus,
  type SoftwareApp,
  type SoftwarePolicy,
  type SoftwareRisk,
  type SoftwareStatus,
} from "../lib/api-p7";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { DataTable } from "../components/DataTable";
import { InfoTooltip } from "../components/InfoTooltip";
import { ErrorState } from "../components/ErrorState";
import { IconTile } from "@/components/ui/icon-tile";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { csvCell } from "../lib/csv";
import { ConfirmButton } from "../components/ui";
import { OS_LABELS, type OsFamily } from "../lib/devicesTable";
import { StatusChip } from "@/components/ui/status-chip";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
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
 * The server aggregates the agents' per-device lists (GET
 * /api/v1/software/summary): one line per app, its installed versions, the
 * devices that carry it, the newest version seen in the fleet and the
 * administrator's approved/blocked entry (GB5). "Outdated" means behind the
 * newest version installed somewhere in this fleet; DSS ONE does not look up
 * publishers' releases, and no usage is recorded.
 */

/** One line of the app table: an app, its versions and the devices under it. */
interface AppAgg {
  key: string;
  name: string;
  publisher: string;
  /** version → how many devices run exactly that build */
  versions: { version: string; count: number }[];
  deviceCount: number;
  newest: string;
  outdated: number;
  oses: string[];
  policy?: SoftwarePolicy;
  source: SoftwareApp;
  /** The rows under the app (the expanded row's device list). */
  devices: {
    device_id: string;
    hostname: string;
    version: string;
    first_seen: string;
    last_seen: string;
  }[];
}

/** The server's per-app summary as the table's rows. */
function fromSummary(apps: SoftwareApp[]): AppAgg[] {
  return apps.map((a) => ({
    key: `${a.name.toLowerCase()}\u0000${a.publisher.toLowerCase()}`,
    name: a.name,
    publisher: a.publisher,
    versions: a.versions.map((v) => ({
      version: v.version || "—",
      count: v.devices,
    })),
    deviceCount: a.devices,
    newest: a.newest,
    outdated: a.outdated,
    oses: a.oses,
    policy: a.policy,
    source: a,
    devices: a.installs.map((i) => ({
      device_id: i.device_id,
      hostname: i.hostname || i.device_id,
      version: i.version || "—",
      first_seen: i.first_seen,
      last_seen: i.last_seen,
    })),
  }));
}

/** Every install of the summary, as the per-device rows the CSV writes. */
function installRows(apps: AppAgg[]): SoftwareRow[] {
  return apps.flatMap((a) =>
    a.devices.map((d) => ({
      id: `${a.key}:${d.device_id}:${d.version}`,
      device_id: d.device_id,
      hostname: d.hostname,
      name: a.name,
      version: d.version === "—" ? "" : d.version,
      publisher: a.publisher,
      first_seen: d.first_seen,
      last_seen: d.last_seen,
    })),
  );
}

/** The Status facet's values. */
type StatusKey = "outdated" | "unapproved" | "approved" | "current";
const STATUS_WORDS: Record<StatusKey, string> = {
  outdated: "Outdated",
  unapproved: "Unapproved",
  approved: "Approved",
  current: "Up to date",
};
function statusKeyOf(a: AppAgg): StatusKey {
  const k = softwareStatus(a.source).key;
  return k === "unreviewed" ? "current" : k;
}
const RISK_WORDS: Record<string, string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
};

/** "Unapproved · High risk": an approved-list entry's setting in words. */
function policyWords(p: {
  status: SoftwareStatus;
  risk: SoftwareRisk | string;
}): string {
  return [
    p.status === "approved" ? "Approved" : "Unapproved",
    p.risk ? `${RISK_WORDS[p.risk] ?? p.risk} risk` : "no risk rating",
  ].join(" · ");
}

/** Same app on the approved list: name and publisher, ignoring case. */
function samePolicyApp(
  a: { name: string; publisher: string },
  b: { name: string; publisher: string },
): boolean {
  return (
    a.name.trim().toLowerCase() === b.name.trim().toLowerCase() &&
    a.publisher.trim().toLowerCase() === b.publisher.trim().toLowerCase()
  );
}
const RISK_TONE: Record<string, "success" | "warning" | "danger"> = {
  low: "success",
  medium: "warning",
  high: "danger",
};

/** The CSV the Export action downloads: every app, version and device row. */
function inventoryCsv(rows: SoftwareRow[]): string {
  const head = [
    "app",
    "version",
    "publisher",
    "device",
    "first_seen",
    "last_seen",
  ];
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

/** Distinct devices whose scan was seen today (local day), of the rows given. */
export function scannedToday(
  rows: SoftwareRow[],
  now = new Date(),
): Set<string> {
  const today = now.toDateString();
  return new Set(
    rows
      .filter(
        (r) => r.last_seen && new Date(r.last_seen).toDateString() === today,
      )
      .map((r) => r.device_id),
  );
}

/** The columns View can hide (the App column always shows). */
const HIDEABLE = [
  ["versions", "Installed versions"],
  ["devices", "Devices"],
  ["newest", "Newest seen"],
  ["status", "Status"],
  ["risk", "Risk"],
  ["where", "Installed on"],
] as const;

export function Software({
  onUnauthenticated,
  canEdit = false,
}: {
  onUnauthenticated: () => void;
  /** Owners and admins approve and block apps (GB5). */
  canEdit?: boolean;
}) {
  // Search and the facets live in the address (software.md §6).
  const [params, setParams] = useSearchParams();
  const [query, setQueryState] = useState(() => params.get("q") ?? "");
  const setQuery = (q: string) => {
    setQueryState(q);
    const p = new URLSearchParams(params);
    if (q) p.set("q", q);
    else p.delete("q");
    setParams(p, { replace: true });
  };
  const listParam = <T extends string>(
    key: string,
    allowed: Record<string, string>,
  ) => (params.get(key) ?? "").split(",").filter((x): x is T => x in allowed);
  const setListParam = (key: string, next: string[]) => {
    const p = new URLSearchParams(params);
    if (next.length) p.set(key, next.join(","));
    else p.delete(key);
    setParams(p, { replace: true });
  };
  const osApplied = listParam<OsFamily>("os", OS_LABELS);
  const statusApplied = listParam<StatusKey>("status", STATUS_WORDS);
  const riskApplied = listParam<string>("risk", RISK_WORDS);
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const [policyOpen, setPolicyOpen] = useState(false);
  const [note, setNote] = useState<{ text: string; ok: boolean } | undefined>();
  // The request follows the box a beat after typing stops.
  const [sent, setSent] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setSent(query), 250);
    return () => clearTimeout(t);
  }, [query]);

  // Name or publisher, matched on the server (SW-4).
  const summary = useAsync(() => fleetApi.softwareSummary(sent), [sent], {
    onUnauthenticated,
  });
  const allApps = useMemo(
    () => fromSummary(summary.data?.apps ?? []),
    [summary.data],
  );
  const count = <K extends string>(keyOf: (a: AppAgg) => K[]) => {
    const out: Partial<Record<K, number>> = {};
    for (const a of allApps)
      for (const k of keyOf(a)) out[k] = (out[k] ?? 0) + 1;
    return out;
  };
  const osCounts = useMemo(
    () =>
      count<OsFamily>((a) =>
        a.oses.filter((o): o is OsFamily => o in OS_LABELS),
      ),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [allApps],
  );
  const statusCounts = useMemo(
    () => count<StatusKey>((a) => [statusKeyOf(a)]),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [allApps],
  );
  const riskCounts = useMemo(
    () => count<string>((a) => (a.policy?.risk ? [a.policy.risk] : [])),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [allApps],
  );
  const apps = useMemo(
    () =>
      allApps.filter(
        (a) =>
          (osApplied.length === 0 ||
            a.oses.some((o) => osApplied.includes(o as OsFamily))) &&
          (statusApplied.length === 0 ||
            statusApplied.includes(statusKeyOf(a))) &&
          (riskApplied.length === 0 ||
            (!!a.policy?.risk && riskApplied.includes(a.policy.risk))),
      ),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [
      allApps,
      osApplied.join(","),
      statusApplied.join(","),
      riskApplied.join(","),
    ],
  );
  const rows = useMemo(() => installRows(apps), [apps]);
  const scan = summary.data?.scan;
  // At the server's row limit the figures are over the installs read, not
  // the whole fleet: the band and the export say so.
  const capped = !!summary.data?.capped;
  const SOFTWARE_LIMIT = (summary.data?.max_rows ?? 0).toLocaleString();
  const loading = summary.loading && !summary.data;
  const stagger = useStaggerContainer();

  const versionCount = apps.reduce((n, a) => n + a.versions.length, 0);
  const outdatedInstalls = allApps.reduce((n, a) => n + a.outdated, 0);
  const unapproved = allApps.filter((a) => a.policy?.status === "blocked");
  const unapprovedDevices = new Set(
    unapproved.flatMap((a) => a.devices.map((d) => d.device_id)),
  ).size;
  const cells = useMemo<StatCell[]>(
    () => [
      {
        key: "apps",
        icon: <LayoutGrid aria-hidden="true" />,
        tileTone: "c1",
        value: allApps.length,
        label: capped
          ? `apps in the first ${SOFTWARE_LIMIT} installs`
          : "apps across the fleet",
        note: `${versionCount} version${versionCount === 1 ? "" : "s"} installed`,
        hint: "Distinct apps (name and publisher), aggregated from the devices' daily scans of live devices.",
      },
      {
        key: "outdated",
        icon: <History aria-hidden="true" />,
        tileTone: "warn",
        value: outdatedInstalls,
        label: "outdated installs",
        hint: "Installs older than the newest version of the same app found elsewhere in your fleet. DSS ONE does not look up publishers' releases; missing security fixes are on Patches.",
      },
      {
        key: "unapproved",
        icon: <ShieldX aria-hidden="true" />,
        tileTone: "danger",
        value: unapproved.length,
        label: "unapproved apps",
        hint: "Installed apps an administrator marked as not approved. They are reported, not removed.",
      },
      {
        key: "scanned",
        icon: <ScanLine aria-hidden="true" />,
        tileTone: "ok",
        valueLabel: scan ? `${scan.recent}/${scan.live}` : "—",
        label: "devices scanned today",
        note: scan
          ? `${scan.reporting} device${scan.reporting === 1 ? "" : "s"} reporting · ${rows.length} entr${rows.length === 1 ? "y" : "ies"}`
          : undefined,
        hint: "Live devices whose app list arrived in the last 24 hours, of the live fleet (retired and uninstalled devices left out). Under it: devices that ever sent a list, and the entries shown.",
      },
    ],
    [
      allApps.length,
      versionCount,
      outdatedInstalls,
      unapproved.length,
      scan,
      rows.length,
      capped,
      SOFTWARE_LIMIT,
    ],
  );

  const setPolicy = async (a: AppAgg, status: SoftwareStatus) => {
    try {
      await fleetApi.putSoftwarePolicy({
        name: a.name,
        publisher: a.publisher,
        status,
        category: a.policy?.category ?? "",
        risk: a.policy?.risk ?? "",
        note: a.policy?.note ?? "",
        // The row shows the entry it changes, and the button names the
        // change; a stale row is refused with 409 rather than overwriting.
        replace: !!a.policy,
      });
      setNote({
        text:
          status === "approved"
            ? `${a.name} is on the approved list. It stops showing as unapproved now.`
            : `${a.name} is marked unapproved. It is reported on every device that has it; nothing is removed.`,
        ok: true,
      });
      summary.reload();
    } catch (err) {
      setNote({
        text: err instanceof Error ? err.message : "Could not change the list",
        ok: false,
      });
    }
  };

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
                <div className="truncate text-sm font-semibold whitespace-nowrap text-foreground">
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
                <InfoTooltip
                  text={`${app.versions.length} different versions are installed. Mixed versions are harder to patch.`}
                >
                  <span
                    tabIndex={0}
                    className="inline-flex h-[22px] shrink-0 items-center rounded-[6px] border border-border bg-muted px-2 text-xs font-medium text-foreground-secondary"
                  >
                    {app.versions.length} versions
                  </span>
                </InfoTooltip>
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
        id: "newest",
        meta: { label: "Newest seen" },
        header: () => (
          <InfoTooltip text="The newest version of the app installed anywhere in your fleet. DSS ONE does not look up the publisher's latest release.">
            <span tabIndex={0}>Newest seen</span>
          </InfoTooltip>
        ),
        cell: ({ row }) => (
          <span className="font-mono text-[12px] whitespace-nowrap text-foreground-secondary">
            {(row.original as AppAgg).newest || "—"}
          </span>
        ),
      },
      {
        id: "status",
        meta: { label: "Status" },
        header: "Status",
        enableSorting: true,
        accessorFn: (row) => {
          const k = statusKeyOf(row as unknown as AppAgg);
          return k === "unapproved"
            ? 3
            : k === "outdated"
              ? 2
              : k === "approved"
                ? 1
                : 0;
        },
        cell: ({ row }) => {
          const st = softwareStatus((row.original as AppAgg).source);
          return (
            <div className="flex flex-col items-start gap-0.5">
              <StatusChip tone={st.tone} variant="tint">
                {st.label}
              </StatusChip>
              {st.reason ? (
                <span className="text-xs text-muted-foreground">
                  {st.reason}
                </span>
              ) : null}
            </div>
          );
        },
      },
      {
        id: "risk",
        meta: { label: "Risk" },
        header: () => (
          <InfoTooltip text="The risk an administrator gave the app on the approved list; empty until someone rates it.">
            <span tabIndex={0}>Risk</span>
          </InfoTooltip>
        ),
        cell: ({ row }) => {
          const r = (row.original as AppAgg).policy?.risk;
          return r ? (
            <StatusChip tone={RISK_TONE[r] ?? "neutral"} variant="tint">
              {RISK_WORDS[r] ?? r}
            </StatusChip>
          ) : (
            <span className="text-muted-foreground">—</span>
          );
        },
      },
      {
        // Every device that has the app, the first two on screen and the
        // rest one click away (software.html's expanding row).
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
  const anyFacet =
    osApplied.length + statusApplied.length + riskApplied.length > 0;

  const empty =
    apps.length === 0
      ? query
        ? {
            title: `No installed software matching "${query}".`,
            hint: "The search matches app names and publishers. Try a shorter word, or clear it.",
          }
        : anyFacet && allApps.length > 0
          ? {
              title: "No app matches these filters.",
              hint: "Reset the filters to see every app.",
            }
          : {
              title:
                "Devices send their app list once a day. Nothing has arrived yet.",
              hint: "The first inventory appears within 24 hours of enrollment.",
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
          description="Apps the Windows agent reads from the uninstall list, once a day. Versions only; no usage is recorded. macOS and Linux agents report no installed software."
          actions={
            <>
              <InfoTooltip
                text={
                  capped
                    ? `Downloads the apps, versions and devices listed here as CSV: the first ${SOFTWARE_LIMIT} installs the server read.`
                    : "Downloads the apps, versions and devices listed here as CSV."
                }
              >
                <Button intent="export" onClick={download}>
                  <Download aria-hidden="true" />
                  Export
                </Button>
              </InfoTooltip>
              <InfoTooltip text="Opens the list of apps you have approved or marked unapproved. Changes show on this page at once.">
                <Button intent="approve" onClick={() => setPolicyOpen(true)}>
                  <ListChecks aria-hidden="true" />
                  Approved list
                </Button>
              </InfoTooltip>
            </>
          }
        />
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        <StatBand cells={cells} loading={loading} />
      </motion.div>

      {note ? (
        <p
          role="status"
          className={cn(
            "m-0 rounded-[10px] px-4 py-2.5 text-[13px]",
            note.ok
              ? "bg-tone-success-bg text-tone-success-fg"
              : "bg-tone-danger-bg text-tone-danger-fg",
          )}
        >
          {note.text}
        </p>
      ) : null}

      <motion.div
        variants={StaggerChildVariants}
        className="grid min-w-0 items-start gap-4 min-[1440px]:grid-cols-[minmax(0,1fr)_320px]"
      >
        <div className="min-w-0">
          <div className="mb-3 flex flex-wrap items-center gap-2">
            <div className="relative w-full sm:w-[300px]">
              <Search
                size={14}
                aria-hidden="true"
                className="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground"
              />
              <Input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter apps or publishers…"
                aria-label="Search installed software by name or publisher"
                className="h-[34px] rounded-[8px] border-input bg-card pl-8 text-[13px] shadow-none md:text-[13px]"
              />
            </div>
            <PickFacet
              label="Status"
              hint="Shows only apps in the chosen states: unapproved, behind the fleet's newest version, approved, or up to date."
              counts={statusCounts}
              labels={STATUS_WORDS}
              applied={statusApplied}
              onToggle={(v) =>
                setListParam(
                  "status",
                  statusApplied.includes(v)
                    ? statusApplied.filter((x) => x !== v)
                    : [...statusApplied, v],
                )
              }
              onClear={() => setListParam("status", [])}
            />
            <PickFacet
              label="OS"
              hint="Shows only apps installed on devices running the chosen systems."
              counts={osCounts}
              labels={OS_LABELS}
              applied={osApplied}
              onToggle={(v) =>
                setListParam(
                  "os",
                  osApplied.includes(v)
                    ? osApplied.filter((x) => x !== v)
                    : [...osApplied, v],
                )
              }
              onClear={() => setListParam("os", [])}
            />
            <PickFacet
              label="Risk"
              hint="Shows only apps an administrator rated at the chosen risk on the approved list."
              counts={riskCounts}
              labels={RISK_WORDS}
              applied={riskApplied}
              onToggle={(v) =>
                setListParam(
                  "risk",
                  riskApplied.includes(v)
                    ? riskApplied.filter((x) => x !== v)
                    : [...riskApplied, v],
                )
              }
              onClear={() => setListParam("risk", [])}
            />
            {query || anyFacet ? (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setQueryState("");
                  const p = new URLSearchParams(params);
                  for (const k of ["q", "os", "status", "risk"]) p.delete(k);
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
          {summary.error ? (
            <div className="rounded-lg border border-border bg-card shadow-sm">
              <ErrorState
                what="software"
                onRetry={summary.reload}
                hint={summary.error}
              />
            </div>
          ) : (
            <DataTable
              columns={shownColumns}
              data={apps}
              getRowId={(r) => r.key}
              viewMenu={false}
              pageSizes={[8, 10, 25, 50, 100]}
              defaultPageSize={10}
              className="shadow-sm"
              loading={loading}
              emptyTitle={empty?.title}
              emptyHint={empty?.hint}
              rowActions={(app) => (
                <AppActions
                  app={app as AppAgg}
                  canEdit={canEdit}
                  onPolicy={(status) => void setPolicy(app as AppAgg, status)}
                />
              )}
              renderRowCard={(app) => <SoftwareRowCard app={app as AppAgg} />}
            />
          )}
        </div>
        <UnapprovedCard
          apps={unapproved}
          devices={unapprovedDevices}
          canEdit={canEdit}
          loading={loading}
          onApprove={(a) => void setPolicy(a, "approved")}
        />
      </motion.div>

      {policyOpen ? (
        <ApprovedListSheet
          canEdit={canEdit}
          onClose={() => setPolicyOpen(false)}
          onChanged={() => summary.reload()}
        />
      ) : null}
    </motion.div>
  );
}

/** A row's ⋯ menu: its devices, and for owners and admins approve / block. */
function AppActions({
  app,
  canEdit,
  onPolicy,
}: {
  app: AppAgg;
  canEdit: boolean;
  onPolicy: (status: SoftwareStatus) => void;
}) {
  return (
    <div
      className="flex max-h-72 flex-col gap-2 overflow-auto p-3"
      role="region"
      aria-label={`Devices with ${app.name}`}
    >
      <AppDevices app={app} />
      <div className="flex flex-wrap gap-2 border-t border-border pt-2">
        {canEdit && app.policy?.status !== "approved" ? (
          <InfoTooltip
            text={`Adds ${app.name} to the approved list for every device.`}
          >
            <Button
              size="sm"
              intent="approve"
              onClick={() => onPolicy("approved")}
            >
              <Check aria-hidden="true" />
              Approve
            </Button>
          </InfoTooltip>
        ) : null}
        {canEdit && app.policy?.status !== "blocked" ? (
          <InfoTooltip
            text={`Marks ${app.name} unapproved. It is reported on every device that has it; nothing is removed.`}
          >
            <Button
              size="sm"
              intent="danger"
              onClick={() => onPolicy("blocked")}
            >
              <ShieldX aria-hidden="true" />
              Mark unapproved
            </Button>
          </InfoTooltip>
        ) : null}
        {app.outdated > 0 ? (
          <Link
            to={`/patches/needed?q=${encodeURIComponent(app.name)}`}
            className="text-[13px] text-link"
          >
            Open in Patches
          </Link>
        ) : null}
      </div>
    </div>
  );
}

/** software.html's "Unapproved software" card. */
function UnapprovedCard({
  apps,
  devices,
  canEdit,
  loading,
  onApprove,
}: {
  apps: AppAgg[];
  devices: number;
  canEdit: boolean;
  loading: boolean;
  onApprove: (a: AppAgg) => void;
}) {
  return (
    <section
      aria-label="Unapproved software"
      className="rounded-xl border border-border bg-card p-5 shadow-sm"
    >
      <div className="mb-3 flex items-baseline justify-between gap-2">
        <h3 className="text-[15px] leading-[22.5px] font-semibold tracking-[-0.01em]">
          Unapproved software
        </h3>
        <span className="text-xs text-muted-foreground">
          {loading
            ? "—"
            : `${apps.length} app${apps.length === 1 ? "" : "s"} · ${devices} device${devices === 1 ? "" : "s"}`}
        </span>
      </div>
      {!loading && apps.length === 0 ? (
        <p className="m-0 flex items-center gap-2 text-[13px] text-foreground-secondary">
          <CircleCheck
            className="size-4 shrink-0 text-tone-success-fg"
            aria-hidden="true"
          />
          No installed app is marked unapproved.
        </p>
      ) : null}
      <ul className="m-0 list-none p-0">
        {apps.map((a) => {
          const first = a.devices[0];
          return (
            <li
              key={a.key}
              className="grid grid-cols-[34px_minmax(0,1fr)] gap-3 border-t border-border py-3 first:border-t-0"
            >
              <span className="inline-flex size-[34px] items-center justify-center rounded-[10px] bg-tone-danger-bg text-tone-danger-fg">
                <Package aria-hidden="true" className="size-4" />
              </span>
              <div className="min-w-0">
                <div className="text-sm font-semibold">
                  {a.name}
                  {a.versions[0] ? ` ${a.versions[0].version}` : ""}
                </div>
                <div className="text-xs text-muted-foreground">
                  {a.policy?.category ? `${a.policy.category} · ` : ""}
                  on{" "}
                  {a.devices.slice(0, 2).map((d, i) => (
                    <span key={d.device_id}>
                      {i > 0 ? ", " : ""}
                      <Link
                        to={`/devices/${encodeURIComponent(d.device_id)}?tab=software`}
                        className="text-link"
                      >
                        {d.hostname}
                      </Link>
                    </span>
                  ))}
                  {a.devices.length > 2 ? ` +${a.devices.length - 2}` : ""}
                  {first ? ` · found ${relativeTime(first.first_seen)}` : ""}
                </div>
                {a.policy?.note ? (
                  <p className="mt-1 mb-0 text-[13px]">{a.policy.note}</p>
                ) : null}
                <div className="mt-2 flex flex-wrap gap-2">
                  {first ? (
                    <InfoTooltip text="Opens Scripts with this device chosen, to run an uninstall script from the library. Scripts that change a device need a second approver.">
                      <Link
                        to={`/scripts?device=${encodeURIComponent(first.device_id)}`}
                        className={cn(
                          "inline-flex h-8 items-center rounded-[8px] border border-input px-3 text-[13px] font-medium",
                        )}
                      >
                        Uninstall…
                      </Link>
                    </InfoTooltip>
                  ) : null}
                  {canEdit ? (
                    <InfoTooltip
                      text={`Adds ${a.name} to the approved list for every device.`}
                    >
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => onApprove(a)}
                      >
                        <Check aria-hidden="true" />
                        Approve
                      </Button>
                    </InfoTooltip>
                  ) : null}
                </div>
              </div>
            </li>
          );
        })}
      </ul>
      <p className="mt-3 mb-0 rounded-[10px] bg-tone-info-bg px-4 py-3 text-[13px] leading-relaxed text-tone-info-fg">
        Unapproved apps are reported, not removed. Nothing is uninstalled unless
        you run a script.
      </p>
    </section>
  );
}

/** The approved / unapproved list (GB5), with add and remove for admins. */
function ApprovedListSheet({
  canEdit,
  onClose,
  onChanged,
}: {
  canEdit: boolean;
  onClose: () => void;
  onChanged: () => void;
}) {
  const list = useAsync(() => fleetApi.softwarePolicy(), []);
  const blank = {
    name: "",
    publisher: "",
    status: "approved" as SoftwareStatus,
    category: "",
    risk: "" as SoftwareRisk,
    note: "",
  };
  const [form, setForm] = useState<{
    name: string;
    publisher: string;
    status: SoftwareStatus;
    category: string;
    risk: SoftwareRisk;
    note: string;
  }>(blank);
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  // The entry being edited (its name and publisher are the key, so they are
  // fixed), and an add that matched an entry already on the list.
  const [editing, setEditing] = useState<SoftwarePolicy | undefined>();
  const [conflict, setConflict] = useState<SoftwarePolicy | undefined>();
  const startEdit = (p: SoftwarePolicy) => {
    setConflict(undefined);
    setError(undefined);
    setEditing(p);
    setForm({
      name: p.name,
      publisher: p.publisher,
      status: p.status,
      category: p.category,
      risk: p.risk,
      note: p.note,
    });
  };
  const resetForm = () => {
    setForm(blank);
    setEditing(undefined);
    setConflict(undefined);
  };
  // Adding never overwrites: an app already on the list asks first, with
  // its current setting, and the server refuses a put without replace.
  const save = async (replace = false) => {
    setError(undefined);
    if (!editing && !replace) {
      const existing = (list.data ?? []).find((p) => samePolicyApp(p, form));
      if (existing) {
        setConflict(existing);
        return;
      }
    }
    setBusy(true);
    try {
      await fleetApi.putSoftwarePolicy({
        ...form,
        replace: !!editing || replace,
      });
      resetForm();
      list.reload();
      onChanged();
    } catch (err) {
      if (
        err instanceof ApiError &&
        err.status === 409 &&
        err.code === "software_policy_exists"
      ) {
        const existing = (err.body as { existing?: SoftwarePolicy } | undefined)
          ?.existing;
        if (existing) {
          setConflict(existing);
          list.reload();
          return;
        }
      }
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };
  const remove = async (p: SoftwarePolicy) => {
    try {
      await fleetApi.deleteSoftwarePolicy(p.id);
      list.reload();
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not remove");
    }
  };
  return (
    <Sheet open onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="w-full gap-0 overflow-y-auto bg-card p-0 sm:!max-w-[480px]">
        <SheetHeader className="border-b border-border px-5 py-4">
          <SheetTitle>Approved list</SheetTitle>
          <SheetDescription>
            Apps you approved or marked unapproved, by name and publisher.
            Marking an app unapproved reports it; nothing is removed from any
            device.
          </SheetDescription>
        </SheetHeader>
        <div className="flex flex-col gap-4 px-5 py-4">
          {list.error ? (
            <p className="m-0 text-[13px] text-destructive">{list.error}</p>
          ) : null}
          {list.data && list.data.length === 0 ? (
            <p className="m-0 text-[13px] text-muted-foreground">
              Nothing is on the list yet.
            </p>
          ) : null}
          <ul className="m-0 list-none p-0">
            {(list.data ?? []).map((p) => (
              <li
                key={p.id}
                className="flex items-start gap-3 border-t border-border py-2.5 first:border-t-0"
              >
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-semibold">{p.name}</div>
                  <div className="text-xs text-muted-foreground">
                    {[
                      p.publisher,
                      p.category,
                      p.risk ? `${RISK_WORDS[p.risk]} risk` : "",
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                    {` · by ${p.updated_by_email || "—"} ${relativeTime(p.updated_at)}`}
                  </div>
                </div>
                <StatusChip
                  tone={p.status === "approved" ? "success" : "danger"}
                  variant="tint"
                >
                  {p.status === "approved" ? "Approved" : "Unapproved"}
                </StatusChip>
                {canEdit ? (
                  <InfoTooltip
                    text={`Loads ${p.name} into the form below to change its status, risk, category or note.`}
                  >
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => startEdit(p)}
                      aria-label={`Edit ${p.name}`}
                    >
                      <Pencil aria-hidden="true" />
                      Edit
                    </Button>
                  </InfoTooltip>
                ) : null}
                {canEdit ? (
                  // Two clicks, as list deletes were before the revamp
                  // (Destinations' Delete): the first arms it.
                  <InfoTooltip text="Takes the app off the list: it is neither approved nor unapproved. Click again to confirm.">
                    <span className="inline-flex">
                      <ConfirmButton
                        label="Remove"
                        armedLabel={`Remove ${p.name}`}
                        danger
                        onConfirm={() => void remove(p)}
                      />
                    </span>
                  </InfoTooltip>
                ) : null}
              </li>
            ))}
          </ul>
          {canEdit ? (
            <form
              className="flex flex-col gap-2 rounded-[10px] border border-border p-3"
              onSubmit={(e) => {
                e.preventDefault();
                void save();
              }}
            >
              <h4 className="m-0 text-[13px] font-semibold">
                {editing ? `Edit ${editing.name}` : "Add an app"}
              </h4>
              <Input
                aria-label="App name"
                placeholder="App name, as devices report it"
                value={form.name}
                readOnly={!!editing}
                onChange={(e) => {
                  setConflict(undefined);
                  setForm({ ...form, name: e.target.value });
                }}
              />
              <Input
                aria-label="Publisher"
                placeholder="Publisher (optional)"
                value={form.publisher}
                readOnly={!!editing}
                onChange={(e) => {
                  setConflict(undefined);
                  setForm({ ...form, publisher: e.target.value });
                }}
              />
              <div className="flex flex-wrap gap-2">
                <Select
                  value={form.status}
                  onValueChange={(v) =>
                    setForm({
                      ...form,
                      status: v as SoftwareStatus,
                    })
                  }
                >
                  <SelectTrigger aria-label="Status" className="w-auto">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="approved">Approved</SelectItem>
                    <SelectItem value="blocked">Unapproved</SelectItem>
                  </SelectContent>
                </Select>
                <Select
                  value={form.risk || "__none__"}
                  onValueChange={(v) =>
                    setForm({
                      ...form,
                      risk: (v === "__none__" ? "" : v) as SoftwareRisk,
                    })
                  }
                >
                  <SelectTrigger aria-label="Risk" className="w-auto">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="__none__">No risk rating</SelectItem>
                    <SelectItem value="low">Low risk</SelectItem>
                    <SelectItem value="medium">Medium risk</SelectItem>
                    <SelectItem value="high">High risk</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <Input
                aria-label="Category"
                placeholder="Category, e.g. Remote access"
                value={form.category}
                onChange={(e) => setForm({ ...form, category: e.target.value })}
              />
              <Input
                aria-label="Note"
                placeholder="Why (shown on the Unapproved card)"
                value={form.note}
                onChange={(e) => setForm({ ...form, note: e.target.value })}
              />
              {conflict ? (
                <div
                  role="alert"
                  data-testid="policy-conflict"
                  className="flex flex-col gap-2 rounded-[8px] bg-tone-warning-bg px-3 py-2.5 text-[13px] text-tone-warning-fg"
                >
                  <p className="m-0">
                    {conflict.name} is already on the list as{" "}
                    <strong>{policyWords(conflict)}</strong>
                    {conflict.updated_by_email
                      ? ` (by ${conflict.updated_by_email} ${relativeTime(conflict.updated_at)})`
                      : ""}
                    . Replace it with {policyWords(form)}?
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <InfoTooltip
                      text={`Changes ${conflict.name} from ${policyWords(conflict)} to ${policyWords(form)} on every device; the audit log keeps the old setting.`}
                    >
                      <Button
                        type="button"
                        size="sm"
                        intent="danger"
                        disabled={busy}
                        onClick={() => void save(true)}
                      >
                        Replace
                      </Button>
                    </InfoTooltip>
                    <InfoTooltip text="Loads the existing entry into the form, so you change only what you mean to.">
                      <Button
                        type="button"
                        size="sm"
                        intent="neutral"
                        onClick={() => startEdit(conflict)}
                      >
                        Edit it instead
                      </Button>
                    </InfoTooltip>
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      onClick={() => setConflict(undefined)}
                    >
                      Cancel
                    </Button>
                  </div>
                </div>
              ) : null}
              {error ? (
                <p className="m-0 text-[13px] text-destructive">{error}</p>
              ) : null}
              <div className="flex flex-wrap gap-2">
                <Button
                  type="submit"
                  intent="approve"
                  disabled={busy || !form.name.trim() || !!conflict}
                >
                  <ListChecks aria-hidden="true" />
                  {busy
                    ? "Saving…"
                    : editing
                      ? "Save changes"
                      : "Add to the list"}
                </Button>
                {editing ? (
                  <Button type="button" variant="ghost" onClick={resetForm}>
                    Cancel edit
                  </Button>
                ) : null}
              </div>
            </form>
          ) : (
            <p className="m-0 text-[13px] text-muted-foreground">
              Owners and admins change this list.
            </p>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}

/** The phone view: one card per app, the table hidden below 768. */
function SoftwareRowCard({ app }: { app: AppAgg }) {
  const st = softwareStatus(app.source);
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-center gap-2">
        <span className="min-w-0 truncate text-sm font-medium">{app.name}</span>
        <span className="ml-auto shrink-0">
          <StatusChip tone={st.tone} variant="tint">
            {st.label}
          </StatusChip>
        </span>
      </div>
      <div className="text-[13px] text-foreground-secondary">
        {app.publisher || "—"} · {app.deviceCount} device
        {app.deviceCount === 1 ? "" : "s"} · {app.versions.length} version
        {app.versions.length === 1 ? "" : "s"}
      </div>
      {app.policy?.risk ? (
        <div>
          <StatusChip
            tone={RISK_TONE[app.policy.risk] ?? "neutral"}
            variant="tint"
          >
            {RISK_WORDS[app.policy.risk]} risk
          </StatusChip>
        </div>
      ) : null}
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
function AppDevices({
  app,
  collapsible = false,
}: {
  app: AppAgg;
  collapsible?: boolean;
}) {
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
              className={cn(
                "size-3.5 transition-transform",
                open && "rotate-180",
              )}
            />
            {open ? "Show fewer" : `Show all ${app.devices.length} devices`}
          </button>
        </li>
      ) : null}
    </ul>
  );
}

/** A dashed data-table facet with checkbox values (software.html). */
function PickFacet<V extends string>({
  label,
  hint,
  counts,
  labels,
  applied,
  onToggle,
  onClear,
}: {
  label: string;
  hint: string;
  counts: Partial<Record<V, number>>;
  labels: Record<string, string>;
  applied: V[];
  onToggle: (v: V) => void;
  onClear: () => void;
}) {
  const on = applied.length > 0;
  const values = Object.keys(counts) as V[];
  return (
    <DropdownMenu>
      <InfoTooltip text={hint}>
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
            {label}
            {on ? (
              <span className="ml-1 flex gap-1 border-l border-border pl-2">
                {applied.map((v) => (
                  <span
                    key={v}
                    className="rounded-[4px] bg-selection px-1.5 text-xs text-selection-foreground"
                  >
                    {labels[v] ?? v}
                  </span>
                ))}
              </span>
            ) : null}
          </button>
        </DropdownMenuTrigger>
      </InfoTooltip>
      <DropdownMenuContent
        align="start"
        collisionPadding={8}
        className="min-w-48"
      >
        <DropdownMenuLabel>{label}</DropdownMenuLabel>
        {values.length === 0 ? (
          <DropdownMenuItem disabled>Nothing to choose yet</DropdownMenuItem>
        ) : null}
        {values.map((v) => (
          <DropdownMenuCheckboxItem
            key={v}
            checked={applied.includes(v)}
            onSelect={(e) => e.preventDefault()}
            onCheckedChange={() => onToggle(v)}
          >
            <span className="flex-1">{labels[v] ?? v}</span>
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
