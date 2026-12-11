import { ExposurePanel } from "./Exposure";
import { InstallHaltBar } from "./InstallHalt";
import { PatchOperations } from "./Operations";
import { RingsAndWindowsCard, RingsButton, ScanNow, osWord } from "./fleet-p7";
import { useMemo, useState } from "react";
import {
  Navigate,
  useLocation,
  useNavigate,
  useParams,
  useSearchParams,
} from "react-router-dom";
import { Link } from "react-router-dom";
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  MoreHorizontal,
  CircleCheck,
  CircleHelp,
  OctagonAlert,
  Package,
  PlusCircle,
  RefreshCw,
  X,
  RotateCw,
  Search,
  SlidersHorizontal,
} from "lucide-react";
import { api, PATCH_NOT_CONFIGURED } from "../../lib/api";
import { absoluteTime, relativeTime } from "../../lib/format";
import { SEVERITIES, severityLabel, severityTone } from "../../lib/patchNeeded";
import {
  CLASSIFICATIONS,
  STATUSES,
  classificationLabel,
  complianceKpi,
  complianceTone,
  coverageLine,
  filterFromQuery,
  filterToQuery,
  filterUpdates,
  isPatchTab,
  kevLine,
  patchLiveApi,
  priorityWhy,
  rowActions,
  searchUpdates,
  statusCounts,
  statusLabel,
  statusTone,
  type PatchTab,
  type PatchUpdate,
  type UpdateFilter,
} from "../../lib/patchLive";
import { useAsync } from "../../lib/useAsync";
import {
  countsSummary,
  deploymentStateLabel,
  deploymentStateTone,
} from "../../lib/patch";
import {
  devicesByPackage,
  patchesDescription,
  sortUpdates,
  vendorCounts,
  type PatchSortDir,
  type PatchSortKey,
} from "../../lib/patchTable";
import { StatBand, type StatCell } from "../../components/StatBand";
import { Checkbox } from "@/components/ui/checkbox";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { Button, buttonVariants } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import {
  ConfirmReason,
  EmptyState,
  LoadError,
  Loading,
  Notice,
} from "../../components/ui";
import { PageHeader } from "../../components/PageHeader";
import { ReleaseCard } from "@/components/ReleaseCard";
import { fleetReleases, isActive } from "../../lib/fleetReleases";
import { v2Enabled } from "../../lib/v2flag";
import { Hint } from "@/components/ui/hint";
import { IconTile } from "@/components/ui/icon-tile";
import { cn } from "@/lib/utils";
import {
  PageTabs,
  PageTabsContent,
  PageTabsList,
  PageTabsTrigger,
} from "../pageTabs";
import { CatalogPanel } from "./Catalog";
import { DeploymentsPanel } from "./Deploy";
import { ControlsPanel } from "./Controls";
import { AutomationPanel } from "./Automation";
import {
  ExceptionsPanel,
  ImportsPanel,
  LibraryPanel,
  ReportsPanel,
  WindowsPanel,
} from "./ExtrasPanels";
import {
  CARD,
  TABLE_CARD,
  isPatchAdmin,
  ToneBadge,
  type PatchPageProps,
} from "./shared";

type RowAction = "approve" | "deploy" | "defer" | "expedite" | "undefer";

/** The tabs, in order, with the sentence each one's tooltip says. */
const TABS: readonly {
  value: PatchTab;
  label: string;
  hint: string;
  adminOnly?: boolean;
}[] = [
  {
    value: "needed",
    label: "Needed",
    hint: "Every patch the fleet could need, known-exploited fixes first, with a Risk view toggle for CVSS/EPSS exposure.",
  },
  {
    value: "deployments",
    label: "Deployments",
    hint: "Approved patches rolling out ring by ring, and past deployments.",
  },
  {
    value: "catalogue",
    label: "Catalogue & intake",
    hint: "Accepted/rejected packages, cached winget library, signed bundle uploads, and transfer receipts.",
  },
  {
    value: "automation",
    label: "Automation & rules",
    hint: "Auto-approve rules, auto-download, restart policy, KEV feed, maintenance windows, download caps, and patch exceptions.",
  },
  {
    value: "operations",
    label: "Safety & software",
    hint: "Blackouts and holidays, emergency stops, failed installs waiting for a person, disk encryption, the self-service catalogue, Wake-on-LAN and auto-approval holds.",
  },
  {
    value: "reports",
    label: "Trend",
    hint: "Daily fleet compliance trend, plus CSV and PDF exports. Compliance and Report packs own the word Reports.",
  },
];

/**
 * Patches: one page, five tabs (Needed + Risk view, Deployments, Catalogue &
 * intake, Automation & rules, and Trend), each its own /patches/ address.
 * The section row does not repeat these five; this strip is the only one.
 * Package and deployment sign-off lives on the shared Requests page
 * (/requests?tab=patches); legacy /patches/* addresses redirect cleanly.
 */
export function Patches({ session, onUnauthenticated }: PatchPageProps) {
  const isAdmin = isPatchAdmin(session);
  const { tab: tabParam } = useParams();
  const navigate = useNavigate();
  const location = useLocation();
  const tabs = TABS.filter((t) => isAdmin || !t.adminOnly);
  const tab = tabs.some((t) => t.value === tabParam)
    ? (tabParam as PatchTab)
    : undefined;
  // The query string (the Needed filter, the device group the header counts)
  // goes with the reader from tab to tab.
  // `?deploy=` is a one-time hand-off to the Deployments form, not a filter:
  // it does not travel to the other tabs.
  const goTab = (t: PatchTab) => {
    const q = new URLSearchParams(location.search);
    q.delete("deploy");
    const search = q.toString();
    navigate({ pathname: `/patches/${t}`, search: search ? `?${search}` : "" });
  };
  const [params, setParams] = useSearchParams();
  const riskView = params.get("view") === "exposure";
  const setRiskView = (on: boolean) => {
    const q = new URLSearchParams(params);
    if (on) q.set("view", "exposure");
    else q.delete("view");
    setParams(q, { replace: true });
  };
  const filter = filterFromQuery(params);
  const setFilter = (f: Partial<UpdateFilter>) =>
    setParams(filterToQuery({ ...filter, ...f }), { replace: true });

  const data = useAsync(
    () => patchLiveApi.updates(filter.group),
    [filter.group],
    {
      refreshMs: 60_000,
      onUnauthenticated,
    },
  );
  // A row's Deploy hands its package to the Deployments tab in the address
  // (`?deploy=<package id>`): the tab change remounts the page (App.tsx keys
  // the route on its path), so page state would not survive it.
  const deployFor = params.get("deploy") || undefined;
  const [pending, setPending] = useState<
    { action: RowAction; row: PatchUpdate } | undefined
  >();
  const [deferDays, setDeferDays] = useState(7);
  const [editing, setEditing] = useState<PatchUpdate | undefined>();
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | undefined>();
  // A scan that asked no device: not a failure, not a success either.
  const [scanWarning, setScanWarning] = useState<string | undefined>();
  const [failure, setFailure] = useState<string | undefined>();

  // Which devices miss each package (the Devices cell's names), and the
  // deployments behind the tab count and the "Running now" card.
  const needed = useAsync(() => api.patchNeeded(), [], {
    refreshMs: 60_000,
    onUnauthenticated,
  });
  const deployments = useAsync(() => api.patchDeployments(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  const rows = useMemo(() => data.data?.updates ?? [], [data.data]);
  const counts = useMemo(() => statusCounts(rows), [rows]);
  // The design's search box: it narrows the rows already loaded (no new
  // request); the filters beside it keep their meaning and their address.
  const [query, setQuery] = useState("");
  const [vendors, setVendors] = useState<string[]>([]);
  const [sort, setSort] = useState<
    { key: PatchSortKey; dir: PatchSortDir } | undefined
  >();
  // Released is hidden below 1024 to fit; View brings it back.
  const [showReleased, setShowReleased] = useState(false);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [bulk, setBulk] = useState<"approve" | "defer" | undefined>();
  // The OS facet (patches.html): the OS each package's signed manifest
  // names. "" is every OS.
  const [osF, setOsF] = useState("");
  const shown = useMemo(
    () =>
      sortUpdates(
        searchUpdates(filterUpdates(rows, filter), query).filter(
          (r) =>
            (vendors.length === 0 || vendors.includes(r.vendor)) &&
            (!osF || r.os === osF),
        ),
        sort?.key,
        sort?.dir ?? "asc",
      ),
    [rows, filter, query, vendors, sort, osF],
  );
  const missingOn = useMemo(
    () => devicesByPackage(needed.data ?? undefined),
    [needed.data],
  );
  const importHintByPkg = useMemo(() => {
    const m = new Map<
      string,
      { importable?: string; import_reason?: string }
    >();
    for (const p of needed.data?.approved_packages ?? []) {
      m.set(p.package_id, {
        importable: p.importable,
        import_reason: p.import_reason,
      });
    }
    return m;
  }, [needed.data]);
  const requestImport = (row: PatchUpdate) => {
    setBusy(true);
    setFailure(undefined);
    const body = row.kb
      ? { kbs: [{ kb: row.kb, arch: "x64" }] }
      : { apps: [{ winget_id: row.package_id, version: row.version }] };
    patchLiveApi
      .createAcqRequest(body)
      .then((req) =>
        setNotice(
          `Acquisition request ${req.request_id} created for ${row.title}.`,
        ),
      )
      .catch((err) =>
        setFailure(
          err instanceof Error ? err.message : "Could not request import",
        ),
      )
      .finally(() => setBusy(false));
  };
  const can = { approve: isAdmin, deploy: isAdmin };
  const releases = useAsync(
    () =>
      v2Enabled()
        ? fleetReleases({ type: ["patch"] })
        : Promise.resolve({ releases: [], presets: [], rings: [] }),
    [],
    { onUnauthenticated },
  );

  const description = patchesDescription(data.data?.compliance.total ?? 0);
  const head = <PageHeader title="Patches" description={description} />;
  if (!tab) {
    // An unknown tab, or Automation for someone who may not change it.
    return (
      <Navigate
        to={{
          pathname: `/patches/${isPatchTab(tabParam) && tabParam !== "automation" ? tabParam : "needed"}`,
          search: location.search,
        }}
        replace
      />
    );
  }
  if (data.loading && !data.data) return <Loading />;
  if (data.error && !data.data) {
    // Patching switched off on the deployment is not a load failure to
    // retry: say what it is, once, instead of five identical error tabs.
    if (data.error === PATCH_NOT_CONFIGURED) {
      return (
        <>
          {head}
          <EmptyState>{PATCH_NOT_CONFIGURED}</EmptyState>
        </>
      );
    }
    return (
      <>
        {head}
        <LoadError message={data.error} onRetry={data.reload} />
      </>
    );
  }
  if (!data.data) return null;
  const c = data.data.compliance;
  const kpi = complianceKpi(c);

  const act = async (action: RowAction, row: PatchUpdate, reason: string) => {
    setBusy(true);
    setFailure(undefined);
    setNotice(undefined);
    try {
      switch (action) {
        case "approve": {
          const p = await api.patchPackageAction(
            row.package_id,
            "approve",
            reason,
          );
          setNotice(
            p.state === "approved"
              ? `${row.title} approved. Deploy it from its row.`
              : `Your approval of ${row.title} is recorded; it needs ${p.approvals_required} people at this severity.`,
          );
          break;
        }
        case "defer": {
          const until = new Date(
            Date.now() + deferDays * 86_400_000,
          ).toISOString();
          await patchLiveApi.defer(row.package_id, until, reason);
          setNotice(`${row.title} deferred for ${deferDays} days.`);
          break;
        }
        case "undefer":
          await patchLiveApi.clearDeferral(row.package_id, reason);
          setNotice(`${row.title} is no longer deferred.`);
          break;
        case "expedite": {
          const res = await patchLiveApi.expedite(row.package_id, reason);
          setNotice(
            res.approval_id
              ? "Expediting a known-exploited patch is a two-person call: the request is waiting on a second person under Requests > Change approvals. Approve it there to push it to every ring."
              : `${row.title} is going to every ring now. Machines install it at their next check-in.`,
          );
          break;
        }
        default:
          break;
      }
      setPending(undefined);
      data.reload();
    } catch (err) {
      setFailure(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(false);
    }
  };

  const start = (action: RowAction, row: PatchUpdate) => {
    if (action === "deploy") {
      const q = new URLSearchParams(location.search);
      q.set("deploy", row.package_id);
      navigate({
        pathname: "/patches/deployments",
        search: `?${q.toString()}`,
      });
      return;
    }
    setPending({ action, row });
  };

  const groups = data.data.groups;
  const classes = data.data.classifications;

  // A figure's "Needs attention" flag, kept on the line under it.
  const flag = (on: boolean | undefined) =>
    on ? (
      <span className="font-medium text-tone-warning-fg">
        {" "}
        · needs attention
      </span>
    ) : null;
  const noCatalogue = c.total === 0 || c.approved_packages === 0;
  // Devices with a fresh software inventory: the only ones a missing patch
  // or a pending restart is known for. With none, those figures are
  // unknown, not zero ("Never render invented numbers").
  const freshInventory = c.compliant + c.missing;
  const noInventory = freshInventory === 0;
  // "0 KEV" reads as all clear, so it is shown only when it is known: a
  // KEV list imported, patches approved and some inventory to check.
  const kevUnknown = !data.data.kev_import
    ? "No KEV list is imported yet, so there is nothing to check devices against; this is unknown, not zero."
    : noCatalogue
      ? "No patch is approved yet, so no device can be missing a known-exploited one; this is unknown, not zero."
      : noInventory
        ? "No device has sent a fresh software inventory, so nobody can say which known-exploited patches are missing; this is unknown, not zero."
        : undefined;
  // patches.html's band: fully patched (with the compliance figure it is),
  // devices missing updates, known exploited, then the page's own not
  // confirmed and restart pending.
  const stats: StatCell[] = [
    {
      key: "patched",
      icon: <CircleCheck aria-hidden="true" />,
      tileTone: "ok",
      valueLabel: noCatalogue ? "—" : `${c.compliant}/${c.total}`,
      label: filter.group ? `fully patched · ${filter.group}` : "fully patched",
      note: (
        <>
          {noCatalogue
            ? kpi.note
            : `${kpi.value} · against ${c.approved_packages} approved patch${c.approved_packages === 1 ? "" : "es"}`}
          {flag(complianceTone(c) === "critical")}
        </>
      ),
      hint: "Devices with every approved patch that applies to them, of the live fleet; the percentage under it is the patch compliance the Overview shows.",
    },
    {
      key: "missing",
      icon: <Package aria-hidden="true" />,
      tileTone: "warn",
      ...(noCatalogue || noInventory
        ? { valueLabel: "—" }
        : { value: c.missing }),
      label: "devices need updates",
      hint:
        !noCatalogue && noInventory
          ? "No device has sent a fresh software inventory, so which devices miss an approved patch is unknown, not zero."
          : "Live devices with a fresh inventory that are missing at least one approved patch.",
    },
    {
      key: "kev",
      icon: <OctagonAlert aria-hidden="true" />,
      tileTone: "danger",
      ...(kevUnknown ? { valueLabel: "—" } : { value: c.kev_outstanding }),
      label: "KEV still missing",
      note: (
        <>
          {data.data.kev_import
            ? `KEV list ${data.data.kev_import.catalog_version || ""} imported ${relativeTime(data.data.kev_import.imported_at)}`
            : "no KEV list imported yet"}
          {flag(!kevUnknown && c.kev_outstanding > 0)}
        </>
      ),
      hint:
        kevUnknown ??
        "Known exploited (CISA KEV): approved patches for a flaw exploited in the wild that some device still misses; they are ranked first.",
    },
    {
      key: "unknown",
      icon: <CircleHelp aria-hidden="true" />,
      tileTone: "slate",
      value: c.unknown,
      label: "not confirmed",
      note: (
        <>
          {`no inventory in ${Math.round(c.freshness_hours / 24)} days, or never reported`}
          {flag(c.unknown > 0)}
        </>
      ),
      hint: "Devices whose software inventory is too old, or missing, to say either way.",
    },
    {
      key: "restart",
      icon: <RotateCw aria-hidden="true" />,
      tileTone: "c2",
      ...(noInventory ? { valueLabel: "—" } : { value: c.reboot_pending }),
      label: "restart pending",
      note: noInventory
        ? "no device has reported an inventory yet"
        : c.reboot_pending === 1
          ? "device waiting to restart"
          : "devices waiting to restart",
      hint: noInventory
        ? "Restarts are reported with a device's software inventory, and no device has sent a fresh one, so this is unknown, not zero."
        : "Devices that installed an update and wait to restart to finish it.",
    },
  ];
  const running = (deployments.data?.deployments ?? []).filter(
    (d) => d.state === "active" || d.state === "paused",
  );
  const neededCount = counts.needed ?? 0;
  const tabCount = (t: PatchTab): number | undefined =>
    t === "needed"
      ? neededCount
      : t === "deployments" && deployments.data
        ? running.length
        : undefined;
  // The bulk bar: the row actions a whole selection can share.
  const pickedRows = shown.filter((r) => picked.has(r.package_id));
  const bulkTargets = (a: "approve" | "defer") =>
    pickedRows.filter((r) => rowActions(r, can).includes(a));
  const anyFilter =
    !!query ||
    vendors.length > 0 ||
    !!osF ||
    filter.status !== "needed" ||
    !!filter.severity ||
    !!filter.classification ||
    !!filter.group;
  const toggleSort = (key: PatchSortKey) =>
    setSort((cur) =>
      !cur || cur.key !== key
        ? { key, dir: key === "package" ? "asc" : "desc" }
        : cur.dir === (key === "package" ? "asc" : "desc")
          ? { key, dir: key === "package" ? "desc" : "asc" }
          : undefined,
    );
  // NEW-1: a filter that leaves no ticked patch the bulk action applies to
  // closes its confirmation rather than rendering it about nothing.
  if (bulk && bulkTargets(bulk).length === 0) {
    queueMicrotask(() => setBulk(undefined));
  }
  const runBulk = async (a: "approve" | "defer", reason: string) => {
    setBusy(true);
    setFailure(undefined);
    setNotice(undefined);
    const targets = bulkTargets(a);
    let done = 0;
    const failed: string[] = [];
    for (const r of targets) {
      try {
        if (a === "approve")
          await api.patchPackageAction(r.package_id, "approve", reason);
        else
          await patchLiveApi.defer(
            r.package_id,
            new Date(Date.now() + deferDays * 86_400_000).toISOString(),
            reason,
          );
        done++;
      } catch (err) {
        failed.push(
          `${r.title}: ${err instanceof Error ? err.message : "failed"}`,
        );
      }
    }
    setBusy(false);
    setBulk(undefined);
    setPicked(new Set());
    data.reload();
    if (done)
      setNotice(
        a === "approve"
          ? `Your approval of ${done} patch${done === 1 ? "" : "es"} is recorded; a patch that needs more people at its severity waits for them.`
          : `${done} patch${done === 1 ? "" : "es"} deferred for ${deferDays} days.`,
      );
    if (failed.length) setFailure(failed.join("; "));
  };

  return (
    <PageTabs
      value={tab}
      onValueChange={(v) => goTab(v as PatchTab)}
      className="flex min-w-0 flex-col gap-4"
    >
      {data.error ? (
        <LoadError message={data.error} onRetry={data.reload} stale />
      ) : null}
      <InstallHaltBar isAdmin={isAdmin} onUnauthenticated={onUnauthenticated} />
      <PageHeader
        title="Patches"
        description={description}
        actions={
          <>
            <span
              className="text-xs text-muted-foreground"
              title={absoluteTime(c.computed_at)}
            >
              Figures from {relativeTime(c.computed_at)}
            </span>
            <ScanNow
              canScan={can.deploy}
              onUnauthenticated={onUnauthenticated}
              onScanned={(message, ok, warning) => {
                setScanWarning(undefined);
                if (ok && warning) {
                  setFailure(undefined);
                  setNotice(undefined);
                  setScanWarning(message);
                } else if (ok) {
                  setFailure(undefined);
                  setNotice(message);
                } else {
                  setNotice(undefined);
                  setFailure(message);
                }
              }}
            />
            <Hint text="Reads the patch list and the compliance figures again.">
              <button
                type="button"
                className={buttonVariants({ intent: "refresh", size: "icon" })}
                aria-label="Refresh"
                onClick={data.reload}
              >
                <RefreshCw aria-hidden="true" />
              </button>
            </Hint>
            {tab === "needed" ? <RingsButton /> : null}
          </>
        }
        tabs={
          <PageTabsList aria-label="Patches">
            {tabs.map((t) => (
              <Tooltip key={t.value}>
                <TooltipTrigger asChild>
                  <PageTabsTrigger value={t.value} count={tabCount(t.value)}>
                    {t.label}
                  </PageTabsTrigger>
                </TooltipTrigger>
                <TooltipContent>{t.hint}</TooltipContent>
              </Tooltip>
            ))}
          </PageTabsList>
        }
      />
      {v2Enabled() &&
      releases.data?.releases.some((r) => r.type === "patch" && isActive(r)) ? (
        <div className="flex flex-col gap-2">
          {releases.data.releases
            .filter((r) => r.type === "patch" && isActive(r))
            .map((r) => (
              <ReleaseCard key={r.id} release={r} />
            ))}
        </div>
      ) : null}

      <div
        role="group"
        aria-label="Patch compliance"
        data-testid="patch-stat-band"
      >
        <StatBand cells={stats} />
      </div>

      {notice ? <Notice tone="success">{notice}</Notice> : null}
      {scanWarning ? <Notice tone="warning">{scanWarning}</Notice> : null}
      {failure ? <Notice>{failure}</Notice> : null}

      <PageTabsContent value="needed" className="flex min-w-0 flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search
              size={13}
              aria-hidden="true"
              className="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground"
            />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by package, KB or CVE…"
              aria-label="Search patches"
              className="h-[34px] w-[280px] max-w-full rounded-[8px] bg-card pl-8 text-[13px] md:text-[13px]"
            />
          </div>
          {/* A select like the three beside it, not a second segmented
              row: stacked under the tabs, a row starting "Needed" read as
              the tabs again. Same values, same counts. */}
          <Select
            value={filter.status === "" ? "__non_na__" : filter.status}
            onValueChange={(v) =>
              setFilter({ status: v === "__non_na__" ? "" : v })
            }
          >
            <Hint text="Which patches the list shows, by where each one stands in the fleet; the number is how many are in that state.">
              <SelectTrigger
                size="sm"
                className={facetClass(filter.status !== "all")}
                aria-label="Status"
              >
                <SelectValue />
              </SelectTrigger>
            </Hint>
            <SelectContent>
              {STATUSES.map((s) => (
                <SelectItem key={s} value={s}>
                  {`Status: ${statusLabel(s)} (${counts[s] ?? 0})`}
                </SelectItem>
              ))}
              <SelectItem value="all">Every status</SelectItem>
              {filter.status === "" ? (
                // Only reachable by a hand-written ?status= address.
                <SelectItem value="__non_na__">
                  Every status but not applicable
                </SelectItem>
              ) : null}
            </SelectContent>
          </Select>
          <Select
            value={filter.severity || "__all__"}
            onValueChange={(v) =>
              setFilter({ severity: v === "__all__" ? "" : v })
            }
          >
            <SelectTrigger
              size="sm"
              className={facetClass(filter.severity !== "")}
              aria-label="Severity"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__all__">Every severity</SelectItem>
              {SEVERITIES.map((s) => (
                <SelectItem key={s} value={s}>
                  {severityLabel(s)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select
            value={filter.classification || "__all__"}
            onValueChange={(v) =>
              setFilter({ classification: v === "__all__" ? "" : v })
            }
          >
            <SelectTrigger
              size="sm"
              className={facetClass(filter.classification !== "")}
              aria-label="Classification"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__all__">Every classification</SelectItem>
              {classes.map((k) => (
                <SelectItem key={k} value={k}>
                  {classificationLabel(k)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          {(data.data.oses ?? []).length > 0 ? (
            <Select
              value={osF || "__all__"}
              onValueChange={(v) => setOsF(v === "__all__" ? "" : v)}
            >
              <Hint text="Shows only patches for the chosen operating system, as each package's signed manifest names it.">
                <SelectTrigger
                  size="sm"
                  className={facetClass(osF !== "")}
                  aria-label="OS"
                >
                  <SelectValue />
                </SelectTrigger>
              </Hint>
              <SelectContent>
                <SelectItem value="__all__">Every OS</SelectItem>
                {(data.data.oses ?? []).map((o) => (
                  <SelectItem key={o} value={o}>
                    {osWord(o)} ({rows.filter((r) => r.os === o).length})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          ) : null}
          <Select
            value={filter.group || "__all__"}
            onValueChange={(v) =>
              setFilter({ group: v === "__all__" ? "" : v })
            }
          >
            <SelectTrigger
              size="sm"
              className={facetClass(filter.group !== "")}
              aria-label="Device group"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__all__">Every device group</SelectItem>
              {groups.map((g) => (
                <SelectItem key={g} value={g}>
                  {g}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <VendorFacet
            counts={vendorCounts(rows)}
            applied={vendors}
            onToggle={(v) =>
              setVendors((l) =>
                l.includes(v) ? l.filter((x) => x !== v) : [...l, v],
              )
            }
            onClear={() => setVendors([])}
          />
          {anyFilter ? (
            <button
              type="button"
              className="inline-flex h-[30px] cursor-pointer items-center gap-2 rounded-md border border-transparent bg-primary/10 px-2.5 text-[13px] font-medium text-link hover:bg-primary/15 [&_svg]:size-3.5"
              onClick={() => {
                setQuery("");
                setVendors([]);
                setOsF("");
                setFilter({
                  status: "needed",
                  severity: "",
                  classification: "",
                  group: "",
                });
              }}
            >
              Reset
              <X aria-hidden="true" />
            </button>
          ) : null}
          <Hint text="Switch between the Needed list and CVSS/EPSS risk exposure view.">
            <button
              type="button"
              aria-pressed={riskView}
              onClick={() => setRiskView(!riskView)}
              className={cn(
                buttonVariants({
                  intent: riskView ? "primary" : "neutral",
                  size: "sm",
                }),
              )}
            >
              Risk view
            </button>
          </Hint>
          <span className="ml-auto lg:hidden">
            <Hint text="Shows the Released column, which is hidden on narrow screens to fit.">
              <button
                type="button"
                aria-pressed={showReleased}
                onClick={() => setShowReleased((v) => !v)}
                className={cn(
                  buttonVariants({ intent: "neutral", size: "sm" }),
                  "aria-pressed:ring-2 aria-pressed:ring-ring/40",
                )}
              >
                <SlidersHorizontal aria-hidden="true" />
                View
              </button>
            </Hint>
          </span>
        </div>

        {riskView ? (
          <ExposurePanel
            rows={rows}
            isAdmin={isAdmin}
            onUnauthenticated={onUnauthenticated}
            onImported={data.reload}
          />
        ) : (
          <>
            {isAdmin && pickedRows.length > 0 ? (
              <div
                className="flex flex-wrap items-center gap-2 rounded-lg border border-primary/30 bg-primary/[0.06] px-3 py-2 text-[13px]"
                role="group"
                aria-label="Bulk actions"
              >
                <span className="font-medium text-foreground">
                  {pickedRows.length} selected
                </span>
                <Hint text="Approves every selected patch that waits for approval, with one reason for the audit log.">
                  <span className="inline-flex">
                    <Button
                      type="button"
                      size="sm"
                      intent="approve"
                      disabled={busy || bulkTargets("approve").length === 0}
                      onClick={() => setBulk("approve")}
                    >
                      Approve…
                    </Button>
                  </span>
                </Hint>
                <Hint text="Defers every selected patch that can be deferred, for the days you choose, with one reason for the audit log.">
                  <span className="inline-flex">
                    <Button
                      type="button"
                      size="sm"
                      intent="undo"
                      disabled={busy || bulkTargets("defer").length === 0}
                      onClick={() => setBulk("defer")}
                    >
                      Defer…
                    </Button>
                  </span>
                </Hint>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  onClick={() => setPicked(new Set())}
                >
                  Clear selection
                </Button>
              </div>
            ) : null}

            {bulk && bulkTargets(bulk).length > 0 ? (
              <ConfirmReason
                title={
                  bulk === "approve"
                    ? `Approve ${bulkTargets("approve").length} patch${bulkTargets("approve").length === 1 ? "" : "es"}?`
                    : `Defer ${bulkTargets("defer").length} patch${bulkTargets("defer").length === 1 ? "" : "es"}?`
                }
                body={
                  <>
                    {bulk === "approve" ? (
                      // Each patch's own rule (NEW-2): how many people its
                      // severity needs.
                      <ul className="m-0 mb-1 list-disc pl-5">
                        {bulkTargets(bulk).map((r) => (
                          <li key={r.package_id}>
                            {r.title}
                            {": "}
                            {r.approvals_required > 1
                              ? `needs ${r.approvals_required} people at this severity`
                              : "one approval publishes it"}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <>
                        {bulkTargets(bulk)
                          .map((r) => r.title)
                          .join(", ")}
                        {". "}
                      </>
                    )}
                    {bulk === "approve"
                      ? "Approval publishes each package for deployment. The reason goes to the audit log."
                      : actionBody(bulk, bulkTargets(bulk)[0]!)}
                    {bulk === "defer" ? (
                      <label className="mt-2 flex items-center gap-2">
                        Hold the patch for
                        <Select
                          value={String(deferDays)}
                          onValueChange={(v) => setDeferDays(Number(v))}
                        >
                          <SelectTrigger aria-label="How long to defer">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            {[1, 3, 7, 14, 30, 60, 90].map((d) => (
                              <SelectItem key={d} value={String(d)}>
                                {d} day{d === 1 ? "" : "s"}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </label>
                    ) : null}
                  </>
                }
                confirmLabel={bulk === "approve" ? "Approve" : "Defer"}
                busy={busy}
                onConfirm={(reason) => void runBulk(bulk, reason)}
                onCancel={() => setBulk(undefined)}
              />
            ) : null}

            {pending ? (
              <ConfirmReason
                title={`${actionLabel(pending.action)}: ${pending.row.title}`}
                body={
                  <>
                    {actionBody(pending.action, pending.row)}
                    {pending.action === "defer" ? (
                      <label className="mt-2 flex items-center gap-2">
                        Hold the patch for
                        <Select
                          value={String(deferDays)}
                          onValueChange={(v) => setDeferDays(Number(v))}
                        >
                          <SelectTrigger aria-label="How long to defer">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            {[1, 3, 7, 14, 30, 60, 90].map((d) => (
                              <SelectItem key={d} value={String(d)}>
                                {d} day{d === 1 ? "" : "s"}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </label>
                    ) : null}
                  </>
                }
                confirmLabel={actionLabel(pending.action)}
                busy={busy}
                onConfirm={(reason) =>
                  void act(pending.action, pending.row, reason)
                }
                onCancel={() => setPending(undefined)}
              />
            ) : null}

            {editing ? (
              <MetaEditor
                row={editing}
                onDone={(msg) => {
                  setEditing(undefined);
                  if (msg) {
                    setNotice(msg);
                    data.reload();
                  }
                }}
              />
            ) : null}

            {shown.length === 0 ? (
              <EmptyState>
                {rows.length === 0
                  ? "No patches in the catalogue yet. Upload a signed bundle, or let an acquisition host send one."
                  : filter.status === "needed" && !anyFilter
                    ? "Every device is up to date."
                    : filter.status === "needed"
                      ? "Nothing needed matches these filters."
                      : "No patch matches these filters."}
              </EmptyState>
            ) : (
              <div className={TABLE_CARD}>
                <table className="table-cards" data-cards="lines">
                  <thead>
                    <tr>
                      {isAdmin ? (
                        <th className="w-11">
                          <Checkbox
                            aria-label="Select every patch shown"
                            checked={
                              shown.length > 0 &&
                              shown.every((r) => picked.has(r.package_id))
                                ? true
                                : pickedRows.length > 0
                                  ? "indeterminate"
                                  : false
                            }
                            onCheckedChange={() =>
                              setPicked(
                                shown.every((r) => picked.has(r.package_id))
                                  ? new Set()
                                  : new Set(shown.map((r) => r.package_id)),
                              )
                            }
                          />
                        </th>
                      ) : null}
                      <SortTh
                        label="Package"
                        k="package"
                        sort={sort}
                        onSort={toggleSort}
                      />
                      <SortTh
                        label="Priority"
                        k="priority"
                        sort={sort}
                        onSort={toggleSort}
                      />
                      <SortTh
                        label="Severity"
                        k="severity"
                        sort={sort}
                        onSort={toggleSort}
                      />
                      <th className="max-[1439.98px]:hidden">CVEs</th>
                      <th>Devices</th>
                      <SortTh
                        label="Released"
                        k="released"
                        sort={sort}
                        onSort={toggleSort}
                        className={showReleased ? undefined : "max-lg:hidden"}
                      />
                      <th>Status</th>
                      <th>
                        <span className="sr-only">Actions</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {shown.map((r) => (
                      <tr
                        key={r.package_id}
                        data-kev={r.kev.length > 0 ? "true" : undefined}
                        className={
                          picked.has(r.package_id)
                            ? "bg-primary/[0.07]"
                            : undefined
                        }
                      >
                        {isAdmin ? (
                          <td
                            className={cn(
                              "w-11",
                              r.kev.length > 0 &&
                                "shadow-[inset_3px_0_0_var(--tone-danger-dot)]",
                            )}
                            data-label=""
                            // Its own short line on a phone card, not half of it.
                            data-wide
                          >
                            <Checkbox
                              aria-label={`Select ${r.title}`}
                              checked={picked.has(r.package_id)}
                              onCheckedChange={() =>
                                setPicked((cur) => {
                                  const next = new Set(cur);
                                  if (next.has(r.package_id))
                                    next.delete(r.package_id);
                                  else next.add(r.package_id);
                                  return next;
                                })
                              }
                            />
                          </td>
                        ) : null}
                        <td
                          data-label="Package"
                          data-card="title"
                          data-wide
                          // Known-exploited rows carry a 3 px red edge (patches.md §4.2).
                          className={cn(
                            r.kev.length > 0 &&
                              !isAdmin &&
                              "shadow-[inset_3px_0_0_var(--tone-danger-dot)]",
                          )}
                        >
                          <div className="flex items-center gap-3">
                            <IconTile
                              tone="slate"
                              size="sm"
                              className="bg-muted shadow-none"
                            >
                              <Package aria-hidden="true" />
                            </IconTile>
                            <div className="min-w-0">
                              <div
                                className="text-sm leading-[21px] font-semibold min-[900px]:max-w-[230px] min-[900px]:truncate"
                                title={r.title}
                              >
                                {r.title}
                              </div>
                              {/* KB, vendor, classification and version, visible
                              at every width as before. */}
                              <div className="font-mono text-xs leading-[18px] text-muted-foreground min-[900px]:max-w-[230px] min-[900px]:truncate">
                                {[
                                  r.kb,
                                  r.vendor,
                                  classificationLabel(r.classification),
                                  r.version,
                                ]
                                  .filter(Boolean)
                                  .join(" · ")}
                              </div>
                              {r.methods ? (
                                <div className="mt-0.5 text-xs leading-[18px] text-muted-foreground">
                                  Find: {r.methods.discovery} Deploy:{" "}
                                  {r.methods.deploy} Check: {r.methods.verify}{" "}
                                  Recovery: {r.methods.recovery || "none"}
                                  {r.methods.verify
                                    ? ""
                                    : " Check is empty, so a high-impact package cannot be approved."}
                                </div>
                              ) : null}
                              {/* Below 1440 there is no CVEs column: the IDs (up
                              to four) sit here instead, phone cards included. */}
                              {r.cves.length > 0 ? (
                                <div
                                  className="font-mono text-xs leading-[18px] text-muted-foreground min-[1440px]:hidden"
                                  data-slot="package-cves"
                                >
                                  {cveLine(r.cves)}
                                </div>
                              ) : null}
                            </div>
                          </div>
                        </td>
                        <td data-label="Priority" data-card="meta">
                          {r.priority !== undefined ? (
                            <span
                              className="font-mono text-[13px] font-semibold tabular-nums"
                              title={priorityWhy(r)}
                              aria-label={`Priority ${r.priority} of 100: ${priorityWhy(r)}`}
                            >
                              {r.priority}
                            </span>
                          ) : (
                            <span className="text-muted-foreground">—</span>
                          )}
                        </td>
                        <td data-label="Severity" data-card="chips">
                          <div className="flex flex-nowrap items-center gap-1.5">
                            {r.kev.length > 0 ? (
                              <ToneBadge
                                tone="critical"
                                variant="tint"
                                title={kevLine(r)}
                              >
                                <span aria-hidden="true">KEV</span>
                                <span className="sr-only">Known exploited</span>
                              </ToneBadge>
                            ) : null}
                            <ToneBadge
                              tone={severityTone(r.severity)}
                              variant="tint"
                            >
                              {severityLabel(r.severity || "unrated")}
                            </ToneBadge>
                          </div>
                        </td>
                        <td
                          data-label="CVEs"
                          data-card="hide"
                          className="max-[1439.98px]:hidden"
                        >
                          {r.cves.length > 0 ? (
                            <span
                              className="whitespace-nowrap"
                              title={r.cves.join(", ")}
                            >
                              <span className="font-mono text-xs text-foreground-secondary">
                                {r.cves[0]}
                              </span>
                              {r.cves.length > 1 ? (
                                <span className="text-xs text-muted-foreground">
                                  {" "}
                                  +{r.cves.length - 1} more
                                </span>
                              ) : null}
                            </span>
                          ) : (
                            <span className="text-muted-foreground">—</span>
                          )}
                        </td>
                        <td
                          data-label="Devices"
                          data-card="meta"
                          className="text-[13px] lg:min-w-[124px]"
                        >
                          {coverageLine(r)}
                          <DeviceNames list={missingOn.get(r.package_id)} />
                          {r.groups.length > 0 ? (
                            <div className="text-xs text-muted-foreground">
                              {r.groups.join(", ")}
                            </div>
                          ) : null}
                        </td>
                        <td
                          data-label="Released"
                          data-card="meta"
                          className={showReleased ? undefined : "max-lg:hidden"}
                        >
                          {r.release_date ? (
                            <>
                              <div className="text-[13px] whitespace-nowrap">
                                {new Date(r.release_date).toLocaleDateString(
                                  "en-GB",
                                  {
                                    day: "numeric",
                                    month: "short",
                                  },
                                )}
                              </div>
                              <div
                                className="text-xs text-muted-foreground"
                                title={absoluteTime(r.release_date)}
                              >
                                {relativeTime(r.release_date)}
                              </div>
                            </>
                          ) : (
                            <span className="text-muted-foreground">—</span>
                          )}
                        </td>
                        <td data-label="Status" data-card="badge">
                          <ToneBadge
                            tone={statusTone(r.status)}
                            title={r.deployment?.state_reason}
                          >
                            {statusLabel(r.status)}
                          </ToneBadge>
                          <div className="text-xs text-muted-foreground">
                            {statusDetail(r)}
                          </div>
                          {importHintByPkg.get(r.package_id)?.importable ===
                            "no" &&
                          importHintByPkg.get(r.package_id)?.import_reason ? (
                            <div
                              className="text-xs text-destructive"
                              title={
                                importHintByPkg.get(r.package_id)?.import_reason
                              }
                            >
                              Can&apos;t import:{" "}
                              {importHintByPkg.get(r.package_id)?.import_reason}
                            </div>
                          ) : null}
                        </td>
                        <td data-label="Actions" data-card="full" data-wide>
                          <RowActions
                            row={r}
                            actions={rowActions(r, can)}
                            isAdmin={isAdmin}
                            busy={busy}
                            onAct={(act) => start(act, r)}
                            onCves={() => setEditing(r)}
                            onRequestImport={() => requestImport(r)}
                          />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {shown.length > 0 ? (
              <p
                className="m-0 px-1 text-[13px] text-muted-foreground"
                aria-live="polite"
              >
                {isAdmin
                  ? `${pickedRows.length} of ${shown.length} selected · `
                  : ""}
                Showing {shown.length} of {rows.length} patch
                {rows.length === 1 ? "" : "es"}
              </p>
            ) : null}

            {/* patches.html: "Running now" under the table, beside "Rings and
            windows" (NEW-5). */}
            <div className="mt-3 grid min-w-0 items-start gap-4 xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
              {running.length > 0 ? (
                <RunningNow
                  deployments={running}
                  onOpen={() => goTab("deployments")}
                />
              ) : (
                <section className={CARD} aria-label="Running now">
                  <h3 className="m-0 text-[15px] font-semibold tracking-tight">
                    Running now
                  </h3>
                  <p className="mt-1 mb-0 text-[13px] text-foreground-secondary">
                    Nothing is deploying. Deploy a package above to start with
                    the pilot ring.
                  </p>
                </section>
              )}
              <RingsAndWindowsCard
                canEdit={isAdmin}
                onUnauthenticated={onUnauthenticated}
              />
            </div>
          </>
        )}
      </PageTabsContent>

      <PageTabsContent value="deployments" className="min-w-0">
        <DeploymentsPanel
          session={session}
          onUnauthenticated={onUnauthenticated}
          deployFor={deployFor}
          onDeployHandled={() => {
            const q = new URLSearchParams(params);
            q.delete("deploy");
            setParams(q, { replace: true });
          }}
          onChanged={data.reload}
        />
      </PageTabsContent>
      <PageTabsContent
        value="catalogue"
        className="flex min-w-0 flex-col gap-8"
      >
        <section id="catalogue" className="min-w-0">
          <CatalogPanel
            session={session}
            onUnauthenticated={onUnauthenticated}
          />
        </section>
        <section id="library" className="min-w-0">
          <LibraryPanel
            session={session}
            onUnauthenticated={onUnauthenticated}
          />
        </section>
        {isAdmin ? (
          <section id="imports" className="min-w-0">
            <ImportsPanel
              session={session}
              onUnauthenticated={onUnauthenticated}
            />
          </section>
        ) : null}
      </PageTabsContent>
      <PageTabsContent
        value="automation"
        className="flex min-w-0 flex-col gap-8"
      >
        {isAdmin ? (
          <section id="automation" className="min-w-0">
            <AutomationPanel onChanged={data.reload} />
          </section>
        ) : null}
        <section id="windows" className="min-w-0">
          <WindowsPanel
            session={session}
            onUnauthenticated={onUnauthenticated}
          />
        </section>
        <section id="exceptions" className="min-w-0">
          <ExceptionsPanel
            session={session}
            onUnauthenticated={onUnauthenticated}
          />
          <ControlsPanel
            isAdmin={isAdmin}
            updates={rows}
            onChanged={data.reload}
          />
        </section>
      </PageTabsContent>
      <PageTabsContent value="operations" className="min-w-0">
        <PatchOperations
          session={session}
          onUnauthenticated={onUnauthenticated}
        />
      </PageTabsContent>
      <PageTabsContent value="reports" className="min-w-0">
        <ReportsPanel session={session} onUnauthenticated={onUnauthenticated} />
      </PageTabsContent>
    </PageTabs>
  );
}

/** A filter select drawn as a data-table facet: dashed until it narrows the
 *  list, then a solid teal border on a teal tint (DESIGN-SYSTEM §5). */
/** Up to four CVE IDs and how many more, as the list always showed them. */
function cveLine(cves: readonly string[]): string {
  return (
    cves.slice(0, 4).join(", ") +
    (cves.length > 4 ? ` +${cves.length - 4}` : "")
  );
}

function facetClass(applied: boolean): string {
  return cn(
    "h-[34px] max-w-full cursor-pointer rounded-[8px] border bg-card px-2.5 text-[13px] font-medium text-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring",
    applied
      ? "border-primary/55 bg-primary/[0.06]"
      : "border-dashed border-input hover:bg-muted",
  );
}

/** The purpose colour of a row action (DESIGN-SYSTEM §4). */
function rowIntent(
  a: RowAction,
  r: PatchUpdate,
): "primary" | "approve" | "neutral" | "undo" | "danger" {
  switch (a) {
    case "approve":
      return "approve";
    case "deploy":
      // The main action on a known-exploited row (patches.md §4.2).
      return r.kev.length > 0 ? "primary" : "neutral";
    case "defer":
    case "undefer":
      return "undo";
    case "expedite":
      return "danger";
  }
}

function actionLabel(a: RowAction): string {
  switch (a) {
    case "approve":
      return "Approve";
    case "deploy":
      return "Deploy";
    case "defer":
      return "Defer";
    case "undefer":
      return "Stop deferring";
    case "expedite":
      return "Expedite now";
  }
}

function actionBody(a: RowAction, r: PatchUpdate): string {
  switch (a) {
    case "approve":
      return `Approval publishes the package for deployment${r.approvals_required > 1 ? `; it needs ${r.approvals_required} people at this severity` : ""}. The reason goes to the audit log.`;
    case "defer":
      return "Auto-approve rules leave it alone until then. It still counts against compliance on the devices that miss it. The reason goes to the audit log.";
    case "undefer":
      return "It goes back on the list as needed. The reason goes to the audit log.";
    case "expedite":
      return "Approves it if it still waits, then sends it through every ring now: no soak, no promotion window, no user deferral, maintenance windows ignored. It still halts if too many installs fail. When your workspace requires two people for this, a second person approves it first.";
    default:
      return "";
  }
}

/** The line under a row's status. */
function statusDetail(r: PatchUpdate): string {
  if (r.status === "deferred" && r.deferred_until) {
    return `until ${new Date(r.deferred_until).toLocaleDateString()}${r.defer_reason ? `: ${r.defer_reason}` : ""}`;
  }
  const d = r.deployment;
  if (d && (r.status === "deploying" || r.status === "failed")) {
    const ring = d.ring_name
      ? `${d.ring_name} ring`
      : `ring ${d.current_ring + 1}`;
    return d.promotion
      ? `${ring}: ${d.promotion.reason}`
      : `${ring} · ${d.state.replace(/_/g, " ")}`;
  }
  if (r.package_state === "quarantined" && r.approvals > 0) {
    return `${r.approvals} of ${r.approvals_required} approvals`;
  }
  if (r.controls > 0)
    return `${r.controls} compensating control${r.controls === 1 ? "" : "s"}`;
  return "";
}

/** Classification and CVE list of one patch: what ranks a KEV fix first. */
function MetaEditor({
  row,
  onDone,
}: {
  row: PatchUpdate;
  onDone: (message?: string) => void;
}) {
  const [cves, setCves] = useState(row.cves.join(", "));
  const [cls, setCls] = useState(row.classification);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  return (
    <form
      className={CARD}
      onSubmit={(e) => {
        e.preventDefault();
        setBusy(true);
        setError(undefined);
        patchLiveApi
          .setMeta(row.package_id, {
            classification: cls,
            cves: cves
              .split(/[\s,]+/)
              .map((c) => c.trim())
              .filter(Boolean),
          })
          .then(() => onDone(`${row.title}: classification and CVEs saved.`))
          .catch((err) =>
            setError(err instanceof Error ? err.message : "Could not save"),
          )
          .finally(() => setBusy(false));
      }}
    >
      <h3 className="m-0 mb-3 text-[15px] font-semibold tracking-tight">
        {row.title}
      </h3>
      {error ? <Notice>{error}</Notice> : null}
      <div className="field">
        <label htmlFor="meta-class">What kind of update this is</label>
        <Select value={cls} onValueChange={setCls}>
          <SelectTrigger id="meta-class" className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {CLASSIFICATIONS.map((c) => (
              <SelectItem key={c} value={c}>
                {classificationLabel(c)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <div className="field">
        <label htmlFor="meta-cves">
          CVEs it fixes (comma or space separated; ones in the title always
          count)
        </label>
        <Textarea
          id="meta-cves"
          className="mono"
          rows={2}
          value={cves}
          onChange={(e) => setCves(e.target.value)}
        />
      </div>
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={busy}>
          {busy ? "Saving…" : "Save"}
        </Button>
        <Button type="button" intent="neutral" onClick={() => onDone()}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

/** The Vendor facet (patches.html): the vendors in the loaded rows. */
function VendorFacet({
  counts,
  applied,
  onToggle,
  onClear,
}: {
  counts: Record<string, number>;
  applied: string[];
  onToggle: (v: string) => void;
  onClear: () => void;
}) {
  const on = applied.length > 0;
  return (
    <DropdownMenu>
      <Hint text="Shows only patches from the chosen vendors.">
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
            Vendor
            {on ? (
              <span className="ml-1 border-l border-border pl-2">
                <span className="rounded-[4px] bg-selection px-1.5 text-xs text-selection-foreground">
                  {applied.length > 2
                    ? `${applied.length} selected`
                    : applied.join(", ")}
                </span>
              </span>
            ) : null}
          </button>
        </DropdownMenuTrigger>
      </Hint>
      <DropdownMenuContent
        align="start"
        collisionPadding={8}
        className="min-w-52"
      >
        <DropdownMenuLabel>Vendor</DropdownMenuLabel>
        {Object.keys(counts).length === 0 ? (
          <DropdownMenuItem disabled>No vendors in the list</DropdownMenuItem>
        ) : null}
        {Object.entries(counts).map(([v, n]) => (
          <DropdownMenuCheckboxItem
            key={v}
            checked={applied.includes(v)}
            onSelect={(e) => e.preventDefault()}
            onCheckedChange={() => onToggle(v)}
          >
            <span className="flex-1">{v}</span>
            <span className="ml-3 text-xs text-muted-foreground tabular-nums">
              {n}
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

/** A sortable header (patches.html `th span.sort`), with aria-sort. */
function SortTh({
  label,
  k,
  sort,
  onSort,
  className,
}: {
  label: string;
  k: PatchSortKey;
  sort?: { key: PatchSortKey; dir: PatchSortDir };
  onSort: (k: PatchSortKey) => void;
  className?: string;
}) {
  const active = sort?.key === k;
  const Icon = !active ? ArrowUpDown : sort.dir === "asc" ? ArrowUp : ArrowDown;
  return (
    <th
      className={className}
      aria-sort={
        active ? (sort.dir === "asc" ? "ascending" : "descending") : "none"
      }
    >
      <button
        type="button"
        onClick={() => onSort(k)}
        className={cn(
          "-ml-1.5 inline-flex h-7 cursor-pointer items-center gap-1 rounded-md border-0 bg-transparent px-1.5 text-xs font-medium hover:bg-muted hover:text-foreground",
          active ? "text-foreground" : "text-muted-foreground",
        )}
      >
        {label}
        <Icon aria-hidden="true" className="size-3.5" />
      </button>
    </th>
  );
}

/** The devices missing a patch, by name, each a link to its Device 360. */
function DeviceNames({ list }: { list?: { id: string; hostname: string }[] }) {
  if (!list || list.length === 0) return null;
  return (
    <div className="text-xs whitespace-nowrap text-muted-foreground">
      {list.slice(0, 2).map((d, i) => (
        <span key={d.id}>
          {i > 0 ? ", " : ""}
          <Link
            to={`/devices/${encodeURIComponent(d.id)}?tab=patches`}
            className="font-medium text-link hover:underline"
          >
            {d.hostname}
          </Link>
        </span>
      ))}
      {list.length > 2 ? ` +${list.length - 2} more` : ""}
    </div>
  );
}

/**
 * "Running now" (patches.html): the deployments rolling out, with the ring
 * each is in and its install counts; the Deployments tab has their controls.
 */
function RunningNow({
  deployments,
  onOpen,
}: {
  deployments: {
    deployment_id: string;
    name: string;
    state: string;
    current_ring: number;
    rings: { name: string }[];
    counts: Record<string, number>;
    state_reason: string;
  }[];
  onOpen: () => void;
}) {
  return (
    <section className={CARD} aria-label="Running now">
      <div className="mb-2 flex flex-wrap items-end gap-3">
        <div className="min-w-0 flex-1">
          <h3 className="m-0 text-[15px] font-semibold tracking-tight">
            Running now
          </h3>
          <p className="mt-0.5 text-[13px] text-foreground-secondary">
            Deployments rolling out ring by ring; pause, promote or cancel them
            on Deployments.
          </p>
        </div>
        <button type="button" className="linklike text-[13px]" onClick={onOpen}>
          All deployments
        </button>
      </div>
      <ul className="m-0 list-none p-0">
        {deployments.map((d) => (
          <li
            key={d.deployment_id}
            className="flex flex-wrap items-center gap-3 border-t border-border py-2.5 first:border-t-0"
          >
            <div className="min-w-0 flex-1">
              <div className="truncate text-sm font-medium">{d.name}</div>
              <div className="truncate text-xs text-muted-foreground">
                {d.rings[d.current_ring]?.name ?? `ring ${d.current_ring + 1}`}{" "}
                ({d.current_ring + 1} of {d.rings.length})
                {countsSummary(d.counts) ? ` · ${countsSummary(d.counts)}` : ""}
              </div>
            </div>
            <ToneBadge
              tone={deploymentStateTone(d.state)}
              title={d.state_reason}
            >
              {deploymentStateLabel(d.state)}
            </ToneBadge>
          </li>
        ))}
      </ul>
    </section>
  );
}

/**
 * A row's actions as patches.html draws them: its main action as one
 * button, and the rest (Defer, Expedite now, Stop deferring, CVEs) behind
 * a ⋯ menu, so the row stays one line. Every action is still there.
 */
function RowActions({
  row,
  actions,
  isAdmin,
  busy,
  onAct,
  onCves,
  onRequestImport,
}: {
  row: PatchUpdate;
  actions: RowAction[];
  isAdmin: boolean;
  busy: boolean;
  onAct: (a: RowAction) => void;
  onCves: () => void;
  onRequestImport: () => void;
}) {
  const [primary, ...rest] = actions;
  const more: RowAction[] = [
    ...rest,
    ...(isAdmin && row.status === "deferred" ? (["undefer"] as const) : []),
  ];
  return (
    <div className="flex items-center justify-start gap-1.5 min-[900px]:justify-end">
      {primary ? (
        <Button
          type="button"
          size="sm"
          intent={rowIntent(primary, row)}
          disabled={busy}
          onClick={() => onAct(primary)}
          className="whitespace-nowrap"
        >
          {actionLabel(primary)}
        </Button>
      ) : null}
      {more.length > 0 || isAdmin ? (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              type="button"
              size="icon-sm"
              variant="ghost"
              aria-label={`More actions for ${row.title}`}
              disabled={busy}
            >
              <MoreHorizontal aria-hidden="true" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent
            align="end"
            collisionPadding={8}
            className="min-w-44"
          >
            {more.map((a) => (
              <DropdownMenuItem
                key={a}
                variant={a === "expedite" ? "destructive" : "default"}
                onSelect={() => onAct(a)}
              >
                {actionLabel(a)}
              </DropdownMenuItem>
            ))}
            {isAdmin ? (
              <>
                {more.length > 0 ? <DropdownMenuSeparator /> : null}
                <DropdownMenuItem
                  onSelect={onCves}
                  title="What kind of update this is and which CVEs it fixes"
                >
                  CVEs
                </DropdownMenuItem>
                <DropdownMenuItem
                  onSelect={onRequestImport}
                  title="Create an acquisition request for this package"
                >
                  Request import
                </DropdownMenuItem>
              </>
            ) : null}
          </DropdownMenuContent>
        </DropdownMenu>
      ) : null}
    </div>
  );
}
