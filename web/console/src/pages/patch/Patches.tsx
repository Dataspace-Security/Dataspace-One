import { useMemo, useState } from "react";
import {
  Navigate,
  useLocation,
  useNavigate,
  useParams,
  useSearchParams,
} from "react-router-dom";
import {
  CircleHelp,
  Package,
  PackageCheck,
  RefreshCw,
  X,
  RotateCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { ReactNode } from "react";
import { api } from "../../lib/api";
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
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { Button, buttonVariants } from "@/components/ui/button";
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
import { Hint } from "@/components/ui/hint";
import { IconTile, type IconTileTone } from "@/components/ui/icon-tile";
import { StatusChip } from "@/components/ui/status-chip";
import { cn } from "@/lib/utils";
import {
  PageTabs,
  PageTabsContent,
  PageTabsList,
  PageTabsTrigger,
} from "../pageTabs";
import { ApprovalsPanel } from "./Approve";
import { CatalogPanel } from "./Catalog";
import { DeploymentsPanel } from "./Deploy";
import { ControlsPanel } from "./Controls";
import { AutomationPanel } from "./Automation";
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
    hint: "Every patch the fleet could need, known-exploited fixes first, acted on in its row.",
  },
  {
    value: "deployments",
    label: "Deployments",
    hint: "Approved patches rolling out ring by ring, and past deployments.",
  },
  {
    value: "approvals",
    label: "Approvals",
    hint: "Packages and deployments waiting for sign-off, and the compensating controls that stand in for a patch.",
  },
  {
    value: "automation",
    label: "Automation",
    hint: "Auto-approve rules, how machines restart after an update, and the known-exploited list.",
    adminOnly: true,
  },
  {
    value: "catalogue",
    label: "Catalogue",
    hint: "Every package intake has accepted, rejected or revoked, with its signature check.",
  },
];

/**
 * Patches: one page, five tabs.
 *
 * The header is the fleet's patch compliance -- the same figure Home shows,
 * read from the same endpoint. Under it, tabs, each its own address:
 * Needed (one list of every patch the fleet could need, known-exploited
 * fixes first, filtered by status, severity, classification and device
 * group, each row acted on in place), Deployments (with ring promotion and
 * pull-back), Approvals (with the compensating-controls register),
 * Automation (owners and admins: auto-approve rules, the reboot policy, the
 * KEV feed) and the full Catalogue. The old sub-page addresses redirect to
 * their tab (App.tsx).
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
  const goTab = (t: PatchTab) =>
    navigate({ pathname: `/patches/${t}`, search: location.search });
  const [params, setParams] = useSearchParams();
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
  const [deployFor, setDeployFor] = useState<string | undefined>();
  const [pending, setPending] = useState<
    { action: RowAction; row: PatchUpdate } | undefined
  >();
  const [deferDays, setDeferDays] = useState(7);
  const [editing, setEditing] = useState<PatchUpdate | undefined>();
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | undefined>();
  const [failure, setFailure] = useState<string | undefined>();

  const rows = useMemo(() => data.data?.updates ?? [], [data.data]);
  const counts = useMemo(() => statusCounts(rows), [rows]);
  // The design's search box: it narrows the rows already loaded (no new
  // request); the filters beside it keep their meaning and their address.
  const [query, setQuery] = useState("");
  const shown = useMemo(
    () => searchUpdates(filterUpdates(rows, filter), query),
    [rows, filter, query],
  );
  const can = { approve: isAdmin, deploy: isAdmin };

  const head = (
    <PageHeader
      title="Patches"
      description="Which approved patches every device has, and what is left to do about the rest."
    />
  );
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
              ? "Expediting this patch needs a second person: the request is under Settings, Change approvals."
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
      setDeployFor(row.package_id);
      goTab("deployments");
      return;
    }
    setPending({ action, row });
  };

  const groups = data.data.groups;
  const classes = data.data.classifications;

  const stats: PatchStat[] = [
    {
      key: "compliance",
      label: filter.group
        ? `Patch compliance · ${filter.group}`
        : "Patch compliance",
      value: kpi.value,
      note: kpi.note,
      attention: complianceTone(c) === "critical",
      icon: <ShieldCheck aria-hidden="true" />,
      tone: "emerald",
    },
    {
      key: "patched",
      label: "Fully patched",
      value:
        c.total === 0 || c.approved_packages === 0
          ? "—"
          : `${c.compliant}/${c.total}`,
      note:
        c.approved_packages === 0
          ? "No approved patch yet"
          : `against ${c.approved_packages} approved patch${c.approved_packages === 1 ? "" : "es"}`,
      icon: <PackageCheck aria-hidden="true" />,
      tone: "indigo",
    },
    {
      key: "unknown",
      label: "Not confirmed",
      value: c.unknown,
      note: `no inventory in ${Math.round(c.freshness_hours / 24)} days, or never reported`,
      attention: c.unknown > 0,
      icon: <CircleHelp aria-hidden="true" />,
      tone: "sky",
    },
    {
      key: "kev",
      label: "Known exploited, still missing",
      value: c.kev_outstanding,
      note: data.data.kev_import
        ? `KEV list ${data.data.kev_import.catalog_version || ""} imported ${relativeTime(data.data.kev_import.imported_at)}`
        : "no KEV list imported yet",
      attention: c.kev_outstanding > 0,
      icon: <ShieldAlert aria-hidden="true" />,
      tone: "orange",
    },
    {
      key: "restart",
      label: "Restart pending",
      value: c.reboot_pending,
      note:
        c.reboot_pending === 1
          ? "device waiting to restart"
          : "devices waiting to restart",
      icon: <RotateCw aria-hidden="true" />,
      tone: "indigo",
    },
  ];

  return (
    <PageTabs
      value={tab}
      onValueChange={(v) => goTab(v as PatchTab)}
      className="flex min-w-0 flex-col gap-4"
    >
      {data.error ? (
        <LoadError message={data.error} onRetry={data.reload} stale />
      ) : null}
      <PageHeader
        title="Patches"
        description="Which approved patches every device has, and what is left to do about the rest."
        actions={
          <>
            <span
              className="text-xs text-muted-foreground"
              title={absoluteTime(c.computed_at)}
            >
              Figures from {relativeTime(c.computed_at)}
            </span>
            <Hint text="Reads the patch list and the compliance figures again.">
              <button
                type="button"
                className={buttonVariants({ intent: "refresh" })}
                onClick={data.reload}
              >
                <RefreshCw aria-hidden="true" />
                Refresh
              </button>
            </Hint>
          </>
        }
        tabs={
          <PageTabsList aria-label="Patches">
            {tabs.map((t) => (
              <Tooltip key={t.value}>
                <TooltipTrigger asChild>
                  <PageTabsTrigger value={t.value}>{t.label}</PageTabsTrigger>
                </TooltipTrigger>
                <TooltipContent>{t.hint}</TooltipContent>
              </Tooltip>
            ))}
          </PageTabsList>
        }
      />

      <PatchStatBand stats={stats} />

      {notice ? <Notice tone="success">{notice}</Notice> : null}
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
              className="h-[34px] w-[280px] max-w-full bg-card pl-8 text-[13px]"
            />
          </div>
          {/* A select like the three beside it, not a second segmented
              row: stacked under the tabs, a row starting "Needed" read as
              the tabs again. Same values, same counts. */}
          <Hint text="Which patches the list shows, by where each one stands in the fleet; the number is how many are in that state.">
            <select
              className={facetClass(filter.status !== "all")}
              aria-label="Status"
              value={filter.status}
              onChange={(e) => setFilter({ status: e.target.value })}
            >
              {STATUSES.map((s) => (
                <option key={s} value={s}>
                  {`Status: ${statusLabel(s)} (${counts[s] ?? 0})`}
                </option>
              ))}
              <option value="all">Every status</option>
              {filter.status === "" ? (
                // Only reachable by a hand-written ?status= address.
                <option value="">Every status but not applicable</option>
              ) : null}
            </select>
          </Hint>
          <select
            className={facetClass(filter.severity !== "")}
            aria-label="Severity"
            value={filter.severity}
            onChange={(e) => setFilter({ severity: e.target.value })}
          >
            <option value="">Every severity</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {severityLabel(s)}
              </option>
            ))}
          </select>
          <select
            className={facetClass(filter.classification !== "")}
            aria-label="Classification"
            value={filter.classification}
            onChange={(e) => setFilter({ classification: e.target.value })}
          >
            <option value="">Every classification</option>
            {classes.map((k) => (
              <option key={k} value={k}>
                {classificationLabel(k)}
              </option>
            ))}
          </select>
          <select
            className={facetClass(filter.group !== "")}
            aria-label="Device group"
            value={filter.group}
            onChange={(e) => setFilter({ group: e.target.value })}
          >
            <option value="">Every device group</option>
            {groups.map((g) => (
              <option key={g} value={g}>
                {g}
              </option>
            ))}
          </select>
          {query ||
          filter.status !== "needed" ||
          filter.severity ||
          filter.classification ||
          filter.group ? (
            <button
              type="button"
              className="inline-flex h-[30px] cursor-pointer items-center gap-2 rounded-lg border border-transparent bg-primary/10 px-2.5 text-[13px] font-medium text-link hover:bg-primary/15 [&_svg]:size-3.5"
              onClick={() => {
                setQuery("");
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
        </div>

        {pending ? (
          <ConfirmReason
            title={`${actionLabel(pending.action)}: ${pending.row.title}`}
            body={
              <>
                {actionBody(pending.action, pending.row)}
                {pending.action === "defer" ? (
                  <label style={{ display: "block", marginTop: 6 }}>
                    For{" "}
                    <select
                      className="select"
                      aria-label="Defer for"
                      value={deferDays}
                      onChange={(e) => setDeferDays(Number(e.target.value))}
                    >
                      {[1, 3, 7, 14, 30, 60, 90].map((d) => (
                        <option key={d} value={d}>
                          {d} day{d === 1 ? "" : "s"}
                        </option>
                      ))}
                    </select>
                  </label>
                ) : null}
              </>
            }
            confirmLabel={actionLabel(pending.action)}
            busy={busy}
            onConfirm={(reason) => void act(pending.action, pending.row, reason)}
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
              : filter.status === "needed"
                ? "Nothing needed matches these filters."
                : "No patch matches these filters."}
          </EmptyState>
        ) : (
          <div className={TABLE_CARD}>
            <table className="table-cards">
              <thead>
                <tr>
                  <th>Package</th>
                  <th>Severity</th>
                  <th className="max-[1439.98px]:hidden">CVEs</th>
                  <th>Devices</th>
                  <th className="max-lg:hidden">Released</th>
                  <th>Status</th>
                  <th>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => (
                  <tr key={r.package_id} data-kev={r.kev.length > 0 ? "true" : undefined}>
                    <td
                      data-label="Package"
                      // Known-exploited rows carry a 3 px red edge (patches.md §4.2).
                      className={cn(
                        r.kev.length > 0 &&
                          "shadow-[inset_3px_0_0_var(--tone-danger-dot)]",
                      )}
                    >
                      <div className="flex items-center gap-2.5">
                        <IconTile tone="sky" size="sm">
                          <Package aria-hidden="true" />
                        </IconTile>
                        <div className="min-w-0">
                          <div className="text-sm leading-[21px] font-semibold 2xl:whitespace-nowrap">
                            {r.title}
                          </div>
                          {/* KB, vendor, classification and version, visible
                              at every width as before. */}
                          <div className="text-xs leading-[18px] text-muted-foreground">
                            {[
                              r.kb,
                              r.vendor,
                              classificationLabel(r.classification),
                              r.version,
                            ]
                              .filter(Boolean)
                              .join(" · ")}
                          </div>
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
                    <td data-label="Severity">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {r.kev.length > 0 ? (
                          <ToneBadge tone="critical" variant="tint" title={kevLine(r)}>
                            Known exploited
                          </ToneBadge>
                        ) : null}
                        <ToneBadge tone={severityTone(r.severity)} variant="tint">
                          {severityLabel(r.severity || "unrated")}
                        </ToneBadge>
                      </div>
                    </td>
                    <td data-label="CVEs" className="max-[1439.98px]:hidden">
                      {r.cves.length > 0 ? (
                        <span
                          className="font-mono text-xs"
                          title={r.cves.join(", ")}
                        >
                          {cveLine(r.cves)}
                        </span>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </td>
                    <td data-label="Devices" className="text-[13px] lg:min-w-[120px]">
                      {coverageLine(r)}
                      {r.groups.length > 0 ? (
                        <div className="text-xs text-muted-foreground">
                          {r.groups.join(", ")}
                        </div>
                      ) : null}
                    </td>
                    <td data-label="Released" className="max-lg:hidden">
                      {r.release_date ? (
                        <>
                          <div className="text-[13px] whitespace-nowrap">
                            {new Date(r.release_date).toLocaleDateString("en-GB", {
                              day: "numeric",
                              month: "short",
                            })}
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
                    <td data-label="Status">
                      <ToneBadge
                        tone={statusTone(r.status)}
                        title={r.deployment?.state_reason}
                      >
                        {statusLabel(r.status)}
                      </ToneBadge>
                      <div className="text-xs text-muted-foreground">
                        {statusDetail(r)}
                      </div>
                    </td>
                    <td data-label="Actions" data-wide>
                      <div className="flex flex-wrap justify-start gap-1.5 min-[900px]:justify-end 2xl:flex-nowrap">
                        {rowActions(r, can).map((a) => (
                          <Button
                            key={a}
                            type="button"
                            size="sm"
                            intent={rowIntent(a, r)}
                            disabled={busy}
                            onClick={() => start(a, r)}
                          >
                            {actionLabel(a)}
                          </Button>
                        ))}
                        {isAdmin ? (
                          <Button
                            type="button"
                            size="sm"
                            intent="neutral"
                            onClick={() => setEditing(r)}
                            title="What kind of update this is and which CVEs it fixes"
                          >
                            CVEs
                          </Button>
                        ) : null}
                        {isAdmin && r.status === "deferred" ? (
                          <Button
                            type="button"
                            size="sm"
                            intent="undo"
                            disabled={busy}
                            onClick={() => start("undefer", r)}
                          >
                            {actionLabel("undefer")}
                          </Button>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </PageTabsContent>

      <PageTabsContent value="deployments" className="min-w-0">
        <DeploymentsPanel
          session={session}
          onUnauthenticated={onUnauthenticated}
          deployFor={deployFor}
          onChanged={data.reload}
        />
      </PageTabsContent>
      <PageTabsContent value="approvals" className="min-w-0">
        <ApprovalsPanel
          session={session}
          onUnauthenticated={onUnauthenticated}
          onChanged={data.reload}
        />
        <ControlsPanel
          isAdmin={isAdmin}
          updates={rows}
          onChanged={data.reload}
        />
      </PageTabsContent>
      {isAdmin ? (
        <PageTabsContent value="automation" className="min-w-0">
          <AutomationPanel onChanged={data.reload} />
        </PageTabsContent>
      ) : null}
      <PageTabsContent value="catalogue" className="min-w-0">
        <CatalogPanel
          session={session}
          onUnauthenticated={onUnauthenticated}
        />
      </PageTabsContent>
    </PageTabs>
  );
}

/** A filter select drawn as a data-table facet: dashed until it narrows the
 *  list, then a solid teal border on a teal tint (DESIGN-SYSTEM §5). */
/** Up to four CVE IDs and how many more, as the list always showed them. */
function cveLine(cves: readonly string[]): string {
  return (
    cves.slice(0, 4).join(", ") + (cves.length > 4 ? ` +${cves.length - 4}` : "")
  );
}

function facetClass(applied: boolean): string {
  return cn(
    "h-[34px] max-w-full cursor-pointer rounded-lg border bg-card px-2.5 text-[13px] font-medium text-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring",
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

interface PatchStat {
  key: string;
  label: string;
  value: ReactNode;
  note?: string;
  attention?: boolean;
  icon: ReactNode;
  tone: IconTileTone;
}

/**
 * The header's stat band (DESIGN-SYSTEM §8.1): one card, hairline-divided
 * cells, a 36 px icon tile, the 22 px figure and its label, plus the line
 * each figure always carried under it and its "Needs attention" flag. Five
 * cells on one row from 1024 px, two per row below.
 */
function PatchStatBand({ stats }: { stats: PatchStat[] }) {
  return (
    <div
      role="group"
      aria-label="Patch compliance"
      data-testid="patch-stat-band"
      className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-border bg-border shadow-sm lg:grid-cols-5"
    >
      {stats.map((st, i) => (
        <div
          key={st.key}
          data-slot="stat-cell"
          data-attention={st.attention ? "true" : undefined}
          className={cn(
            "flex min-w-0 items-start gap-3 bg-card px-4 py-[18px]",
            i === stats.length - 1 && stats.length % 2 === 1 && "col-span-2 lg:col-span-1",
          )}
        >
          <IconTile tone={st.tone}>{st.icon}</IconTile>
          <div className="min-w-0">
            <div className="text-[22px] leading-tight font-semibold tracking-tight text-foreground tabular-nums">
              {st.value}
            </div>
            <div className="text-[12.5px] text-foreground-secondary">
              {st.label}
            </div>
            {st.note ? (
              <div className="mt-0.5 text-xs text-muted-foreground">
                {st.note}
              </div>
            ) : null}
            {st.attention ? (
              <StatusChip
                tone="warning"
                // Wraps inside its cell rather than running past it in the
                // phone's two-column band.
                className="mt-1.5 h-auto min-h-6 max-w-full py-1 leading-tight whitespace-normal"
                title="Something behind this number wants someone to look at it."
              >
                Needs attention
              </StatusChip>
            ) : null}
          </div>
        </div>
      ))}
    </div>
  );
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
        <label htmlFor="meta-class">Classification</label>
        <select
          id="meta-class"
          className="select"
          value={cls}
          onChange={(e) => setCls(e.target.value)}
        >
          {CLASSIFICATIONS.map((c) => (
            <option key={c} value={c}>
              {classificationLabel(c)}
            </option>
          ))}
        </select>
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
