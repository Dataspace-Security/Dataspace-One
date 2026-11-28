import { Fragment, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  CalendarDays,
  Download,
  FileDiff,
  Fingerprint,
  FolderPlus,
  FolderSearch,
  FileSearch,
  FileSymlink,
  HardDrive,
  PlusCircle,
  Search,
  TriangleAlert,
  X,
} from "lucide-react";
import { motion } from "motion/react";
import type { SessionInfo } from "../lib/api";
import {
  fimDaySentence,
  fimOptions,
  fullySuppressed,
  itOpsApi,
  suppressedLabel,
  type FimDay,
  type FimGroup,
} from "../lib/itOps";
import {
  changeBadge,
  dayRows,
  fimCsv,
  whenWords,
  type FimFilter,
} from "../lib/fimTable";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { StatusChip } from "@/components/ui/status-chip";
import { useMediaQuery } from "@/lib/useMediaQuery";
import { cn } from "@/lib/utils";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { absoluteTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { LoadError, Segmented } from "../components/ui";
import { EmptyState } from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { buttonVariants } from "@/components/ui/button";
import { InfoTooltip } from "../components/InfoTooltip";

/**
 * File integrity: a quiet, daily view of changes to the system files every
 * device watches -- hosts, sudoers, cron, services, start-up items -- once
 * the owner switches it on.
 *
 * One line per file per day, however many times it changed, and changes made
 * by a package manager's run or by the agent's own update are counted but
 * folded away. A day with nothing to look at says so.
 *
 * What is deliberately not here: per-group paths with op pills, a scan mode,
 * per-path switches, and the hash / process columns of a change. The server
 * carries one global extra-paths list and a grouped summary only; the mockup
 *'s richer cards would be inventing data, so the page shows the watched
 * paths the way the capability stores them and says where they are edited.
 */

export function Fim({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [days, setDays] = useState<"7" | "30">("7");
  const res = useAsync(() => itOpsApi.fimSummary(Number(days)), [days], {
    refreshMs: 300_000,
    onUnauthenticated,
  });
  // The watched paths come from the FIM capability's options, edited on
  // Security controls -- the same source Settings shows, so the two never
  // disagree.
  const caps = useAsync(() => itOpsApi.capabilities(), [], {
    onUnauthenticated,
  });

  const stagger = useStaggerContainer();
  // The Recent changes toolbar (fim.html): search, Change type, Device, and
  // whether update-only changes are shown.
  const [filter, setFilter] = useState<FimFilter>({ q: "", kinds: [], devices: [] });
  const [withUpdates, setWithUpdates] = useState(false);
  const exportCsv = () => {
    const d = res.data;
    if (!d || d.forbidden) return;
    const blob = new Blob([fimCsv(d.days, filter, withUpdates)], {
      type: "text/csv;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `file-integrity-${days}d.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 0);
  };
  const canExport = !!res.data && !res.data.forbidden && res.data.days.length > 0;

  const header = (
    <PageHeader
      title="File integrity"
      description="Watches chosen folders and files for changes. Only each change's path, kind, count and times are sent; file contents stay on the device."
      actions={
        <>
          <Segmented
            value={days}
            onChange={setDays}
            options={[
              { value: "7", label: "7 days" },
              { value: "30", label: "30 days" },
            ]}
            label="Period"
          />
          <InfoTooltip text="Downloads the changes listed below as a CSV file, with the filters applied; the download is made in your browser.">
            <span className="inline-flex">
              <Button intent="export" onClick={exportCsv} disabled={!canExport}>
                <Download aria-hidden="true" />
                Export
              </Button>
            </span>
          </InfoTooltip>
          {/* fim.html's primary action. The watched paths are edited on
              Security controls, so this goes there (owners only). */}
          {session.role === "owner" ? (
            <InfoTooltip text="Opens Security controls, where the owner edits the watched paths.">
              <Link
                to="/settings/security"
                className={buttonVariants({ variant: "default" })}
              >
                <FolderPlus aria-hidden="true" />
                Add watched path
              </Link>
            </InfoTooltip>
          ) : (
            <InfoTooltip text="Only the owner can add watched paths, on Settings, Security controls.">
              <span className="inline-flex" tabIndex={0}>
                <span
                  aria-disabled="true"
                  className={buttonVariants({ variant: "default", className: "pointer-events-none opacity-50" })}
                >
                  <FolderPlus aria-hidden="true" />
                  Add watched path
                </span>
              </span>
            </InfoTooltip>
          )}
        </>
      }
    />
  );

  const loading = res.loading && !res.data;

  // Stats: every number below the band is computed from the same summary
  // payload, so the band and the day blocks read the same.
  const totals = useMemo(() => {
    const d = res.data;
    if (!d || d.forbidden) return undefined;
    const changes = d.days.reduce((n, day) => n + day.changes, 0);
    const suppressed = d.days.reduce((n, day) => n + day.suppressed, 0);
    const fileSet = new Set<string>();
    const deviceSet = new Set<string>();
    for (const day of d.days)
      for (const g of day.groups) {
        fileSet.add(`${g.device_id}\u0000${g.path}`);
        if (g.count > g.suppressed_count) deviceSet.add(g.device_id);
      }
    return { changes, suppressed, files: fileSet.size, devices: deviceSet.size };
  }, [res.data]);

  const extraPathCount = fimOptions(
    caps.data?.capabilities.find((c) => c.name === "fim")?.options ?? {},
  ).extra_paths.length;
  const cells = useMemo<StatCell[]>(() => {
    const t = totals;
    return [
      {
        key: "watched",
        icon: <FolderSearch aria-hidden="true" />,
        tileTone: "c1",
        value: extraPathCount,
        label: "watched paths",
        note: "plus the built-in system files",
        hint: "Paths the owner added on Security controls; hosts, sudoers, cron and services are always watched as well.",
      },
      {
        key: "changes",
        icon: <FileDiff aria-hidden="true" />,
        tileTone: "c2",
        value: t?.changes ?? 0,
        label: `changes in ${days} days`,
        hint: "Every change to a watched file, updates included.",
      },
      {
        key: "files",
        icon: <FileSymlink aria-hidden="true" />,
        tileTone: "slate",
        value: t?.files ?? 0,
        label: "files changed",
        hint: "Distinct watched files with at least one change this period.",
      },
      {
        key: "devices",
        icon: <TriangleAlert aria-hidden="true" />,
        tileTone: "warn",
        value: t?.devices ?? 0,
        label: "devices affected",
        hint: "Devices with a change that is not a package or agent update.",
      },
      {
        key: "hidden",
        icon: <Fingerprint aria-hidden="true" />,
        tileTone: "high",
        value: t?.suppressed ?? 0,
        label: "hidden update changes",
        hint: "Changes made by package or agent updates, counted but folded away.",
      },
    ];
  }, [totals, days, extraPathCount]);

  if (loading)
    return (
      <div className="flex flex-col gap-4">
        <BlockSkeleton label="File integrity" rows={6} />
      </div>
    );

  const d = res.data;
  if (res.error && !res.data)
    return (
      <>
        {header}
        <ErrorBlock message={res.error} onRetry={res.reload} />
      </>
    );

  if (d?.forbidden)
    return (
      <>
        {header}
        <div className="rounded-lg border border-border bg-card shadow-sm">
          <EmptyState
            title="You need the fim.view permission to see this."
            hint="Ask an owner or admin to add it under Roles; nothing else changes."
          />
        </div>
      </>
    );

  if (d && !d.capability_enabled)
    return (
      <div className="flex flex-col gap-5">
        {header}
        {/* The band keeps its place with dashes: nothing is watched. */}
        <StatBand
          cells={cells.map((c) => ({
            ...c,
            value: undefined,
            valueLabel: "—",
            hint: "File integrity is off, so nothing is being watched.",
          }))}
        />
        <div className="rounded-xl border border-border bg-card shadow-sm">
          <EmptyState
            title="File integrity is turned off in Security controls."
            hint={
              session.role === "owner" ? (
                <>
                  Switch it on under{" "}
                  <Link to="/settings/security">Security controls</Link> and
                  the devices start watching after their next check-in.
                </>
              ) : (
                "The owner can switch it on under Settings, Security controls."
              )
            }
          />
        </div>
      </div>
    );

  const extraPaths = fimOptions(
    caps.data?.capabilities.find((c) => c.name === "fim")?.options ?? {},
  ).extra_paths;

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>{header}</motion.div>

      <motion.div variants={StaggerChildVariants}>
        <StatBand cells={cells} loading={loading} />
      </motion.div>

      {/* The watched paths: the global list exactly as the capability stores
          it -- no per-group cards or switches, which the server does not
          carry yet. Editing goes to Security controls, as it always has. */}
      <motion.div variants={StaggerChildVariants} className="min-w-0">
        <section
          className="overflow-hidden rounded-lg border border-border bg-card shadow-sm"
          aria-label="Watched paths"
        >
          <div className="px-5 pb-3 pt-4">
            <h2 className="m-0 text-[15px] font-semibold text-foreground">
              Watched paths
            </h2>
            <p className="mt-1 text-[12.5px] text-foreground-secondary">
              Added by the owner on Security controls; the built-in system
              files (hosts, sudoers, cron, services) are always watched.
              Editing the list{" "}
              <Link
                to="/settings/security"
                className="text-link hover:underline"
              >
                goes there
              </Link>
              .
            </p>
          </div>
          <div className="flex items-center gap-2 border-y border-border bg-head px-5 py-2.5 text-[13px]">
            <HardDrive
              size={15}
              aria-hidden="true"
              className="text-link"
            />
            <span className="font-semibold text-foreground">All devices</span>
            <span className="text-foreground-secondary">
              the built-in system files, plus the paths below
            </span>
          </div>
          {caps.error ? (
            <div className="px-5 py-3 text-[13px] text-foreground-secondary">
              Couldn't load the watched-path list: {caps.error}
            </div>
          ) : extraPaths.length === 0 ? (
            <div className="px-5 py-3 text-[13px] text-foreground-secondary">
              No extra paths yet. The built-in list is watched on every
              device.
            </div>
          ) : (
            <ul className="m-0 list-none divide-y divide-border/60 p-0">
              {extraPaths.map((p) => (
                <li
                  key={p}
                  className="flex min-h-[39px] items-center gap-3 px-5 py-2"
                >
                  <FileSearch
                    size={14}
                    aria-hidden="true"
                    className="shrink-0 text-muted-foreground"
                  />
                  <span
                    className="mono min-w-0 flex-1 truncate text-[13px]"
                    title={p}
                  >
                    {p}
                  </span>
                  <span className="shrink-0 text-[12.5px] text-foreground-secondary">
                    All devices
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </motion.div>

      <motion.div
        variants={StaggerChildVariants}
        className="min-w-0"
        aria-label="Recent changes"
      >
        <div className="mb-3 flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h2 className="m-0 text-[15px] font-semibold text-foreground">
            Recent changes
          </h2>
          <span className="text-[12.5px] text-foreground-secondary">
            {totals?.changes ?? 0} in the last {days} days · newest first
          </span>
        </div>
        {/* A failed refresh keeps the last good load on screen below, says
            so, and offers Try again (the pre-revamp LoadError, stale). */}
        {res.error ? (
          <div className="mb-3">
            <LoadError message={res.error} onRetry={res.reload} stale />
          </div>
        ) : null}
        {d && d.days.length === 0 ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <EmptyState title="No watched file has changed in this period." />
          </div>
        ) : (d?.days ?? []).length > 0 ? (
          <ChangeTable
            days={d?.days ?? []}
            filter={filter}
            onFilter={setFilter}
            withUpdates={withUpdates}
            onWithUpdates={setWithUpdates}
          />
        ) : null}
      </motion.div>
    </motion.div>
  );
}

/** A failed load with nothing to show: the page's card stands in for it,
 *  with the server's own message as the hint. */
function ErrorBlock({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div className="rounded-lg border border-border bg-card shadow-sm">
      <ErrorState what="file integrity" onRetry={onRetry} hint={message} />
    </div>
  );
}

/**
 * Recent changes as fim.html draws it: one continuous table (When · Device
 * · Path · Change · Count), each day opened by a sub-header row with its
 * sentence, so columns line up across days. A toolbar filters by path,
 * device or kind; update-only changes stay folded behind one switch. Below
 * 768 every row is a card.
 */
function ChangeTable({
  days,
  filter,
  onFilter,
  withUpdates,
  onWithUpdates,
}: {
  days: FimDay[];
  filter: FimFilter;
  onFilter: (f: FimFilter) => void;
  withUpdates: boolean;
  onWithUpdates: (v: boolean) => void;
}) {
  const phone = useMediaQuery("(max-width: 767.98px)");
  const all = days.flatMap((d) => d.groups);
  const hiddenCount = all.filter(fullySuppressed).length;
  const kindCounts: Record<string, number> = {};
  const deviceCounts: Record<string, number> = {};
  const deviceNames: Record<string, string> = {};
  for (const g of all) {
    kindCounts[g.kind] = (kindCounts[g.kind] ?? 0) + 1;
    deviceCounts[g.device_id] = (deviceCounts[g.device_id] ?? 0) + 1;
    deviceNames[g.device_id] = g.hostname || g.device_id.slice(0, 12);
  }
  const kindNames = Object.fromEntries(
    Object.keys(kindCounts).map((k) => [k, changeBadge(k).label]),
  );
  const any = !!filter.q || filter.kinds.length > 0 || filter.devices.length > 0;
  const shownDays = days
    .map((day) => ({ day, rows: dayRows(day, filter, withUpdates) }))
    .filter((x) => x.rows.length > 0 || !any);
  const toggle = (list: string[], v: string) =>
    list.includes(v) ? list.filter((x) => x !== v) : [...list, v];
  const th = "h-[42px] border-b border-border bg-head px-3 text-left text-xs font-medium whitespace-nowrap text-muted-foreground";
  const td = "h-[52px] border-b border-border/60 px-3 py-2 align-middle text-[13px]";
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-[300px]">
          <Search
            size={13}
            aria-hidden="true"
            className="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground"
          />
          <Input
            value={filter.q}
            onChange={(e) => onFilter({ ...filter, q: e.target.value })}
            placeholder="Filter by path or device…"
            aria-label="Filter changes by path or device"
            className="h-[34px] rounded-[8px] bg-card pl-8 text-[13px] md:text-[13px]"
          />
        </div>
        <FimFacet
          label="Change type"
          hint="Shows only files created, modified or deleted."
          counts={kindCounts}
          labels={kindNames}
          applied={filter.kinds}
          onToggle={(v) => onFilter({ ...filter, kinds: toggle(filter.kinds, v) })}
          onClear={() => onFilter({ ...filter, kinds: [] })}
        />
        <FimFacet
          label="Device"
          hint="Shows only changes on the chosen devices."
          counts={deviceCounts}
          labels={deviceNames}
          applied={filter.devices}
          onToggle={(v) => onFilter({ ...filter, devices: toggle(filter.devices, v) })}
          onClear={() => onFilter({ ...filter, devices: [] })}
        />
        {any ? (
          <Button
            variant="ghost"
            size="sm"
            onClick={() => onFilter({ q: "", kinds: [], devices: [] })}
            className="h-[30px] bg-primary/10 px-2.5 text-[13px] font-medium text-link"
          >
            Reset
            <X size={13} aria-hidden="true" />
          </Button>
        ) : null}
        {hiddenCount > 0 ? (
          <button
            type="button"
            aria-pressed={withUpdates}
            onClick={() => onWithUpdates(!withUpdates)}
            className="ml-auto rounded-md px-2 py-1 text-[13px] text-link hover:underline"
          >
            {withUpdates
              ? "Hide changes made by updates"
              : `Show ${hiddenCount} file${hiddenCount === 1 ? "" : "s"} changed only by updates`}
          </button>
        ) : null}
      </div>

      <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
        {shownDays.length === 0 ? (
          <EmptyState title="No change matches these filters." />
        ) : phone ? (
          <ul className="m-0 list-none p-0" aria-label="Changes">
            {shownDays.map(({ day, rows }) => (
              <Fragment key={day.day}>
                <li className="flex flex-wrap items-center gap-2 border-b border-border bg-head px-4 py-2 text-[12.5px]">
                  <CalendarDays size={14} aria-hidden="true" className="text-link" />
                  <span className="font-semibold text-foreground">{day.day}</span>
                  <span className="text-foreground-secondary">{fimDaySentence(day)}</span>
                </li>
                {rows.map((g) => (
                  <li
                    key={`${g.device_id}|${g.path}|${g.kind}`}
                    className="flex flex-col gap-1 border-b border-border/60 px-4 py-2.5 last:border-b-0"
                  >
                    <div className="flex items-center gap-2">
                      <span className="mono min-w-0 flex-1 truncate text-[13px]" title={g.path}>
                        {g.path}
                      </span>
                      <ChangeChip kind={g.kind} />
                    </div>
                    <div className="text-[12.5px] text-foreground-secondary">
                      <DeviceLink g={g} /> · {whenWords(g.last_at)} · ×{g.count}
                      {g.suppressed_count > 0
                        ? ` (${g.suppressed_count} by ${suppressedLabel(g.suppressed)})`
                        : ""}
                      {g.category ? ` · ${g.category}` : ""}
                    </div>
                  </li>
                ))}
              </Fragment>
            ))}
          </ul>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse">
              <thead>
                <tr>
                  <th scope="col" className={th}>When</th>
                  <th scope="col" className={th}>Device</th>
                  <th scope="col" className={th}>Path</th>
                  <th scope="col" className={th}>Change</th>
                  <th scope="col" className={cn(th, "text-right")}>Count</th>
                </tr>
              </thead>
              <tbody>
                {shownDays.map(({ day, rows }) => (
                  <Fragment key={day.day}>
                    <tr aria-label={`Changes on ${day.day}`}>
                      <td colSpan={5} className="border-b border-border bg-head/60 px-3 py-2 text-[12.5px]">
                        <span className="inline-flex items-center gap-2">
                          <CalendarDays size={14} aria-hidden="true" className="text-link" />
                          <span className="font-semibold text-foreground">{day.day}</span>
                          <span className="text-foreground-secondary">{fimDaySentence(day)}</span>
                        </span>
                      </td>
                    </tr>
                    {rows.map((g) => (
                      <tr key={`${g.device_id}|${g.path}|${g.kind}`} className="hover:bg-muted/50">
                        <td
                          className={cn(td, "whitespace-nowrap text-foreground-secondary tabular-nums")}
                          title={absoluteTime(g.last_at)}
                        >
                          {whenWords(g.last_at)}
                        </td>
                        <td className={cn(td, "whitespace-nowrap")}>
                          <DeviceLink g={g} />
                        </td>
                        <td className={cn(td, "max-w-[460px]")}>
                          <div className="flex items-baseline gap-2">
                            <span className="mono min-w-0 truncate text-foreground" title={g.path}>
                              {g.path}
                            </span>
                            <span className="shrink-0 text-[12.5px] text-foreground-secondary">
                              {g.category}
                            </span>
                          </div>
                        </td>
                        <td className={td}>
                          <ChangeChip kind={g.kind} />
                        </td>
                        <td className={cn(td, "text-right whitespace-nowrap text-foreground-secondary tabular-nums")}>
                          ×{g.count}
                          {g.suppressed_count > 0 ? (
                            <div className="text-[12px]">
                              {g.suppressed_count} by {suppressedLabel(g.suppressed)}
                            </div>
                          ) : null}
                        </td>
                      </tr>
                    ))}
                    {rows.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="border-b border-border/60 px-3 py-2.5 text-[13px] text-foreground-secondary">
                          Nothing changed that needs a look.
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

/** The change as fim.html's outline badge with a dot. */
function ChangeChip({ kind }: { kind: string }) {
  const b = changeBadge(kind);
  return <StatusChip tone={b.tone}>{b.label}</StatusChip>;
}

/** The device, a teal link to its Device 360 Files tab. */
function DeviceLink({ g }: { g: FimGroup }) {
  return (
    <Link
      to={`/devices/${encodeURIComponent(g.device_id)}?tab=files`}
      className="font-medium text-link hover:underline"
    >
      {g.hostname || g.device_id.slice(0, 12)}
    </Link>
  );
}

/** A facet of the change toolbar: dashed until applied, then solid teal. */
function FimFacet({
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
  counts: Record<string, number>;
  labels: Record<string, string>;
  applied: string[];
  onToggle: (v: string) => void;
  onClear: () => void;
}) {
  const on = applied.length > 0;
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
              <span className="ml-1 border-l border-border pl-2">
                <span className="rounded-[4px] bg-selection px-1.5 text-xs text-selection-foreground">
                  {applied.length > 2
                    ? `${applied.length} selected`
                    : applied.map((v) => labels[v] ?? v).join(", ")}
                </span>
              </span>
            ) : null}
          </button>
        </DropdownMenuTrigger>
      </InfoTooltip>
      <DropdownMenuContent align="start" collisionPadding={8} className="min-w-48">
        <DropdownMenuLabel>{label}</DropdownMenuLabel>
        {Object.entries(counts).map(([v, n]) => (
          <DropdownMenuCheckboxItem
            key={v}
            checked={applied.includes(v)}
            onSelect={(e) => e.preventDefault()}
            onCheckedChange={() => onToggle(v)}
          >
            <span className="flex-1">{labels[v] ?? v}</span>
            <span className="ml-3 text-xs text-muted-foreground tabular-nums">{n}</span>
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
