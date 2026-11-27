import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  CalendarDays,
  FolderPlus,
  FileSearch,
  FileSymlink,
  HardDrive,
  ListTree,
  ShieldOff,
} from "lucide-react";
import { motion } from "motion/react";
import type { LegacyColumnDef } from "@tanstack/react-table/legacy";
import type { SessionInfo } from "../lib/api";
import {
  fimDaySentence,
  fimKindLabel,
  fimOptions,
  fullySuppressed,
  itOpsApi,
  suppressedLabel,
  type FimDay,
  type FimGroup,
} from "../lib/itOps";
import { absoluteTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { LoadError, Segmented } from "../components/ui";
import { EmptyState } from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { DataTable } from "../components/DataTable";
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

  const header = (
    <PageHeader
      title="File integrity"
      description="Watches chosen folders and files for changes. Only the path, hashes and the process that made a change are sent; file contents stay on the device."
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

  const cells = useMemo<StatCell[]>(() => {
    const t = totals;
    return [
      {
        key: "changes",
        icon: <ListTree aria-hidden="true" />,
        tileTone: "indigo",
        value: t?.changes ?? 0,
        label: `changes in ${days} days`,
        hint: "Every change to a watched file, updates included.",
      },
      {
        key: "files",
        icon: <FileSymlink aria-hidden="true" />,
        tileTone: "sky",
        value: t?.files ?? 0,
        label: "files changed",
        hint: "Distinct watched files with at least one change this period.",
      },
      {
        key: "devices",
        icon: <HardDrive aria-hidden="true" />,
        tileTone: "emerald",
        value: t?.devices ?? 0,
        label: "devices affected",
        hint: "Devices with a change that is not a package or agent update.",
      },
      {
        key: "hidden",
        icon: <ShieldOff aria-hidden="true" />,
        tileTone: "orange",
        value: t?.suppressed ?? 0,
        label: "hidden update changes",
        hint: "Changes made by package or agent updates, counted but folded away.",
      },
    ];
  }, [totals, days]);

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
          // One card, a header strip per day (fim.md: one change table).
          <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
            {(d?.days ?? []).map((day) => (
              <DayBlock key={day.day} day={day} />
            ))}
          </div>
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

function DayBlock({ day }: { day: FimDay }) {
  const [showHidden, setShowHidden] = useState(false);
  const visible = day.groups.filter((g) => !fullySuppressed(g));
  const hidden = day.groups.filter(fullySuppressed);
  return (
    <section
      className="border-b border-border last:border-b-0"
      aria-label={`Changes on ${day.day}`}
    >
      <div className="flex flex-wrap items-center gap-2 border-b border-border bg-head px-4 py-2.5">
        <CalendarDays size={15} aria-hidden="true" className="text-link" />
        <h3 className="m-0 text-[13px] font-semibold text-foreground">
          {day.day}
        </h3>
        <span className="text-[13px] text-foreground-secondary">
          {fimDaySentence(day)}
        </span>
      </div>
      {visible.length > 0 ? (
        <DayTable groups={visible} />
      ) : hidden.length === 0 ? (
        <div className="px-4 py-3 text-[13px] text-foreground-secondary">
          Nothing changed that needs a look.
        </div>
      ) : null}
      {hidden.length > 0 ? (
        <div className="border-t border-border/60 px-4 py-2">
          <button
            type="button"
            aria-expanded={showHidden}
            onClick={() => setShowHidden((v) => !v)}
            className="rounded-md px-2 py-1 text-[13px] text-link hover:underline"
          >
            {showHidden
              ? "Hide changes made by updates"
              : `Show ${hidden.length} file${hidden.length === 1 ? "" : "s"} changed only by updates`}
          </button>
          {showHidden ? <DayTable groups={hidden} /> : null}
        </div>
      ) : null}
    </section>
  );
}

function DayTable({ groups }: { groups: FimGroup[] }) {
  const columns = useMemo<LegacyColumnDef<FimGroup>[]>(
    () => [
      {
        id: "file",
        meta: { label: "File" },
        header: "File",
        cell: ({ row }) => {
          const g = row.original as FimGroup;
          return (
            <div className="flex items-baseline gap-2">
              <span
                className="mono min-w-0 truncate text-[13px] text-foreground"
                title={g.path}
              >
                {g.path}
              </span>
              <span className="shrink-0 text-[12.5px] text-foreground-secondary">
                {g.category}
              </span>
            </div>
          );
        },
      },
      {
        id: "device",
        meta: { label: "Device" },
        header: "Device",
        cell: ({ row }) => {
          const g = row.original as FimGroup;
          return g.hostname || g.device_id.slice(0, 12);
        },
      },
      {
        id: "what",
        meta: { label: "What" },
        header: "What",
        cell: ({ row }) => fimKindLabel((row.original as FimGroup).kind),
      },
      {
        id: "times",
        meta: { label: "Times" },
        header: "Times",
        cell: ({ row }) => {
          const g = row.original as FimGroup;
          return (
            <span className="tabular-nums text-foreground-secondary">
              ×{g.count}
              {g.suppressed_count > 0
                ? ` (${g.suppressed_count} by ${suppressedLabel(g.suppressed)})`
                : ""}
            </span>
          );
        },
      },
      {
        id: "last",
        meta: { label: "Last" },
        header: "Last",
        cell: ({ row }) => {
          const g = row.original as FimGroup;
          return (
            <span
              className="tabular-nums text-foreground-secondary"
              title={absoluteTime(g.last_at)}
            >
              {new Date(g.last_at).toLocaleTimeString()}
            </span>
          );
        },
      },
    ],
    [],
  );

  return (
    <DataTable
      columns={columns}
      data={groups}
      getRowId={(g) => `${g.device_id}|${g.path}|${g.kind}`}
      viewMenu={false}
      // Every change of the day on screen, as before the revamp.
      paginate={false}
      className="rounded-none border-0 shadow-none"
    />
  );
}
