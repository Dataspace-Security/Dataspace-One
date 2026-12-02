import { Fragment, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  CalendarDays,
  Download,
  FileDiff,
  Fingerprint,
  FolderPlus,
  FolderSearch,
  PlusCircle,
  Search,
  TriangleAlert,
  X,
} from "lucide-react";
import { motion } from "motion/react";
import { api, type SessionInfo } from "../lib/api";
import { dayWords, fleetApi, needsReview, type FimChange } from "../lib/api-p7";
import {
  AddWatchDialog,
  FoundCell,
  OwnerCell,
  WatchedPathsCard,
  changeKey,
  hashWords,
} from "./fim-p7";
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

/** How many policy FIM events the note reads at most ("200 or more"). */
const POLICY_EVENT_LIMIT = 200;

/**
 * File integrity: a quiet, daily view of changes to the system files every
 * device watches -- hosts, sudoers, cron, services, start-up items -- once
 * the owner switches it on.
 *
 * One line per file per day, however many times it changed, and changes made
 * by a package manager's run or by the agent's own update are counted but
 * folded away. A day with nothing to look at says so.
 *
 * Watched paths are per device group, with the change kinds each reports,
 * an optional on-device scan for sensitive data and an on/off switch (GB7);
 * the paths still set on Security controls show as "All devices". A change
 * carries, from agents new enough to send it, its hashes or modes, the
 * file's owner and the sensitive-data counts; security files and permission
 * changes need review. The process behind a change is never shown: a
 * polling monitor cannot know it.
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
  // GB7: the watched paths with their options, and the change detail.
  const watches = useAsync(() => fleetApi.fimWatches(Number(days)), [days], {
    refreshMs: 300_000,
    onUnauthenticated,
  });
  const detail = useAsync(() => fleetApi.fimChanges(Number(days)), [days], {
    refreshMs: 300_000,
    onUnauthenticated,
  });
  const fleet = useAsync(() => api.devices(), [], { onUnauthenticated });
  // File integrity events from policies (a rule on the file integrity
  // channel) reach the event timeline, not this page's watched-path changes;
  // the page says how many there are so the two never silently disagree. A
  // role that cannot read events just gets no line.
  const policyEvents = useAsync(
    () =>
      api
        .events({
          channel: "fim",
          since: new Date(Date.now() - Number(days) * 86_400_000).toISOString(),
          limit: POLICY_EVENT_LIMIT,
        })
        .then((r) => r.events.length)
        .catch(() => undefined),
    [days],
    { refreshMs: 300_000, onUnauthenticated },
  );
  const policyEventLine =
    policyEvents.data !== undefined && policyEvents.data > 0 ? (
      <p
        role="note"
        className="m-0 rounded-[10px] border border-border bg-muted px-4 py-2.5 text-[13px] text-foreground"
      >
        {policyEvents.data >= POLICY_EVENT_LIMIT
          ? `${POLICY_EVENT_LIMIT} or more`
          : policyEvents.data}{" "}
        file integrity event{policyEvents.data === 1 ? "" : "s"} from policies
        in the last {days} days {policyEvents.data === 1 ? "is" : "are"} not
        counted here: they come from a policy rule on the file integrity
        channel, and show on each device&apos;s timeline. This page counts
        changes to watched paths.{" "}
        <Link to={`/events?channel=fim&range=${days}d`}>
          Open them in Events
        </Link>
      </p>
    ) : null;
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });
  const [adding, setAdding] = useState(false);
  const [view, setView] = useState<"" | "review" | "sensitive">("");
  const [note, setNote] = useState<{ text: string; ok: boolean } | undefined>();
  const changes: FimChange[] =
    detail.data && !("forbidden" in detail.data) ? detail.data.changes : [];
  const detailByKey = useMemo(
    () => new Map(changes.map((c) => [changeKey(c), c])),
    [changes],
  );
  const reviewCount = changes.filter(needsReview).length;
  const sensitiveCount = changes.filter(
    (c) => (c.matches ?? []).length > 0,
  ).length;
  const watchData =
    watches.data && !("forbidden" in watches.data) ? watches.data : undefined;
  const canReview = session.role === "owner" || session.role === "admin";
  const review = async (c: FimChange) => {
    try {
      await fleetApi.reviewFimChange(c);
      setNote({
        text: `${c.path} on ${c.hostname || "the device"} marked reviewed.`,
        ok: true,
      });
      detail.reload();
    } catch (err) {
      setNote({
        text: err instanceof Error ? err.message : "Could not mark it reviewed",
        ok: false,
      });
    }
  };

  const stagger = useStaggerContainer();
  // The Recent changes toolbar (fim.html): search, Change type, Device, and
  // whether update-only changes are shown.
  const [filter, setFilter] = useState<FimFilter>({
    q: "",
    kinds: [],
    devices: [],
  });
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
  const canExport =
    !!res.data && !res.data.forbidden && res.data.days.length > 0;

  // The off state still lets the owner add a path (the server keeps it), so
  // the button is live there too and its dialog says when watching starts.
  const fimOff =
    !!res.data && !res.data.forbidden && !res.data.capability_enabled;
  const addDialog = adding ? (
    <AddWatchDialog
      groups={groups.data ?? []}
      capabilityOff={fimOff}
      onClose={() => setAdding(false)}
      onDone={(text) => {
        setAdding(false);
        setNote({ text, ok: true });
        watches.reload();
      }}
    />
  ) : null;
  const noteLine = note ? (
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
  ) : null;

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
            <InfoTooltip
              text={
                fimOff
                  ? "Adds a folder or file to watch for a device group; nothing is watched until File integrity is switched on in Security controls."
                  : "Adds a folder or file to watch for a device group; devices start watching after their next policy check-in."
              }
            >
              <Button onClick={() => setAdding(true)}>
                <FolderPlus aria-hidden="true" />
                Add watched path
              </Button>
            </InfoTooltip>
          ) : (
            <InfoTooltip text="Only the owner can add watched paths.">
              <span className="inline-flex" tabIndex={0}>
                <span
                  aria-disabled="true"
                  className={buttonVariants({
                    variant: "default",
                    className: "pointer-events-none opacity-50",
                  })}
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
    return {
      changes,
      suppressed,
      files: fileSet.size,
      devices: deviceSet.size,
    };
  }, [res.data]);

  const extraPathCount = fimOptions(
    caps.data?.capabilities.find((c) => c.name === "fim")?.options ?? {},
  ).extra_paths.length;
  const watchCount = (watchData?.watches.length ?? 0) + extraPathCount;
  const groupCount =
    new Set((watchData?.watches ?? []).map((w) => w.device_group_id ?? ""))
      .size +
    (extraPathCount > 0 &&
    !(watchData?.watches ?? []).some((w) => !w.device_group_id)
      ? 1
      : 0);
  const cells = useMemo<StatCell[]>(() => {
    const t = totals;
    return [
      {
        key: "watched",
        icon: <FolderSearch aria-hidden="true" />,
        tileTone: "c1",
        value: watchCount,
        label: `watched path${watchCount === 1 ? "" : "s"} · ${groupCount} group${groupCount === 1 ? "" : "s"}`,
        note: "plus built-in files",
        hint: "Paths the owner added, per device group, and the ones still set on Security controls; hosts, sudoers, cron and services are always watched as well.",
      },
      {
        key: "changes",
        icon: <FileDiff aria-hidden="true" />,
        tileTone: "c2",
        value: t?.changes ?? 0,
        label: `changes in ${days} days`,
        note: t
          ? `${t.files} file${t.files === 1 ? "" : "s"} · ${t.devices} device${t.devices === 1 ? "" : "s"} · ${t.suppressed} by updates`
          : undefined,
        hint: "Changes to watched files, one per file per day, not counting the ones made only by package or agent updates (counted under it, folded away).",
      },
      {
        key: "review",
        icon: <TriangleAlert aria-hidden="true" />,
        tileTone: "warn",
        value: reviewCount,
        label: "need review",
        hint: "Changes to security files (hosts, sudoers, SSH, PAM, the loader) and permission changes, until an owner or admin marks them reviewed.",
      },
      {
        key: "sensitive",
        icon: <Fingerprint aria-hidden="true" />,
        tileTone: "high",
        value: sensitiveCount,
        label: "sensitive files changed",
        hint: "Changed files under a path scanned for sensitive data where the device found some; only the counts leave the device.",
      },
    ];
  }, [totals, days, watchCount, groupCount, reviewCount, sensitiveCount]);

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
        {noteLine}
        {policyEventLine}
        {/* The band keeps its place with dashes: nothing is watched. The
            paths tile still counts the paths that are set, saying they
            wait (Protect live test N2). */}
        <StatBand
          cells={cells.map((c) =>
            c.key === "watched"
              ? {
                  ...c,
                  label: `path${watchCount === 1 ? "" : "s"} set · ${groupCount} group${groupCount === 1 ? "" : "s"}`,
                  note: "not watched while off",
                  hint: "Paths set for when file integrity is on; devices watch nothing while it is off.",
                }
              : {
                  ...c,
                  value: undefined,
                  valueLabel: "—",
                  hint: "File integrity is off, so nothing is being watched.",
                },
          )}
        />
        <div className="rounded-xl border border-border bg-card shadow-sm">
          <EmptyState
            title="File integrity is turned off in Security controls."
            hint={
              session.role === "owner" ? (
                <>
                  Switch it on under{" "}
                  <Link to="/settings/security">Security controls</Link> and the
                  devices start watching after their next check-in.
                </>
              ) : (
                "The owner can switch it on under Settings, Security controls."
              )
            }
          />
        </div>
        {/* Paths set while it is off stay visible and removable: they are
            what the devices watch once it is switched on. */}
        {watchCount > 0 ? (
          <div className="min-w-0">
            <WatchedPathsCard
              capabilityOff
              data={watchData}
              error={watches.error ?? caps.error}
              devices={fleet.data ?? []}
              groups={groups.data ?? []}
              onChanged={() => {
                watches.reload();
                caps.reload();
              }}
              onNote={(text, ok) => setNote({ text, ok })}
            />
          </div>
        ) : null}
        {addDialog}
      </div>
    );

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>{header}</motion.div>

      <motion.div variants={StaggerChildVariants}>
        <StatBand cells={cells} loading={loading} />
      </motion.div>

      {noteLine}
      {policyEventLine}

      <motion.div variants={StaggerChildVariants} className="min-w-0">
        <WatchedPathsCard
          data={watchData}
          error={watches.error ?? caps.error}
          devices={fleet.data ?? []}
          groups={groups.data ?? []}
          onChanged={() => {
            watches.reload();
            caps.reload();
          }}
          onNote={(text, ok) => setNote({ text, ok })}
        />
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
            detail={detailByKey}
            view={view}
            onView={setView}
            counts={{
              all: totals?.changes ?? 0,
              review: reviewCount,
              sensitive: sensitiveCount,
            }}
            onReview={canReview ? (c) => void review(c) : undefined}
          />
        ) : null}
      </motion.div>
      {addDialog}
    </motion.div>
  );
}

/** A failed load with nothing to show: the page's card stands in for it,
 *  with the server's own message as the hint. */
function ErrorBlock({
  message,
  onRetry,
}: {
  message: string;
  onRetry: () => void;
}) {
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
  days: allDays,
  filter,
  onFilter,
  withUpdates,
  onWithUpdates,
  detail,
  view,
  onView,
  counts,
  onReview,
}: {
  days: FimDay[];
  filter: FimFilter;
  onFilter: (f: FimFilter) => void;
  withUpdates: boolean;
  onWithUpdates: (v: boolean) => void;
  /** GB7 change detail per change key. */
  detail: Map<string, FimChange>;
  view: "" | "review" | "sensitive";
  onView: (v: "" | "review" | "sensitive") => void;
  counts: { all: number; review: number; sensitive: number };
  /** "Mark reviewed", for owners and admins. */
  onReview?: (c: FimChange) => void;
}) {
  const phone = useMediaQuery("(max-width: 767.98px)");
  const detailOf = (day: string, g: FimGroup) =>
    detail.get(changeKey({ ...g, day }));
  // The review and sensitive views keep only the changes their detail marks.
  const days = view
    ? allDays.map((day) => ({
        ...day,
        groups: day.groups.filter((g) => {
          const c = detailOf(day.day, g);
          return view === "review"
            ? !!c && needsReview(c)
            : (c?.matches ?? []).length > 0;
        }),
      }))
    : allDays;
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
  const any =
    !!filter.q || filter.kinds.length > 0 || filter.devices.length > 0;
  const shownDays = days
    .map((day) => ({ day, rows: dayRows(day, filter, withUpdates) }))
    .filter((x) => x.rows.length > 0 || !any);
  const toggle = (list: string[], v: string) =>
    list.includes(v) ? list.filter((x) => x !== v) : [...list, v];
  const th =
    "h-[42px] border-b border-border bg-head px-3 text-left text-xs font-medium whitespace-nowrap text-muted-foreground";
  const td =
    "h-[52px] border-b border-border/60 px-3 py-2 align-middle text-[13px]";
  const reviewEdge = (c?: FimChange) =>
    c && needsReview(c)
      ? "shadow-[inset_3px_0_0_var(--tone-warning-dot,#f59e0b)]"
      : undefined;
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <div className="max-w-full overflow-x-auto">
          <Segmented
            value={view}
            onChange={onView}
            options={[
              { value: "", label: `All ${counts.all}` },
              { value: "review", label: `Need review ${counts.review}` },
              {
                value: "sensitive",
                label: `Sensitive data ${counts.sensitive}`,
              },
            ]}
            label="Show changes"
          />
        </div>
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
          onToggle={(v) =>
            onFilter({ ...filter, kinds: toggle(filter.kinds, v) })
          }
          onClear={() => onFilter({ ...filter, kinds: [] })}
        />
        <FimFacet
          label="Device"
          hint="Shows only changes on the chosen devices."
          counts={deviceCounts}
          labels={deviceNames}
          applied={filter.devices}
          onToggle={(v) =>
            onFilter({ ...filter, devices: toggle(filter.devices, v) })
          }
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
                  <CalendarDays
                    size={14}
                    aria-hidden="true"
                    className="text-link"
                  />
                  <span
                    className="font-semibold text-foreground"
                    title={day.day}
                  >
                    {dayWords(day.day)}
                  </span>
                  <span className="text-foreground-secondary">
                    {fimDaySentence(day)}
                  </span>
                </li>
                {rows.map((g) => (
                  <li
                    key={`${g.device_id}|${g.path}|${g.kind}`}
                    className="flex flex-col gap-1 border-b border-border/60 px-4 py-2.5 last:border-b-0"
                  >
                    <div className="flex items-center gap-2">
                      <span
                        className="mono min-w-0 flex-1 truncate text-[13px]"
                        title={g.path}
                      >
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
                      {detailOf(day.day, g)?.owner
                        ? ` · ${detailOf(day.day, g)!.owner}`
                        : ""}
                    </div>
                    <ReviewLine c={detailOf(day.day, g)} onReview={onReview} />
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
                  <th scope="col" className={th}>
                    When
                  </th>
                  <th scope="col" className={th}>
                    Device
                  </th>
                  <th scope="col" className={th}>
                    Path
                  </th>
                  <th scope="col" className={th}>
                    Change
                  </th>
                  <th scope="col" className={th}>
                    <InfoTooltip text="The account that owns the file now, as the device's agent reported it. A polling monitor cannot tell which process made a change.">
                      <span tabIndex={0}>Owner</span>
                    </InfoTooltip>
                  </th>
                  <th scope="col" className={cn(th, "max-[1439.98px]:hidden")}>
                    SHA-256 before → after
                  </th>
                  <th scope="col" className={th}>
                    Found
                  </th>
                  <th scope="col" className={cn(th, "text-right")}>
                    Count
                  </th>
                </tr>
              </thead>
              <tbody>
                {shownDays.map(({ day, rows }) => (
                  <Fragment key={day.day}>
                    <tr aria-label={`Changes on ${day.day}`}>
                      <td
                        colSpan={8}
                        className="border-b border-border bg-head/60 px-3 py-2 text-[12.5px]"
                      >
                        <span className="inline-flex items-center gap-2">
                          <CalendarDays
                            size={14}
                            aria-hidden="true"
                            className="text-link"
                          />
                          <span
                            className="font-semibold text-foreground"
                            title={day.day}
                          >
                            {dayWords(day.day)}
                          </span>
                          <span className="text-foreground-secondary">
                            {fimDaySentence(day)}
                          </span>
                        </span>
                      </td>
                    </tr>
                    {rows.map((g) => {
                      const c = detailOf(day.day, g);
                      return (
                        <tr
                          key={`${g.device_id}|${g.path}|${g.kind}`}
                          className="hover:bg-muted/50"
                        >
                          <td
                            className={cn(
                              td,
                              "whitespace-nowrap text-foreground-secondary tabular-nums",
                              reviewEdge(c),
                            )}
                            title={absoluteTime(g.last_at)}
                          >
                            {whenWords(g.last_at)}
                          </td>
                          <td className={cn(td, "whitespace-nowrap")}>
                            <DeviceLink g={g} />
                          </td>
                          <td className={cn(td, "max-w-[460px]")}>
                            <div className="flex items-baseline gap-2">
                              <span
                                className="mono min-w-0 truncate text-foreground"
                                title={g.path}
                              >
                                {g.path}
                              </span>
                              <span className="shrink-0 text-[12.5px] text-foreground-secondary">
                                {g.category}
                              </span>
                            </div>
                            <ReviewLine c={c} onReview={onReview} />
                          </td>
                          <td className={td}>
                            <ChangeChip kind={g.kind} />
                          </td>
                          <td className={cn(td, "whitespace-nowrap")}>
                            <OwnerCell c={c} />
                          </td>
                          <td
                            className={cn(
                              td,
                              "font-mono text-[12px] whitespace-nowrap text-foreground-secondary max-[1439.98px]:hidden",
                            )}
                          >
                            {hashWords(c) ?? "—"}
                          </td>
                          <td className={td}>
                            <FoundCell c={c} />
                          </td>
                          <td
                            className={cn(
                              td,
                              "text-right whitespace-nowrap text-foreground-secondary tabular-nums",
                            )}
                          >
                            ×{g.count}
                            {g.suppressed_count > 0 ? (
                              <div className="text-[12px]">
                                {g.suppressed_count} by{" "}
                                {suppressedLabel(g.suppressed)}
                              </div>
                            ) : null}
                          </td>
                        </tr>
                      );
                    })}
                    {rows.length === 0 ? (
                      <tr>
                        <td
                          colSpan={8}
                          className="border-b border-border/60 px-3 py-2.5 text-[13px] text-foreground-secondary"
                        >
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

/** "needs review" with Mark reviewed, or who reviewed it. */
function ReviewLine({
  c,
  onReview,
}: {
  c?: FimChange;
  onReview?: (c: FimChange) => void;
}) {
  if (!c) return null;
  if (c.review_state === "reviewed")
    return (
      <div className="text-[12px] text-muted-foreground">
        reviewed{c.reviewed_by_email ? ` by ${c.reviewed_by_email}` : ""}
      </div>
    );
  if (!needsReview(c)) return null;
  return (
    <div className="flex flex-wrap items-center gap-2 text-[12px]">
      <span className="font-medium text-tone-warning-fg">needs review</span>
      {onReview ? (
        <InfoTooltip text="Records that you looked at this change; it leaves the Need review list. Recorded in the audit log.">
          <button
            type="button"
            className="linklike"
            onClick={() => onReview(c)}
          >
            Mark reviewed
          </button>
        </InfoTooltip>
      ) : null}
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
      <DropdownMenuContent
        align="start"
        collisionPadding={8}
        className="min-w-48"
      >
        <DropdownMenuLabel>{label}</DropdownMenuLabel>
        {Object.entries(counts).map(([v, n]) => (
          <DropdownMenuCheckboxItem
            key={v}
            checked={applied.includes(v)}
            onSelect={(e) => e.preventDefault()}
            onCheckedChange={() => onToggle(v)}
          >
            <span className="flex-1">{labels[v] ?? v}</span>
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
