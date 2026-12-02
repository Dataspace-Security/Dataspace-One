import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  CalendarDays,
  Clock,
  Download,
  Hand,
  ListTree,
  MonitorOff,
  MonitorSmartphone,
  Radio,
  Settings2,
  ScreenShare,
  ScrollText,
  ShieldCheck,
  Video,
  VideoOff,
} from "lucide-react";
import { motion } from "motion/react";
import type { LegacyColumnDef } from "@tanstack/react-table/legacy";
import { api, type SessionInfo } from "../lib/api";
import {
  CONSENT_LABEL,
  consentTone,
  endedBy,
  isCapabilityOff,
  remoteApi,
  liveLength,
  sessionLength,
  sessionStatus,
  whenWords,
  stateLine,
  type RemoteConsent,
  type RemoteSession,
  type SessionStatusKey,
} from "../lib/remote";
import { osDisplay } from "../lib/agentInstall";
import { absoluteTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { itOpsApi } from "../lib/itOps";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { DataTable, type DataTableFacet } from "../components/DataTable";
import { InfoTooltip } from "../components/InfoTooltip";
import { OsMark } from "../components/OsMark";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { cn } from "@/lib/utils";
import { IconTile } from "@/components/ui/icon-tile";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { Avatar, LoadError, Notice } from "../components/ui";
import { Button, buttonVariants } from "@/components/ui/button";
import { csvCell } from "../lib/csv";
import { WindowChip, withinHours, type WindowOption } from "./govParts";
import { SessionLogSheet, mayReadAudit } from "./remoteActivity";

/** The list's range chip. The server sends the newest 100 sessions; the
 *  range narrows those, and the footer says when older ones are not
 *  loaded. "All time" (every loaded row) is the default, as before. */
const RANGES: WindowOption[] = [
  { label: "All time", hours: 0 },
  { label: "Last 7 days", hours: 24 * 7 },
  { label: "Last 30 days", hours: 24 * 30 },
  { label: "Last 90 days", hours: 24 * 90 },
];

/** The server's page: list() returns at most this many, newest first. */
const LIST_CAP = 100;

const STATUS_ORDER: Record<SessionStatusKey, number> = {
  live: 0,
  waiting: 1,
  declined: 2,
  timed_out: 3,
  ended: 4,
};
const STATUS_LABEL: Record<SessionStatusKey, string> = {
  live: "Live",
  waiting: "Waiting",
  declined: "Declined",
  timed_out: "Timed out",
  ended: "Ended",
};

function toggled(list: string[], v: string): string[] {
  return list.includes(v) ? list.filter((x) => x !== v) : [...list, v];
}

function countBy<T>(rows: T[], key: (r: T) => string): Record<string, number> {
  const out: Record<string, number> = {};
  for (const r of rows) out[key(r)] = (out[key(r)] ?? 0) + 1;
  return out;
}

const starterOf = (s: RemoteSession) => s.technician_email || s.technician_name;

/** The rows the filters keep: the search, the range, then the facets. */
export function filterSessions(
  rows: RemoteSession[],
  f: {
    q: string;
    hours: number;
    status: string[];
    consent: string[];
    starter: string[];
  },
  now = Date.now(),
): RemoteSession[] {
  const needle = f.q.trim().toLowerCase();
  return rows.filter((s) => {
    if (
      needle &&
      !`${s.hostname} ${s.technician_name} ${s.technician_email} ${s.reason} ${s.local_user}`
        .toLowerCase()
        .includes(needle)
    )
      return false;
    if (!withinHours(s.requested_at, f.hours, now)) return false;
    if (f.status.length && !f.status.includes(sessionStatus(s).key))
      return false;
    if (f.consent.length && !f.consent.includes(s.consent)) return false;
    if (f.starter.length && !f.starter.includes(starterOf(s))) return false;
    return true;
  });
}

/**
 * Remote sessions: every session asked for, whatever became of it -- who,
 * which device, why, what the person answered, what was used and for how
 * long. Owners, administrators and auditors see everyone's; a technician
 * sees their own. The audit log holds the same record, and each row's
 * View log reads it.
 *
 * When the Remote connect capability is off (the server answers 409
 * capability_off, or the capability reads off), the page says so first and
 * points at Security controls: the owner can switch it on, everyone else is
 * told who can. The history stays listed while the capability merely reads
 * off; only the 409 path replaces it.
 */
export function RemoteSessions({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [params] = useSearchParams();
  const device = params.get("device") ?? undefined;
  // An older link to one session (?session=, as notifications used to
  // send) opens that session's own page, as the mock's rows do.
  const navigate = useNavigate();
  const sessionParam = params.get("session");
  useEffect(() => {
    if (sessionParam)
      navigate(`/remote/${encodeURIComponent(sessionParam)}`, {
        replace: true,
      });
  }, [sessionParam, navigate]);
  const list = useAsync(
    () =>
      remoteApi.list(device).catch((err: unknown) => {
        if (isCapabilityOff(err)) return "capability_off" as const;
        throw err;
      }),
    [device],
    { refreshMs: 15_000, onUnauthenticated },
  );
  const settings = useAsync(() => remoteApi.settings(), []);
  const caps = useAsync(() => itOpsApi.capabilities(), []);
  // Only for each device's system icon; without it the icon is left out.
  const devices = useAsync(() => api.devices().catch(() => []), []);
  const osById = useMemo(
    () => new Map((devices.data ?? []).map((d) => [d.ID, d] as const)),
    [devices.data],
  );
  const capabilityOff =
    list.data === "capability_off" ||
    caps.data?.capabilities.find((c) => c.name === "remote_connect")
      ?.enabled === false;
  const rows = Array.isArray(list.data) ? list.data : undefined;
  const everyone =
    session.role === "owner" ||
    session.role === "admin" ||
    session.role === "auditor";
  const canReadLog = mayReadAudit(session.role);
  const stagger = useStaggerContainer();
  // Local filters over the loaded list: search, range and the three
  // facets. The list itself is the server's scoped history; nothing here
  // changes what is fetched.
  const [q, setQ] = useState("");
  const [hours, setHours] = useState(0);
  const [statusF, setStatusF] = useState<string[]>([]);
  const [consentF, setConsentF] = useState<string[]>([]);
  const [starterF, setStarterF] = useState<string[]>([]);
  const [logFor, setLogFor] = useState<RemoteSession | undefined>();
  const filtered = useMemo(
    () =>
      rows
        ? filterSessions(rows, {
            q,
            hours,
            status: statusF,
            consent: consentF,
            starter: starterF,
          })
        : [],
    [rows, q, hours, statusF, consentF, starterF],
  );

  const facets = useMemo<DataTableFacet[]>(() => {
    const all = rows ?? [];
    const starters = countBy(all, starterOf);
    return [
      {
        id: "status",
        label: "Status",
        counts: countBy(
          [...all].sort(
            (a, b) =>
              STATUS_ORDER[sessionStatus(a).key] -
              STATUS_ORDER[sessionStatus(b).key],
          ),
          (s) => sessionStatus(s).key,
        ),
        valueLabels: STATUS_LABEL,
        appliedValues: statusF,
        onToggle: (v) => setStatusF((l) => toggled(l, v)),
        onClear: () => setStatusF([]),
        hint: "Shows only sessions in the statuses you pick, among the sessions loaded.",
      },
      {
        id: "consent",
        label: "Consent",
        counts: countBy(all, (s) => s.consent),
        valueLabels: CONSENT_LABEL as Record<string, string>,
        appliedValues: consentF,
        onToggle: (v) => setConsentF((l) => toggled(l, v)),
        onClear: () => setConsentF([]),
        hint: "Shows only sessions with the answers you pick, among the sessions loaded.",
      },
      {
        id: "starter",
        label: "Started by",
        counts: starters,
        valueLabels: Object.fromEntries(
          all.map((s) => [
            starterOf(s),
            s.technician_name || s.technician_email,
          ]),
        ),
        appliedValues: starterF,
        onToggle: (v) => setStarterF((l) => toggled(l, v)),
        onClear: () => setStarterF([]),
        hint: "Shows only sessions started by the people you pick, among the sessions loaded.",
      },
    ];
  }, [rows, statusF, consentF, starterF]);

  const reset = () => {
    setQ("");
    setStatusF([]);
    setConsentF([]);
    setStarterF([]);
    setHours(0);
  };

  /* The header band, every number from the same list() payload. */
  const stats = useMemo(() => {
    if (!rows) return undefined;
    const active = rows.filter((s) => s.state === "active").length;
    const monday = (() => {
      const now = new Date();
      const back = (now.getDay() + 6) % 7;
      now.setDate(now.getDate() - back);
      now.setHours(0, 0, 0, 0);
      return now.getTime();
    })();
    const week = rows.filter((s) => Date.parse(s.requested_at) >= monday);
    const consented = week.filter((s) => s.consent !== "unattended").length;
    const ended = week.filter((s) => s.ended_at && s.started_at);
    const avgMin =
      ended.length > 0
        ? Math.round(
            ended.reduce(
              (n, s) =>
                n +
                Math.max(
                  0,
                  (Date.parse(s.ended_at!) - Date.parse(s.started_at!)) /
                    60_000,
                ),
              0,
            ) / ended.length,
          )
        : undefined;
    return {
      active,
      week: week.length,
      consented,
      ended: ended.length,
      avgMin,
    };
  }, [rows]);

  const cells = useMemo<StatCell[]>(() => {
    if (!stats) return [];
    const c: StatCell[] = [
      {
        key: "active",
        icon: <Radio aria-hidden="true" />,
        tileTone: "danger",
        value: stats.active,
        label: "active now",
        hint: "Sessions whose screen is shared right now.",
      },
      {
        key: "week",
        icon: <CalendarDays aria-hidden="true" />,
        tileTone: "sky",
        value: stats.week,
        label: "sessions this week",
        hint: "Sessions requested since Monday.",
      },
      {
        key: "avg",
        icon: <Clock aria-hidden="true" />,
        tileTone: "indigo",
        valueLabel: stats.avgMin !== undefined ? `${stats.avgMin} min` : "—",
        label: "average length",
        hint: "The mean length of this week's ended sessions; — until one has ended.",
      },
    ];
    c.push({
      key: "consent",
      icon: <Hand aria-hidden="true" />,
      tileTone: "emerald",
      valueLabel: stats.week > 0 ? `${stats.consented}/${stats.week}` : "—",
      label: "needed the person's OK",
      hint:
        stats.week > 0
          ? "Sessions that asked the person first; the rest ran unattended by policy."
          : "No session this week yet, so there is no share to give.",
    });
    return c;
  }, [stats]);

  const columns = useMemo<LegacyColumnDef<RemoteSession>[]>(
    () => [
      {
        // The device and the person signed in at it (remote-sessions.md);
        // a live session's device opens the session, any other its
        // Device 360.
        id: "device",
        meta: { label: "Device · person" },
        header: "Device · person",
        accessorFn: (s: RemoteSession) => s.hostname.toLowerCase(),
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          const d = osById.get(s.device_id);
          const os = d ? osDisplay(d.OS, d.OSVersion) : undefined;
          const live = s.state === "active";
          return (
            <Link
              to={live ? `/remote/${s.id}` : `/devices/${s.device_id}`}
              className="group/dev flex min-w-0 items-center gap-2.5 text-inherit no-underline"
              title={
                live
                  ? "Opens the live session"
                  : "Opens this device's page (Device 360)"
              }
            >
              {os?.tone ? (
                <span
                  aria-hidden="true"
                  title={`${os.name}${os.detail ? ` · ${os.detail}` : ""}`}
                  className={cn(
                    "inline-flex shrink-0 [&_svg]:size-[18px]",
                    os.tone === "windows"
                      ? "text-(--tile-windows-bg)"
                      : os.tone === "macos"
                        ? "text-foreground"
                        : "text-(--tile-linux-bg)",
                  )}
                >
                  <OsMark os={os.tone} />
                </span>
              ) : null}
              <span className="min-w-0">
                <span className="block truncate text-sm font-semibold text-foreground group-hover/dev:text-link">
                  {s.hostname}
                </span>
                <span className="block truncate text-[12.5px] text-foreground-secondary">
                  {s.local_user || "No one signed in"}
                </span>
              </span>
            </Link>
          );
        },
      },
      {
        // Who asked, and when; the time links to the session (the
        // pre-revamp Asked cell's link), a live one with the red dot.
        id: "asked",
        meta: { label: "Started by" },
        header: "Started by",
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          const live = s.state === "active";
          return (
            <div
              className="flex min-w-0 items-center gap-2.5"
              title={s.technician_email}
            >
              {s.technician_email ? (
                <Avatar
                  email={s.technician_email}
                  className="size-[26px] text-[10.5px] max-[1500px]:hidden"
                />
              ) : null}
              <div className="min-w-0">
                <div className="truncate text-[13px] text-foreground">
                  {s.technician_name || s.technician_email}
                </div>
                <Link
                  to={`/remote/${s.id}`}
                  className="inline-flex items-center gap-1.5 text-[12px] tabular-nums text-foreground-secondary no-underline hover:text-link"
                  title={absoluteTime(s.requested_at)}
                >
                  {live ? (
                    <span
                      aria-hidden="true"
                      className="inline-block size-2 shrink-0 rounded-full bg-tone-danger-dot motion-safe:animate-pulse"
                    />
                  ) : null}
                  {whenWords(s.requested_at)}
                </Link>
              </div>
            </div>
          );
        },
      },
      {
        id: "why",
        meta: { label: "Reason" },
        header: "Reason",
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          return (
            <div className="max-w-[230px] max-[1500px]:max-w-[160px]">
              <span className="block truncate text-foreground" title={s.reason}>
                {s.reason}
              </span>
              {s.ticket || s.unattended ? (
                <div className="text-[12px] text-foreground-secondary">
                  {s.ticket ? <span className="mono">{s.ticket}</span> : null}
                  {s.ticket && s.unattended ? " · " : null}
                  {s.unattended ? "unattended" : null}
                </div>
              ) : null}
            </div>
          );
        },
      },
      {
        id: "answer",
        meta: { label: "Consent" },
        header: "Consent",
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          return (
            <InfoTooltip text={consentHint(s)}>
              <span>
                <StatusChip
                  tone={statusToneOf(consentTone(s.consent))}
                  tabIndex={0}
                >
                  {consentChipLabel(s)}
                </StatusChip>
              </span>
            </InfoTooltip>
          );
        },
      },
      {
        // Where the session is: live, declined, timed out, or ended (with
        // its length and who ended it), or the step it is waiting on.
        id: "ended",
        meta: { label: "Status" },
        header: "Status",
        accessorFn: (s: RemoteSession) => STATUS_ORDER[sessionStatus(s).key],
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          const st = sessionStatus(s);
          const length = sessionLength(s);
          if (st.key === "waiting")
            return (
              <span className="block max-w-[220px] text-[12.5px] text-foreground-secondary">
                {stateLine(s)}
              </span>
            );
          return (
            <div className="flex flex-col gap-0.5">
              <span className="inline-flex items-center gap-2 whitespace-nowrap">
                <StatusChip tone={st.tone}>
                  {st.label}
                  {s.state === "active" && liveLength(s)
                    ? ` ${liveLength(s)}`
                    : ""}
                </StatusChip>
                {length ? (
                  <span className="text-[12.5px] tabular-nums text-foreground-secondary">
                    {length}
                  </span>
                ) : null}
              </span>
              {st.key === "ended" && endedBy(s) ? (
                <span className="text-[12px] text-foreground-secondary">
                  by {endedBy(s)}
                </span>
              ) : null}
            </div>
          );
        },
      },
      {
        id: "used",
        meta: { label: "Used" },
        header: "Used",
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          return s.capabilities_used.length ? (
            <span className="text-[13px]">
              {s.capabilities_used.join(", ")}
            </span>
          ) : (
            <span className="text-foreground-secondary">—</span>
          );
        },
      },
      {
        id: "recording",
        meta: { label: "Recording" },
        header: "Recording",
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          // A session that never started showed nothing to record.
          if (!s.started_at)
            return <span className="text-foreground-secondary">—</span>;
          return (
            <InfoTooltip
              text={
                s.recorded
                  ? "The screen was recorded; the banner told the person."
                  : "Not recorded. Only the activity log is kept."
              }
            >
              <span
                tabIndex={0}
                className="inline-flex cursor-help items-center gap-1.5 text-[13px] text-foreground-secondary"
              >
                {s.recorded ? (
                  <Video
                    size={15}
                    aria-hidden="true"
                    className="text-tone-danger-fg"
                  />
                ) : (
                  <VideoOff
                    size={15}
                    aria-hidden="true"
                    className="text-muted-foreground"
                  />
                )}
                {s.recorded ? "On" : "Off"}
              </span>
            </InfoTooltip>
          );
        },
      },
      {
        // The visible way into the session's page -- rejoin or end a live
        // one, or read the record -- and the session's audit trail.
        id: "open",
        meta: { label: "Open" },
        enableHiding: false,
        header: () => <span className="sr-only">Open</span>,
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          return (
            <div className="flex items-center justify-end gap-1.5">
              {s.state === "active" ? (
                <Button size="sm" asChild>
                  <Link to={`/remote/${s.id}`}>
                    <ScreenShare aria-hidden="true" />
                    Open session
                  </Link>
                </Button>
              ) : (
                <Button size="sm" intent="export" asChild>
                  <Link to={`/remote/${s.id}`}>
                    <ScrollText aria-hidden="true" />
                    View record
                  </Link>
                </Button>
              )}
              <ViewLogButton
                canRead={canReadLog}
                onClick={() => setLogFor(s)}
              />
            </div>
          );
        },
      },
    ],
    [osById, canReadLog],
  );

  const rangeLabel =
    RANGES.find((r) => r.hours === hours)?.label.toLowerCase() ?? "all time";
  const capped = (rows?.length ?? 0) >= LIST_CAP;
  const footerText = rows ? (
    <>
      Showing {filtered.length} of {rows.length}{" "}
      {rows.length === 1 ? "session" : "sessions"} · {rangeLabel}
      {capped
        ? ` · only the newest ${LIST_CAP} are loaded, so older sessions${hours ? " in this range" : ""} are not listed`
        : ""}
    </>
  ) : undefined;

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Remote sessions"
          description={
            everyone
              ? "Help someone at their device. They see a banner with your name and reason, and must accept first unless the device is allowed unattended sessions. Every session in this workspace is listed."
              : "Help someone at their device. They see a banner with your name and reason, and must accept first unless the device is allowed unattended sessions. Your own sessions are listed."
          }
          actions={
            <>
              <InfoTooltip text="Opens Security controls, where remote connect is switched on and off and unattended devices are allowed. Who may connect is set by roles.">
                <Link
                  to="/settings/security"
                  className={buttonVariants({ intent: "configure" })}
                >
                  <Settings2 aria-hidden="true" />
                  Remote policy
                </Link>
              </InfoTooltip>
              {filtered.length === 0 ? (
                // A disabled button takes no pointer events or focus, so the
                // reason goes on a focusable wrapper (as PromoteThroughRings).
                <InfoTooltip text="Nothing to export: no sessions are listed below.">
                  <span
                    tabIndex={0}
                    className="inline-flex"
                    data-slot="export-disabled"
                  >
                    <Button intent="export" disabled>
                      <Download aria-hidden="true" />
                      Export
                    </Button>
                  </span>
                </InfoTooltip>
              ) : (
                <InfoTooltip text="Downloads the sessions listed below as a CSV file, with the filters applied.">
                  <Button
                    intent="export"
                    onClick={() => downloadSessionsCsv(filtered)}
                  >
                    <Download aria-hidden="true" />
                    Export
                  </Button>
                </InfoTooltip>
              )}
            </>
          }
        />
      </motion.div>

      {!capabilityOff && settings.data && !settings.data.enabled ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice tone="info">
            Remote connect is off for this workspace.{" "}
            {session.role === "owner" ? (
              <>
                Turn it on under{" "}
                <Link to="/settings/security">Security controls</Link>.
              </>
            ) : (
              "An owner can turn it on under Security controls."
            )}
          </Notice>
        </motion.div>
      ) : null}

      {device ? (
        <motion.div variants={StaggerChildVariants}>
          <p className="flex items-center gap-2 rounded-lg border border-border bg-card px-4 py-3 text-sm shadow-sm">
            <span className="text-foreground-secondary">One device only.</span>
            <Link to="/remote" className="text-link hover:underline">
              Show every device
            </Link>
          </p>
        </motion.div>
      ) : null}

      <motion.div variants={StaggerChildVariants}>
        {stats ? (
          // The history is still read while remote connect is off, so its
          // figures are known (zeros on a workspace that never used it).
          <StatBand cells={cells} loading={!rows} />
        ) : (
          // The band keeps its place: dashes while nothing is loaded, or
          // when the server would not return the history.
          <StatBand
            cells={DASH_CELLS}
            loading={!capabilityOff && list.loading && !list.data}
          />
        )}
      </motion.div>

      {capabilityOff ? (
        <motion.div variants={StaggerChildVariants}>
          <CapabilityOff owner={session.role === "owner"} />
        </motion.div>
      ) : (
        <motion.div variants={StaggerChildVariants}>
          <StartSessionCard />
        </motion.div>
      )}

      <motion.div variants={StaggerChildVariants} className="min-w-0">
        {/* A failed refresh sits above the rows already on screen, which
            stay (the pre-revamp LoadError); with nothing loaded yet the
            error stands in for the list, with the server's message. */}
        {list.error && rows ? (
          <div className="mb-3">
            <LoadError message={list.error} onRetry={list.reload} stale />
          </div>
        ) : null}
        {list.error && !rows ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <ErrorState
              what="sessions"
              onRetry={list.reload}
              hint={list.error}
            />
          </div>
        ) : list.loading && !list.data ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <div className="p-4 text-sm text-foreground-secondary">
              Loading sessions…
            </div>
          </div>
        ) : rows && rows.length === 0 && !capabilityOff ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <EmptyState
              title="No remote sessions yet."
              hint="A session appears here the moment someone asks to see a screen."
            />
          </div>
        ) : !rows || rows.length === 0 ? null : (
          <DataTable
            columns={columns}
            data={filtered}
            getRowId={(s) => s.id}
            getRowClassName={(s) =>
              s.state === "active"
                ? "bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))] [&>td:first-child]:shadow-[inset_3px_0_0_0_var(--primary)]"
                : undefined
            }
            // Every session on one page, as before the revamp.
            paginate={false}
            search={{
              value: q,
              placeholder: "Filter by device, person or reason…",
              onSearch: setQ,
            }}
            facets={facets}
            onReset={reset}
            resetActive={hours !== 0}
            toolbarEnd={
              <WindowChip
                label="When"
                hours={hours}
                options={RANGES}
                onChange={setHours}
                hint={`Shows only sessions requested in this range, among the newest ${LIST_CAP} the server sends.`}
              />
            }
            footerText={footerText}
            emptyTitle="Nothing matches these filters."
            emptyHint="Widen the range or reset a filter."
            renderRowCard={(s) => {
              const r = s as RemoteSession;
              const st = sessionStatus(r);
              return (
                <div className="flex flex-col gap-1">
                  <div className="flex items-baseline gap-2">
                    <Link
                      to={`/remote/${r.id}`}
                      className="text-sm font-medium text-link hover:underline"
                    >
                      {r.hostname}
                    </Link>
                    <span className="ml-auto">
                      {st.key === "live" ? (
                        <StatusChip tone="danger">Live</StatusChip>
                      ) : st.key === "waiting" ? (
                        <StatusChip tone="neutral">
                          {CONSENT_LABEL[r.consent]}
                        </StatusChip>
                      ) : (
                        <StatusChip tone={st.tone}>
                          {st.label}
                          {r.state === "active" && liveLength(r)
                            ? ` ${liveLength(r)}`
                            : ""}
                        </StatusChip>
                      )}
                    </span>
                  </div>
                  <div className="text-[13px] text-foreground-secondary">
                    {r.local_user || "No one signed in"} ·{" "}
                    {r.technician_name || r.technician_email} ·{" "}
                    {whenWords(r.requested_at)}
                  </div>
                  <div className="text-[12.5px] text-foreground-secondary">
                    {CONSENT_LABEL[r.consent]} ·{" "}
                    {sessionLength(r) ? `${sessionLength(r)} · ` : ""}
                    {r.reason}
                  </div>
                  <div>
                    <ViewLogButton
                      canRead={canReadLog}
                      onClick={() => setLogFor(r)}
                      withLabel
                    />
                  </div>
                </div>
              );
            }}
            className="min-w-0"
          />
        )}
      </motion.div>
      <SessionLogSheet
        session={logFor}
        canRead={canReadLog}
        onClose={() => setLogFor(undefined)}
      />
    </motion.div>
  );
}

/** The consent chip: "Accepted 10:42" on a live session, as the mockup. */
export function consentChipLabel(s: RemoteSession): string {
  const label = CONSENT_LABEL[s.consent];
  if (s.consent === "accepted" && s.state === "active" && s.decided_at) {
    const d = new Date(s.decided_at);
    if (!Number.isNaN(d.getTime()))
      return `${label} ${d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}`;
  }
  return label;
}

const CONSENT_HINT: Record<RemoteConsent, (s: RemoteSession) => string> = {
  accepted: (s) =>
    `${s.local_user || "The person"} accepted the session${s.decided_at ? ` at ${absoluteTime(s.decided_at)}` : ""}.`,
  unattended: () =>
    "This device is tagged server or kiosk, so the remote policy allows sessions without asking; a second person approved it.",
  denied: () => "The person declined; nothing was shared.",
  timed_out: () =>
    "No answer in time, so the request expired and nothing was shared.",
  pending: () =>
    "Waiting for the person at the device to answer; nothing is shared yet.",
  unavailable: () =>
    "Nobody signed in at the device could be asked, so nothing was shared.",
  approval_denied: () =>
    "The second person did not approve this unattended session, so nothing was shared.",
  cancelled: () => "The session was cancelled before it started.",
};

function consentHint(s: RemoteSession): string {
  return CONSENT_HINT[s.consent](s);
}

/** "View log": the session's audit trail in a side sheet; off, with the
 *  reason, for a role that cannot read the audit log. */
function ViewLogButton({
  canRead,
  onClick,
  withLabel,
}: {
  canRead: boolean;
  onClick: () => void;
  withLabel?: boolean;
}) {
  const button = (
    <Button
      size="sm"
      intent="configure"
      variant="secondary"
      aria-label="View log"
      onClick={onClick}
      className={withLabel ? undefined : "px-2"}
    >
      <ListTree aria-hidden="true" />
      <span className={withLabel ? undefined : "hidden min-[1500px]:inline"}>
        View log
      </span>
    </Button>
  );
  return (
    <InfoTooltip
      text={
        canRead
          ? "View log: every step of this session, from request and consent to the end, from the audit log."
          : "View log: the steps of this session from its own times; the full audit trail needs an owner, admin or auditor role."
      }
    >
      {button}
    </InfoTooltip>
  );
}

/** The band's four cells with no figures (remote connect off, or loading). */
const DASH_CELLS: StatCell[] = [
  {
    key: "active",
    icon: <Radio aria-hidden="true" />,
    tileTone: "danger",
    valueLabel: "—",
    label: "active now",
  },
  {
    key: "week",
    icon: <CalendarDays aria-hidden="true" />,
    tileTone: "sky",
    valueLabel: "—",
    label: "sessions this week",
  },
  {
    key: "avg",
    icon: <Clock aria-hidden="true" />,
    tileTone: "indigo",
    valueLabel: "—",
    label: "average length",
  },
  {
    key: "consent",
    icon: <Hand aria-hidden="true" />,
    tileTone: "emerald",
    valueLabel: "—",
    label: "needed the person's OK",
  },
];

/**
 * remote-sessions.html's "Start a session" card. A session is requested
 * from the device it is for (Device 360's Remote control), so the card says
 * so and links to Devices rather than offering a second request form.
 */
function StartSessionCard() {
  return (
    <section
      aria-label="Start a session"
      className="flex flex-col gap-3.5 rounded-xl border border-border bg-card p-5 shadow-sm"
    >
      {/* The header stacks above the button below 640 px (remote-sessions
          .html stacks its header and form on a phone). */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
        <div className="flex min-w-0 flex-1 items-start gap-3 sm:items-center">
          <IconTile tone="indigo">
            <MonitorSmartphone aria-hidden="true" />
          </IconTile>
          <div className="min-w-0 flex-1">
            <h2 className="text-[15px] leading-[22.5px] font-semibold tracking-[-0.01em] text-foreground">
              Start a session
            </h2>
            <p className="text-[13px] text-foreground-secondary">
              The device must be online. Nothing is shared until the person
              accepts, unless the device is tagged server or kiosk and
              unattended sessions are allowed.
            </p>
          </div>
        </div>
        <InfoTooltip text="Opens Devices: choose an online device, then Remote control on its page to send the request.">
          <Link
            to="/devices"
            className={cn(
              buttonVariants({ variant: "default" }),
              "w-full justify-center sm:w-auto",
            )}
          >
            <ScreenShare aria-hidden="true" />
            Choose a device
          </Link>
        </InfoTooltip>
      </div>
      <p className="m-0 flex items-start gap-2.5 rounded-[10px] bg-tone-info-bg px-3 py-2.5 text-[13px] leading-[1.45] text-tone-info-fg">
        <ShieldCheck
          aria-hidden="true"
          className="mt-px size-[17px] shrink-0"
        />
        <span>
          A session starts from its device: open the device and choose Remote
          control. The person sees a banner with your name and reason and{" "}
          <b className="font-semibold">must accept</b> (a server or kiosk device
          allowed unattended sessions does not ask). The banner stays on screen
          for the whole session, and they can end it at any time.
        </span>
      </p>
    </section>
  );
}

/** The sessions shown, as a CSV file the browser downloads. */
function downloadSessionsCsv(rows: RemoteSession[]) {
  const head = [
    "device",
    "person",
    "started_by",
    "requested_at",
    "reason",
    "ticket",
    "consent",
    "state",
    "started_at",
    "ended_at",
    "recorded",
    "session_id",
  ];
  const lines = [
    head.join(","),
    ...rows.map((r) =>
      [
        r.hostname,
        r.local_user,
        r.technician_email,
        r.requested_at,
        r.reason,
        r.ticket,
        r.consent,
        r.state,
        r.started_at,
        r.ended_at,
        r.recorded,
        r.id,
      ]
        // The reason is typed by people, the user and host come from the
        // device: the shared guard.
        .map(csvCell)
        .join(","),
    ),
  ];
  const blob = new Blob([lines.join("\n") + "\n"], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "remote-sessions.csv";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

/** The empty state while the Remote connect capability is switched off. */
function CapabilityOff({ owner }: { owner: boolean }) {
  return (
    <section
      className="flex flex-col items-center gap-3 rounded-xl border border-dashed border-border bg-card p-8 text-center shadow-sm"
      role="status"
      aria-label="Remote connect is switched off"
    >
      <IconTile tone="orange">
        <MonitorOff aria-hidden="true" />
      </IconTile>
      <h2 className="text-base font-semibold text-foreground">
        Remote connect is switched off for this workspace
      </h2>
      <p className="max-w-prose text-sm text-foreground-secondary">
        {owner ? (
          <>
            No session can start until you switch on the Remote connect
            capability under{" "}
            <Link to="/settings/security">Settings › Security controls</Link>,
            and allow remote connect on the same page.
          </>
        ) : (
          <>
            No session can start until the workspace owner switches it on under{" "}
            <Link to="/settings/security">Settings › Security controls</Link>.
            Only the owner can.
          </>
        )}
      </p>
    </section>
  );
}
