import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  CalendarDays,
  Clock,
  Download,
  Hand,
  MonitorOff,
  MonitorSmartphone,
  Settings2,
  ScreenShare,
  ScrollText,
  Video,
  VideoOff,
} from "lucide-react";
import { motion } from "motion/react";
import type { LegacyColumnDef } from "@tanstack/react-table/legacy";
import type { SessionInfo } from "../lib/api";
import {
  CONSENT_LABEL,
  consentTone,
  endedBy,
  isCapabilityOff,
  remoteApi,
  sessionLength,
  stateLine,
  type RemoteSession,
} from "../lib/remote";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { itOpsApi } from "../lib/itOps";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { DataTable } from "../components/DataTable";
import { InfoTooltip } from "../components/InfoTooltip";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { IconTile } from "@/components/ui/icon-tile";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { Avatar, LoadError, Notice } from "../components/ui";
import { Button, buttonVariants } from "@/components/ui/button";
import { csvCell } from "../lib/csv";

/**
 * Remote sessions: every session asked for, whatever became of it -- who,
 * which device, why, what the person answered, what was used and for how
 * long. Owners, administrators and auditors see everyone's; a technician
 * sees their own. The audit log holds the same record.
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
  const capabilityOff =
    list.data === "capability_off" ||
    caps.data?.capabilities.find((c) => c.name === "remote_connect")
      ?.enabled === false;
  const rows = Array.isArray(list.data) ? list.data : undefined;
  const everyone =
    session.role === "owner" ||
    session.role === "admin" ||
    session.role === "auditor";
  const stagger = useStaggerContainer();
  // A local filter: device, person or reason. The list itself is the server's
  // scoped history; nothing here changes what is fetched.
  const [q, setQ] = useState("");
  const filtered = useMemo(() => {
    if (!rows) return [];
    const needle = q.trim().toLowerCase();
    if (!needle) return rows;
    return rows.filter((s) =>
      `${s.hostname} ${s.technician_name} ${s.technician_email} ${s.reason}`
        .toLowerCase()
        .includes(needle),
    );
  }, [rows, q]);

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
            ) /
              ended.length,
          )
        : undefined;
    return { active, week: week.length, consented, ended: ended.length, avgMin };
  }, [rows]);

  const cells = useMemo<StatCell[]>(() => {
    if (!stats) return [];
    const c: StatCell[] = [
      {
        key: "active",
        icon: <Video aria-hidden="true" />,
        tileTone: "orange",
        value: stats.active,
        label: "live now",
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
        hint:
          "The mean length of this week's ended sessions; — until one has ended.",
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
        // The device and the person signed in at it (remote-sessions.md).
        id: "device",
        meta: { label: "Device · person" },
        header: "Device · person",
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          return (
            <div className="min-w-0">
              <div className="truncate text-sm font-semibold text-foreground">
                {s.hostname}
              </div>
              <div className="truncate text-[12.5px] text-foreground-secondary">
                {s.local_user || "No one signed in"}
              </div>
            </div>
          );
        },
      },
      {
        // Who asked, and when; a live session's time carries the red dot.
        id: "asked",
        meta: { label: "Started by" },
        header: "Started by",
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          const live = s.state === "active";
          return (
            <div className="flex min-w-0 items-center gap-2.5">
              {s.technician_email ? (
                <Avatar email={s.technician_email} />
              ) : null}
              <div className="min-w-0">
                <div className="truncate text-[13.5px] text-foreground">
                  {s.technician_name || s.technician_email}
                </div>
                <div
                  className="inline-flex items-center gap-1.5 text-[12px] tabular-nums text-foreground-secondary"
                  title={absoluteTime(s.requested_at)}
                >
                  {live ? (
                    <span
                      aria-hidden="true"
                      className="inline-block size-2 shrink-0 rounded-full bg-tone-danger-dot motion-safe:animate-pulse"
                    />
                  ) : null}
                  {relativeTime(s.requested_at)}
                </div>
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
            <div className="max-w-[300px]">
              <span className="line-clamp-1 text-foreground" title={s.reason}>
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
            <InfoTooltip
              text={
                s.consent === "accepted"
                  ? `${s.local_user || "The person"} allowed the session.`
                  : s.consent === "unattended"
                    ? "This device is tagged server or kiosk, so the remote policy allows sessions without asking."
                    : s.consent === "denied"
                      ? "The person declined; nothing was shared."
                      : s.consent === "timed_out"
                        ? "No answer in time, so the request expired and nothing was shared."
                        : s.consent === "pending"
                          ? "Waiting for the person at the device to answer; nothing is shared yet."
                          : s.consent === "unavailable"
                            ? "Nobody signed in at the device could be asked, so nothing was shared."
                            : s.consent === "approval_denied"
                              ? "The second person did not approve this unattended session, so nothing was shared."
                              : "The session was cancelled before it started."
              }
            >
              <span>
                <StatusChip
                  tone={statusToneOf(consentTone(s.consent))}
                  tabIndex={0}
                >
                  {CONSENT_LABEL[s.consent]}
                </StatusChip>
              </span>
            </InfoTooltip>
          );
        },
      },
      {
        // Where the session is: live, or ended (with its length and who
        // ended it), or the step it is waiting on.
        id: "ended",
        meta: { label: "Status" },
        header: "Status",
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          const length = sessionLength(s);
          if (s.state === "active")
            return (
              <StatusChip tone="danger">Live</StatusChip>
            );
          if (s.ended_at)
            return (
              <div className="flex flex-col gap-0.5">
                <span className="inline-flex items-center gap-2">
                  <StatusChip tone="neutral">Ended</StatusChip>
                  {length ? (
                    <span className="text-[12.5px] tabular-nums text-foreground-secondary">
                      {length}
                    </span>
                  ) : null}
                </span>
                {endedBy(s) ? (
                  <span className="text-[12px] text-foreground-secondary">
                    by {endedBy(s)}
                  </span>
                ) : null}
              </div>
            );
          return (
            <span className="block max-w-[220px] text-[12.5px] text-foreground-secondary">
              {stateLine(s)}
            </span>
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
            <span className="text-[13px]">{s.capabilities_used.join(", ")}</span>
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
          return (
            <span className="inline-flex items-center gap-1.5 text-[13px] text-foreground-secondary">
              {s.recorded ? (
                <Video
                  size={14}
                  aria-hidden="true"
                  className="text-tone-danger-fg"
                />
              ) : (
                <VideoOff size={14} aria-hidden="true" />
              )}
              {s.recorded ? "On" : "Off"}
            </span>
          );
        },
      },
      {
        // The visible way into the session's page: rejoin or end a live
        // one, or read the record (the whole row links there too).
        id: "open",
        meta: { label: "Open" },
        header: () => <span className="sr-only">Open</span>,
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          return s.state === "active" ? (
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
          );
        },
      },
    ],
    [],
  );

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Remote sessions"
          description={
            everyone
              ? "Every remote connect session in this workspace, with the person's answer."
              : "Your remote connect sessions, with each person's answer."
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
                  <span tabIndex={0} className="inline-flex" data-slot="export-disabled">
                    <Button intent="export" disabled>
                      <Download aria-hidden="true" />
                      Export
                    </Button>
                  </span>
                </InfoTooltip>
              ) : (
                <InfoTooltip text="Downloads the sessions listed below as a CSV file, with the filter applied.">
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
        {stats && !capabilityOff ? (
          <StatBand cells={cells} loading={!rows} />
        ) : (
          // The band keeps its place: dashes while nothing is loaded or
          // remote connect is off.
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
            <EmptyState title="No remote sessions yet." hint="A session appears here the moment someone asks to see a screen." />
          </div>
        ) : !rows || rows.length === 0 ? null : (
          <DataTable
            columns={columns}
            data={filtered}
            getRowId={(s) => s.id}
            // Each row opens its session: rejoin, end, or read the record
            // (the pre-revamp Asked cell's link).
            getRowLink={(s) => `/remote/${s.id}`}
            // Every session on one page, as before the revamp.
            paginate={false}
            search={{
              value: q,
              placeholder: "Filter by device, person or reason…",
              onSearch: setQ,
            }}
            renderRowCard={(s) => {
              const r = s as RemoteSession;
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
                      {r.state === "active" ? (
                        <StatusChip tone="danger">
                          Live
                        </StatusChip>
                      ) : (
                        <StatusChip tone="neutral">
                          {CONSENT_LABEL[r.consent]}
                        </StatusChip>
                      )}
                    </span>
                  </div>
                  <div className="text-[13px] text-foreground-secondary">
                    {r.local_user || "No one signed in"} ·{" "}
                    {r.technician_name || r.technician_email} ·{" "}
                    {relativeTime(r.requested_at)}
                  </div>
                  <div className="text-[12.5px] text-foreground-secondary">
                    {sessionLength(r) ? `${sessionLength(r)} · ` : ""}
                    {r.reason}
                  </div>
                </div>
              );
            }}
            className="min-w-0"
          />
        )}
      </motion.div>
    </motion.div>
  );
}

/** The band's four cells with no figures (remote connect off, or loading). */
const DASH_CELLS: StatCell[] = [
  { key: "active", icon: <Video aria-hidden="true" />, tileTone: "orange", valueLabel: "—", label: "live now" },
  { key: "week", icon: <CalendarDays aria-hidden="true" />, tileTone: "sky", valueLabel: "—", label: "sessions this week" },
  { key: "avg", icon: <Clock aria-hidden="true" />, tileTone: "indigo", valueLabel: "—", label: "average length" },
  { key: "consent", icon: <Hand aria-hidden="true" />, tileTone: "emerald", valueLabel: "—", label: "needed the person's OK" },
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
      className="rounded-xl border border-border bg-card p-5 shadow-sm"
    >
      <div className="flex flex-wrap items-center gap-3">
        <IconTile tone="sky">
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
        <Link to="/devices" className={buttonVariants({ variant: "default" })}>
          <ScreenShare aria-hidden="true" />
          Choose a device
        </Link>
      </div>
      <p className="mt-4 mb-0 rounded-[10px] bg-tone-info-bg px-4 py-3 text-[13px] leading-relaxed text-tone-info-fg">
        A session starts from its device: open the device and choose Remote
        control. The person sees a banner with your name and reason and must
        accept (a server or kiosk device allowed unattended sessions does not
        ask); the banner stays on screen for the whole session and they can
        end it at any time.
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
            <Link to="/settings/security">Settings › Security controls</Link>
            , and allow remote connect on the same page.
          </>
        ) : (
          <>
            No session can start until the workspace owner switches it on
            under{" "}
            <Link to="/settings/security">Settings › Security controls</Link>.
            Only the owner can.
          </>
        )}
      </p>
    </section>
  );
}
