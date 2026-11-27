import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Clock, MonitorOff, Video, Users2 } from "lucide-react";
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
import { cn } from "@/lib/utils";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { LoadError, Notice } from "../components/ui";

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
        icon: <Clock aria-hidden="true" />,
        tileTone: "indigo",
        value: stats.week,
        label: "sessions this week",
        hint: "Sessions requested since Monday.",
      },
      {
        key: "avg",
        icon: <Users2 aria-hidden="true" />,
        tileTone: "sky",
        valueLabel: stats.avgMin !== undefined ? `${stats.avgMin} min` : "—",
        label: "average length",
        hint:
          "The mean length of this week's ended sessions; — until one has ended.",
      },
    ];
    if (stats.week > 0)
      c.push({
        key: "consent",
        icon: <Video aria-hidden="true" />,
        tileTone: "emerald",
        valueLabel: `${stats.consented}/${stats.week}`,
        label: "needed the person's OK",
        hint: "Sessions that asked the person first; the rest ran unattended by policy.",
      });
    return c;
  }, [stats]);

  const columns = useMemo<LegacyColumnDef<RemoteSession>[]>(
    () => [
      {
        id: "asked",
        meta: { label: "Asked" },
        header: "Asked",
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          const live = s.state === "active";
          return (
            <span
              className={cn(
                "inline-flex items-center gap-2 tabular-nums",
                live ? "bg-tone-danger-bg rounded-md px-2 py-1" : "text-foreground-secondary",
              )}
              title={absoluteTime(s.requested_at)}
            >
              {live ? (
                <span
                  aria-hidden="true"
                  className="inline-block size-2 shrink-0 rounded-full bg-tone-danger-dot motion-safe:animate-pulse"
                />
              ) : null}
              {relativeTime(s.requested_at)}
            </span>
          );
        },
      },
      {
        id: "device",
        meta: { label: "Device" },
        header: "Device",
        cell: ({ row }) => (
          <span className="text-sm font-medium text-foreground">
            {(row.original as RemoteSession).hostname}
          </span>
        ),
      },
      {
        id: "technician",
        meta: { label: "Technician" },
        header: "Technician",
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          return s.technician_name || s.technician_email;
        },
      },
      {
        id: "why",
        meta: { label: "Why" },
        header: "Why",
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          return (
            <div className="max-w-[280px]">
              <span className="line-clamp-1" title={s.reason}>
                {s.reason}
              </span>
              {s.ticket ? (
                <span className="mono text-[12px] text-foreground-secondary">
                  {s.ticket}
                </span>
              ) : null}
              {s.unattended ? (
                <span className="text-[12.5px] text-foreground-secondary">
                  {" "}· unattended
                </span>
              ) : null}
            </div>
          );
        },
      },
      {
        id: "answer",
        meta: { label: "Answer" },
        header: "Answer",
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          return (
            <span className="inline-flex flex-col gap-0.5">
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
              {s.local_user ? (
                <span className="text-[12.5px] text-foreground-secondary">
                  {s.local_user}
                </span>
              ) : null}
            </span>
          );
        },
      },
      {
        id: "length",
        meta: { label: "Length" },
        header: "Length",
        cell: ({ row }) => (
          <span className="tabular-nums text-foreground-secondary">
            {sessionLength(row.original as RemoteSession) || "—"}
          </span>
        ),
      },
      {
        id: "used",
        meta: { label: "Used" },
        header: "Used",
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          return s.capabilities_used.length ? (
            s.capabilities_used.join(", ")
          ) : (
            <span className="text-foreground-secondary">—</span>
          );
        },
      },
      {
        id: "ended",
        meta: { label: "Ended by" },
        header: "Ended by",
        cell: ({ row }) => {
          const s = row.original as RemoteSession;
          return s.ended_at ? (
            <span className="text-foreground-secondary">
              {endedBy(s) || "—"}
            </span>
          ) : (
            <span className="text-foreground-secondary">
              {stateLine(s)}
            </span>
          );
        },
      },
    ],
    [],
  );

  return (
    <motion.div {...stagger} className="flex flex-col gap-4">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Remote sessions"
          description={
            everyone
              ? "Every remote connect session in this workspace, with the person's answer."
              : "Your remote connect sessions, with each person's answer."
          }
        />
      </motion.div>

      {capabilityOff ? (
        <motion.div variants={StaggerChildVariants}>
          <CapabilityOff owner={session.role === "owner"} />
        </motion.div>
      ) : null}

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
        ) : null}
      </motion.div>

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

/** The empty state while the Remote connect capability is switched off. */
function CapabilityOff({ owner }: { owner: boolean }) {
  return (
    <section
      className="flex flex-col items-center gap-3 rounded-lg border border-dashed border-border bg-card p-8 text-center shadow-sm"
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
