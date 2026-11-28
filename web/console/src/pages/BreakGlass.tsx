import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  BellRing,
  Clock3,
  ExternalLink,
  Gavel,
  History,
  Info,
  LifeBuoy,
  ShieldCheck,
  Timer,
} from "lucide-react";
import type { LegacyColumnDef } from "@tanstack/react-table/legacy";
import { api, type BreakGlassGrant, type SessionInfo } from "../lib/api";
import { identityApi } from "../lib/identity";
import { absoluteTime, relativeTime, shortText } from "../lib/format";
import {
  DURATION_CHOICES,
  DEFAULT_MINUTES,
  grantState,
  isQueuedBreakGlass,
  mayRevoke,
  reasonProblem,
} from "../lib/breakGlass";
import { useAsync } from "../lib/useAsync";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { StatusChip } from "@/components/ui/status-chip";
import { IconTile } from "@/components/ui/icon-tile";
import { ToneTile, type ToneTileTone } from "../components/SettingsTile";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { DataTable } from "../components/DataTable";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { Notice } from "../components/ui";
import { cn } from "@/lib/utils";

export const REQUEST_ELEVATION_HINT =
  "Gives you the elevated permissions at once, with no approver, until the time you pick runs out, and every owner is notified. If the owner has turned on the two-person rule, the request is queued instead: a different, step-up-proven owner or admin approves it, and they are told the moment you ask.";
export const END_GRANT_HINT =
  "Asks why, then takes the elevated permissions away from this holder at once, and every owner is notified that it ended.";

/**
 * Break-glass elevation: a time-boxed, reason-required grant of the admin
 * permission set, for the role that holds the least standing power (the
 * analyst). It is the last thing a person on the night shift does, and the
 * first thing the morning shift looks at.
 *
 * The rules the form follows -- a reason of at least 15 characters, at most
 * 120 minutes (the workspace may shorten the ceiling), one live grant per
 * person, no extension -- live in lib/breakGlass.ts and are enforced again
 * by the server; the page only refuses to offer what the server would
 * refuse. Every activation and every ending (the expiry sweep writes it,
 * this page's revoke writes it) is a `break_glass.*` audit row and an alert
 * to the owners; nothing here is silent.
 *
 * The read is itself gated: without breakglass.view a caller sees their own
 * grants and no one else's, and the auditor -- who holds the view but never
 * the request or the revoke -- is the read-only version of this page: the
 * whole list, no actions.
 */
export function BreakGlass({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [reason, setReason] = useState("");
  // The reason is required, but an untouched field is not yet wrong: the
  // message waits until the person has been in the field and left it empty.
  const [reasonTouched, setReasonTouched] = useState(false);
  const [minutes, setMinutes] = useState(DEFAULT_MINUTES);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<
    { tone: "success" | "error" | "warning"; text: string } | undefined
  >();
  const [revoking, setRevoking] = useState<BreakGlassGrant | undefined>();
  const [revokeWhy, setRevokeWhy] = useState("");

  // Ten seconds, like the approvals queue: a live grant counts down, and
  // "expires in a minute" going stale is the one thing this page must not
  // get wrong. The identity read adds the workspace's two-person rule and
  // its shorter ceiling when the caller may read it; owners and admins
  // always can, and for everyone else the cell is hidden rather than guessed.
  const grants = useAsync(() => api.breakGlass(), [], {
    refreshMs: 10_000,
    onUnauthenticated,
  });
  const identity = useAsync(
    () =>
      session.role === "owner" || session.role === "admin"
        ? identityApi.securityIdentity().catch(() => undefined)
        : Promise.resolve(undefined),
    [session.role],
    { onUnauthenticated },
  );
  const owners = useAsync(
    () => api.members().catch(() => []),
    [],
    { onUnauthenticated },
  );
  // Who the server alerts (store PrivilegedUserIDs): every active owner and
  // admin, suspended and removed accounts left out.
  const notified = (owners.data ?? []).filter(
    (o) => (o.role === "owner" || o.role === "admin") && !o.disabled,
  );

  const isAuditor = session.role === "auditor";
  const isOwner = session.role === "owner";
  // The built-in matrix gives breakglass.request to the analyst alone:
  // owners and admins already hold the set an elevation would add, and an
  // auditor is refused by the server. The form therefore stays open to every
  // role except the auditor, and the note below says so for the built-in
  // roles that cannot hold the permission; a custom role could grant it to
  // anyone, and the server's 403 is the answer until one does.

  const request = async () => {
    setBusy(true);
    setMessage(undefined);
    try {
      // The minutes the selected chip shows, never a value the workspace's
      // ceiling has filtered out of the choices.
      const r = await api.breakGlassRequest(reason.trim(), chosenMinutes);
      if (isQueuedBreakGlass(r)) {
        setMessage({
          tone: "success",
          text:
            `Queued: your elevation takes effect only when a different, ` +
            `step-up-proven owner or admin approves it in Change approvals; ` +
            `they were told, and the request stays approvable until ` +
            `${absoluteTime(r.change_approval.expires_at)}.`,
        });
      } else {
        setMessage({
          tone: "success",
          text: `Elevated until ${absoluteTime(r.expires_at)}. The owners were told, and the audit log says so; the grant ends on its own.`,
        });
      }
      setReason("");
      setMinutes(DEFAULT_MINUTES);
      grants.reload();
    } catch (err) {
      // 409: already holds a live grant, and it cannot be extended -- the
      // second window needs a second request. 403: the role does not hold
      // the permission (an auditor never will).
      setMessage({
        tone: "error",
        text:
          err instanceof Error ? err.message : "Could not request elevation",
      });
    } finally {
      setBusy(false);
    }
  };

  const revoke = async () => {
    if (!revoking) return;
    setBusy(true);
    setMessage(undefined);
    try {
      await api.breakGlassRevoke(revoking.id, revokeWhy.trim() || undefined);
      setMessage({
        tone: "warning",
        text: `Ended the grant for ${revoking.user_email}. The audit row says who did it and why.`,
      });
      setRevoking(undefined);
      setRevokeWhy("");
      grants.reload();
    } catch (err) {
      setMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not end the grant",
      });
    } finally {
      setBusy(false);
    }
  };

  const problem = reasonProblem(reason);
  const live = (grants.data ?? []).filter((g) => grantState(g).live);
  // One live grant per user, not per tenant: the 409 the server answers
  // when this person already holds one, which the button refuses up front.
  const myLive = live.find((g) => g.user_id === session.user_id);

  const twoPerson = identity.data?.breakglass_two_person;
  const maxMinutes = identity.data?.breakglass_max_minutes;
  // The workspace may shorten the two-hour ceiling; the choices respect it.
  const durationChoices =
    maxMinutes != null
      ? DURATION_CHOICES.filter((c) => c.minutes <= maxMinutes)
      : DURATION_CHOICES;
  const chosenMinutes = Math.min(minutes, durationChoices[durationChoices.length - 1]?.minutes ?? minutes);

  const yearStart = new Date(new Date().getFullYear(), 0, 1).toISOString();
  const sessionsThisYear = (grants.data ?? []).filter(
    (g) => g.requested_at >= yearStart,
  ).length;

  const cells: StatCell[] = [
    {
      key: "emergency",
      icon: <LifeBuoy aria-hidden="true" />,
      tileTone: live.length ? "orange" : "indigo",
      valueLabel: live.length ? "On" : "Off",
      label: "emergency access",
      hint: live.length
        ? `${live.length} elevation${live.length === 1 ? "" : "s"} is live right now; each one ends on its own.`
        : "No one holds elevated permissions; the request below is the only way in.",
      countUp: false,
    },
  ];
  if (identity.data) {
    cells.push({
      key: "two-person",
      icon: <ShieldCheck aria-hidden="true" />,
      tileTone: twoPerson ? "emerald" : "orange",
      valueLabel: twoPerson ? "On" : "Off",
      label: "two-person rule",
      hint: twoPerson
        ? "A request waits in Change approvals until a second, step-up-proven owner or admin approves it."
        : "A request elevates the requester at once; every owner is still told.",
      countUp: false,
    });
  }
  cells.push({
    key: "year",
    icon: <History aria-hidden="true" />,
    tileTone: "indigo",
    value: sessionsThisYear,
    label: "sessions this year",
    hint: "Every start and end is a break_glass row in the Audit log.",
  });
  // The longest choice the form offers: two hours, or the workspace's
  // shorter limit.
  const longest = durationChoices[durationChoices.length - 1]?.minutes;
  if (longest != null) {
    cells.push({
      key: "longest",
      icon: <Timer aria-hidden="true" />,
      tileTone: "sky",
      valueLabel:
        longest % 60 === 0 ? `${longest / 60} h` : `${longest} min`,
      label: "longest session",
      hint: "A session ends on its own after at most this long and can't be extended; the workspace can set a shorter limit.",
      countUp: false,
    });
  }

  const ended = (grants.data ?? []).filter((g) => !grantState(g).live);

  // Who ended a grant early: their name from the member list the page
  // already reads, never the raw account id.
  const enderName = (id: string | undefined) => memberName(owners.data, id);

  const endedColumns: LegacyColumnDef<BreakGlassGrant>[] = [
    {
      id: "started",
      meta: { label: "Started" },
      enableSorting: false,
      cell: ({ row }) => (
        <span
          className="text-[13px] text-foreground-secondary tabular-nums"
          title={absoluteTime(row.original.requested_at)}
        >
          {relativeTime(row.original.requested_at)}
        </span>
      ),
    },
    {
      id: "who",
      meta: { label: "Who" },
      enableSorting: false,
      cell: ({ row }) => (
        <span className="text-[13px] font-medium">
          {row.original.user_email}
          {row.original.user_id === session.user_id ? " · you" : ""}
        </span>
      ),
    },
    {
      id: "reason",
      meta: { label: "Reason" },
      enableSorting: false,
      cell: ({ row }) => (
        <span
          className="block max-w-[420px] text-[13px] leading-relaxed text-foreground-secondary"
          title={row.original.reason}
        >
          {shortText(row.original.reason, 160)}
        </span>
      ),
    },
    {
      id: "length",
      meta: { label: "Length" },
      enableSorting: false,
      cell: ({ row }) => (
        <span className="text-[13px] text-foreground-secondary tabular-nums">
          {lengthLine(row.original)}
        </span>
      ),
    },
    {
      id: "status",
      meta: { label: "Status" },
      enableSorting: false,
      cell: ({ row }) => {
        const st = grantState(row.original);
        const endedEarly = st.label === "revoked";
        return (
          <StatusChip
            tone={endedEarly ? "neutral" : "neutral"}
            dot
            title={
              endedEarly && row.original.revoked_by
                ? `ended early, by ${enderName(row.original.revoked_by)}`
                : st.label === "expired"
                  ? "ended when the time ran out; the sweep recorded it"
                  : undefined
            }
          >
            {endedEarly ? "Ended early" : st.label === "expired" ? "Expired" : st.label}
          </StatusChip>
        );
      },
    },
    {
      id: "audit",
      meta: { label: "" },
      enableSorting: false,
      cell: () => (
        <InfoTooltip text="Opens the Audit log, where this session's start, end and changes are recorded.">
          <Link
            to="/audit"
            className={buttonVariants({ variant: "ghost", size: "icon-xs" })}
            aria-label="Open in Audit log"
          >
            <ExternalLink aria-hidden="true" />
          </Link>
        </InfoTooltip>
      ),
    },
  ];

  return (
    <>
      <PageHeader
        title="Break-glass"
        description="Time-boxed emergency access when a change can't wait. Everything done with it is recorded in the Audit log, and every owner is told."
        actions={
          <InfoTooltip text="Opens the Audit log, where each start, end and queued decision of emergency access is written.">
            <Link to="/audit" className={buttonVariants({ intent: "export", size: "sm" })}>
              <History aria-hidden="true" />
              Audit log
            </Link>
          </InfoTooltip>
        }
      />

      <div className="mt-4">
        <StatBand cells={cells} />
      </div>

      {live.map((g) => (
        <LiveBanner
          key={g.id}
          grant={g}
          canEnd={mayRevoke(g, session.user_id, isOwner)}
          isAuditor={isAuditor}
          onEnd={() => {
            setRevoking(g);
            setRevokeWhy("");
          }}
        />
      ))}

      {message ? <div className="mt-4"><Notice tone={message.tone}>{message.text}</Notice></div> : null}

      <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
        <section
          className="rounded-lg border border-border bg-card p-5 shadow-sm"
          aria-label="Start emergency access"
        >
          <h2 className="text-[15px] font-semibold">Start emergency access</h2>
          <p className="mt-0.5 text-[13px] text-foreground-secondary">
            Use it only when a change can't wait for a second approver.
          </p>
          {!isAuditor ? (
            <p className="mt-1.5 text-[13px] text-foreground-secondary">
              The admin permission set for up to two hours, minus the acts that
              widen the grant (custom roles, approval settings, break-glass
              administration). It cannot extend itself; a new window is a new
              request.
            </p>
          ) : null}

          {isAuditor ? (
            <div className="mt-4 rounded-lg border border-border bg-muted/40 p-3.5">
              <div className="text-[13px] font-medium">Auditors can see every grant but can't request one.</div>
              <div className="mt-0.5 text-[13px] text-foreground-secondary">
                This form is closed to you; the server refuses an auditor's elevation
                outright.
              </div>
            </div>
          ) : (
            <div className="mt-4 flex flex-col gap-4">
              {isOwner || session.role === "admin" ? (
                <div className="flex items-start gap-2.5 rounded-lg bg-[color-mix(in_srgb,var(--primary)_9%,transparent)] px-3.5 py-3 text-[13px] text-link">
                  <Info aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-link" />
                  <span>
                  You already hold these permissions; break-glass is for analysts.
                  The form stays open because a custom role can grant{" "}
                  <span className="font-mono text-xs">breakglass.request</span>; the
                  server's 403 is the answer until one does.
                  </span>
                </div>
              ) : null}

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="bg-reason">
                  Reason <span className="font-normal text-tone-danger-fg">(required)</span>
                </Label>
                <Textarea
                  id="bg-reason"
                  rows={4}
                  placeholder="What's the emergency, and why can't it wait for a second approver?"
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  onBlur={() => setReasonTouched(true)}
                  aria-invalid={reasonTouched && problem !== undefined}
                />
                <span className="text-[12px] text-muted-foreground">
                  Shown to everyone who is notified, and stored with the session in the
                  Audit log.
                </span>
                {reasonTouched && problem ? (
                  <span className="text-[12.5px] font-medium text-tone-danger-fg">{problem}</span>
                ) : null}
              </div>

              <div className="flex flex-col gap-1.5">
                <span className="text-[13px] font-medium">Duration</span>
                <div
                  className="inline-flex w-fit rounded-lg border border-border bg-muted p-0.5"
                  role="tablist"
                  aria-label="Duration"
                >
                  {durationChoices.map((c) => (
                    <button
                      key={c.minutes}
                      type="button"
                      role="tab"
                      aria-selected={chosenMinutes === c.minutes}
                      onClick={() => setMinutes(c.minutes)}
                      className={cn(
                        "rounded-md px-3.5 py-1.5 text-[13px] font-semibold",
                        chosenMinutes === c.minutes
                          ? "bg-primary text-primary-foreground shadow-sm"
                          : "text-foreground-secondary hover:text-foreground",
                      )}
                    >
                      {c.label}
                    </button>
                  ))}
                </div>
                <span className="text-[12px] text-muted-foreground">
                  Access ends on its own when time runs out; you can end it sooner.
                </span>
              </div>

              <div className="flex flex-col gap-1">
                <span className="text-[13px] font-medium">Notified straight away</span>
                {notified.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-2">
                    {notified.map((o) => (
                        <span
                          key={o.id}
                          className="inline-flex items-center gap-1.5 rounded-full bg-muted px-2.5 py-1 text-[12px] text-foreground-secondary"
                          title={o.email}
                        >
                          <span className="flex size-5 items-center justify-center rounded-full bg-primary/15 text-[10px] font-semibold text-foreground">
                            {(o.email.split("@")[0] ?? o.email).slice(0, 2).toUpperCase()}
                          </span>
                          {o.email.split("@")[0] ?? o.email} ·{" "}
                          {o.role === "owner" ? "Owner" : "Admin"}
                        </span>
                      ))}
                  </div>
                ) : (
                  <span className="text-[13px] text-muted-foreground">
                    Every active owner and admin of this workspace.
                  </span>
                )}
              </div>

              <div className="border-t border-border pt-4">
                <div className="flex flex-wrap items-center gap-3">
                  {/* The two-person rule is only known to those who may read
                      the identity settings (owners and admins). For anyone
                      else the request may elevate at once or be queued, and
                      the hint says both rather than guess. */}
                  <InfoTooltip
                    text={
                      twoPerson === false
                        ? "Elevates you at once; every owner is told and the audit log records it. The time you pick is the ceiling, not a promise to use it all."
                        : REQUEST_ELEVATION_HINT
                    }
                  >
                    <Button
                      type="button"
                      intent="primary"
                      disabled={busy || !!problem || !!myLive}
                      onClick={() => void request()}
                    >
                      <LifeBuoy aria-hidden="true" />
                      {busy
                        ? "Working…"
                        : twoPerson
                          ? "Ask for emergency access"
                          : twoPerson === false
                            ? "Start emergency access"
                            : "Request emergency access"}
                    </Button>
                  </InfoTooltip>
                  {myLive ? (
                    <span className="text-[12.5px] font-medium text-tone-danger-fg">
                      One session at a time: you already hold a live grant until{" "}
                      {absoluteTime(myLive.expires_at)}; end it before starting another.
                    </span>
                  ) : null}
                </div>
              </div>
            </div>
          )}
        </section>

        <section
          className="h-fit rounded-lg border border-border bg-card p-5 shadow-sm"
          aria-label="What happens in a session"
        >
          <h2 className="text-[15px] font-semibold">What happens in a session</h2>
          <p className="mt-0.5 text-[13px] text-foreground-secondary">
            The same rules every time.
          </p>
          <ul className="m-0 mt-3 flex list-none flex-col divide-y divide-border p-0">
            <SessionRow
              tone="warn"
              icon={<Gavel aria-hidden="true" />}
              title="You act with admin permissions"
              text="The holder gets the admin permission set until the time runs out or it is ended. It can't extend itself, and it can't grant the elevation to anyone else."
            />
            <SessionRow
              tone="indigo"
              icon={<History aria-hidden="true" />}
              title="Everything is audited"
              text="The start and the end are break_glass rows in the Audit log, with your reason; every change made with the elevation carries the grant."
            />
            <SessionRow
              tone="primary"
              icon={<BellRing aria-hidden="true" />}
              title="Everyone is told"
              text="Every owner is told when it starts and when it ends, and can end it early from this page."
            />
            <SessionRow
              tone="ok"
              icon={<Clock3 aria-hidden="true" />}
              title="It ends on time"
              text="After the time you picked (at most two hours, or the workspace's shorter limit). It can't be extended; start a new session with a new reason."
            />
          </ul>
        </section>
      </div>

      {revoking ? (
        <ConfirmEnd
          grant={revoking}
          why={revokeWhy}
          busy={busy}
          onWhy={setRevokeWhy}
          onEnd={() => void revoke()}
          onCancel={() => setRevoking(undefined)}
        />
      ) : null}

      <section className="mt-6" aria-label="History">
        <div className="mb-2.5 flex items-baseline justify-between gap-2">
          <h2 className="text-[13px] font-semibold text-foreground-secondary">
            History
          </h2>
          <span className="text-[12px] text-muted-foreground">
            {isOwner
              ? "Every grant in the workspace. You may end any of them; the holder may end their own."
              : isAuditor
                ? "Every grant in the workspace, read-only: the auditor's view of it."
                : "Your own grants."}
          </span>
        </div>
        {/* The table brings its own card; the other states get one here. */}
        <div
          className={
            grants.data && !grants.error && ended.length > 0
              ? undefined
              : "overflow-hidden rounded-lg border border-border bg-card shadow-sm"
          }
        >
        {grants.loading && !grants.data ? (
          <div className="p-5">
            <BlockSkeleton rows={3} />
          </div>
        ) : grants.error ? (
          <div className="p-5">
            <ErrorState what="break-glass" hint={grants.error} onRetry={grants.reload} />
          </div>
        ) : ended.length === 0 ? (
          <EmptyState
            title="No emergency access has been used."
            hint="That's good. A session shows up here the moment one is requested."
          />
        ) : (
          <DataTable
            columns={endedColumns}
            data={ended.slice(0, 10)}
            getRowId={(r) => r.id}
            paginate={false}
            renderRowCard={(row) => (
              <EndedCardRow g={row} ender={enderName(row.revoked_by)} />
            )}
          />
        )}
        </div>
        <p className="px-1 pt-3 text-[13px] text-muted-foreground">
          {ended.length} session{ended.length === 1 ? "" : "s"}
          {ended.length > 10 ? " · the newest 10 shown" : ""} · every one is in
          the Audit log.
          {grants.data && live.length === 0 ? " No one is elevated right now." : ""}
        </p>
      </section>
    </>
  );
}

/* --- The live banner: who, why, how much time is left --------------------- */

function LiveBanner({
  grant,
  canEnd,
  isAuditor,
  onEnd,
}: {
  grant: BreakGlassGrant;
  canEnd: boolean;
  isAuditor: boolean;
  onEnd: () => void;
}) {
  const [now, setNow] = useState(() => Date.now());
  // The countdown is computed from the grant's own deadline every second;
  // a poll that comes back with the same deadline must not jump it.
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  const total = new Date(grant.expires_at).getTime() - new Date(grant.requested_at).getTime();
  const remaining = Math.max(0, new Date(grant.expires_at).getTime() - now);
  const share = total > 0 ? remaining / total : 0;
  const mm = Math.floor(remaining / 60_000);
  const hh = Math.floor(mm / 60);
  const countdown = `${hh}:${String(mm % 60).padStart(2, "0")}:${String(Math.floor((remaining % 60_000) / 1000)).padStart(2, "0")}`;

  return (
    <div
      role="status"
      aria-live="polite"
      className="mt-4 rounded-lg border border-tone-danger-dot/35 bg-tone-danger-bg p-4"
    >
      <div className="grid gap-4 md:grid-cols-[44px_minmax(0,1fr)_auto] md:items-center">
        <IconTile tone="orange">
          <LifeBuoy aria-hidden="true" />
        </IconTile>
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span
              aria-hidden="true"
              className="size-2.5 rounded-full bg-tone-danger-dot motion-safe:animate-pulse"
            />
            <span className="text-[15px] font-semibold">Emergency access is on</span>
          </div>
          <p className="mt-1 text-[13px] text-foreground-secondary">
            <strong>{grant.user_email}</strong> has admin permissions until{" "}
            {new Date(grant.expires_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
            {" · started "}
            {relativeTime(grant.requested_at)}
            {grant.client_ip ? ` · from ${grant.client_ip}` : ""}
          </p>
          <p className="text-[13px] text-foreground-secondary">
            Reason: {shortText(grant.reason, 120)}
          </p>
        </div>
        <div className="flex flex-col items-end gap-2 md:min-w-[180px]">
          <div className="text-right">
            <div className="font-mono text-[26px] font-semibold tabular-nums leading-none text-foreground">
              {countdown}
            </div>
            <div className="text-[12px] text-foreground-secondary">
              left · ends {new Date(grant.expires_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
            </div>
            <div
              className="mt-1.5 h-1 w-[140px] overflow-hidden rounded-full bg-tone-danger-dot/15"
              role="progressbar"
              aria-label="Time left in this session"
              aria-valuenow={Math.round(share * 100)}
              aria-valuemin={0}
              aria-valuemax={100}
            >
              <div
                className="h-full rounded-full bg-tone-danger-dot transition-[width]"
                style={{ width: `${share * 100}%` }}
              />
            </div>
          </div>
          <div className="flex w-full flex-wrap gap-2 md:justify-end">
            <InfoTooltip text="Opens the Audit log, where the changes made with this grant are recorded.">
              <Link
                to="/audit"
                className={buttonVariants({ size: "sm" })}
              >
                View changes
              </Link>
            </InfoTooltip>
            {!isAuditor && canEnd ? (
              <InfoTooltip text={END_GRANT_HINT}>
                <Button type="button" size="sm" intent="danger" onClick={onEnd}>
                  End now
                </Button>
              </InfoTooltip>
            ) : null}
          </div>
        </div>
      </div>
    </div>
  );
}

function lengthLine(g: BreakGlassGrant): string {
  const started = new Date(g.requested_at).getTime();
  const end = g.revoked_at ? new Date(g.revoked_at).getTime() : new Date(g.expires_at).getTime();
  const ms = Math.max(0, Math.min(end, Date.now()) - started);
  const minutes = Math.round(ms / 60_000);
  const text =
    minutes < 60
      ? `${minutes} min`
      : `${Math.floor(minutes / 60)} h ${minutes % 60 ? `${minutes % 60} min` : ""}`.trim();
  const full = Math.round((new Date(g.expires_at).getTime() - started) / 60_000);
  return g.revoked_at
    ? `${text} of ${full >= 60 ? `${Math.floor(full / 60)} h` : `${full} min`}`
    : text;
}

/** The inline reason, the way every destructive act in this console confirms. */
function ConfirmEnd({
  grant,
  why,
  busy,
  onWhy,
  onEnd,
  onCancel,
}: {
  grant: BreakGlassGrant;
  why: string;
  busy: boolean;
  onWhy: (why: string) => void;
  onEnd: () => void;
  onCancel: () => void;
}) {
  return (
    <form
      className="mt-4 rounded-lg border border-tone-danger-dot/40 bg-tone-danger-bg p-4"
      aria-label="Confirm ending the grant"
      onSubmit={(e) => {
        e.preventDefault();
        if (!busy) onEnd();
      }}
    >
      <strong className="text-sm">End the grant for {grant.user_email}?</strong>
      <p className="mt-0.5 text-[13px] text-foreground-secondary">
        They lose the elevated permissions at once, mid-task. The audit row
        records why.
      </p>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Input
          value={why}
          onChange={(e) => onWhy(e.target.value)}
          placeholder="Why ending it now?"
          aria-label="Reason"
          className="max-w-md"
        />
        <Button
          type="submit"
          intent="danger"
          size="sm"
          disabled={busy}
        >
          {busy ? "Working…" : "End grant"}
        </Button>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={onCancel}
          disabled={busy}
        >
          Keep
        </Button>
      </div>
    </form>
  );
}

function SessionRow({
  tone,
  icon,
  title,
  text,
}: {
  tone: ToneTileTone;
  icon: React.ReactNode;
  title: string;
  text: string;
}) {
  return (
    <li className="flex items-start gap-3 py-3 first:pt-1">
      <ToneTile tone={tone} size="sm">
        {icon}
      </ToneTile>
      <div className="min-w-0">
        <div className="text-[13.5px] leading-[1.5] font-semibold">{title}</div>
        <div className="text-[13px] leading-[1.5] text-foreground-secondary">{text}</div>
      </div>
    </li>
  );
}

/** The phone view of a history row. */
/** A member's name for a sentence: display name, else the email's local
 *  part, else "someone" (an id that is no longer, or never was, listed). */
function memberName(
  members: readonly { id: string; email: string; display_name?: string }[] | undefined,
  id: string | undefined,
): string {
  const m = id ? members?.find((x) => x.id === id) : undefined;
  if (!m) return "someone";
  return m.display_name || m.email.split("@")[0] || m.email;
}

function EndedCardRow({ g, ender }: { g: BreakGlassGrant; ender: string }) {
  const st = grantState(g);
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-baseline gap-2">
        <span className="text-[13px] font-medium">{g.user_email}</span>
        <StatusChip tone="neutral" dot>
          {st.label === "revoked" ? "Ended early" : st.label === "expired" ? "Expired" : st.label}
        </StatusChip>
        <span className="ml-auto text-[12px] text-muted-foreground tabular-nums">
          {relativeTime(g.requested_at)}
        </span>
      </div>
      <div className="text-[12.5px] text-foreground-secondary" title={g.reason}>
        {shortText(g.reason, 90)}
      </div>
      <div className="text-[12px] text-foreground-secondary tabular-nums">
        {lengthLine(g)} · {st.label === "revoked" ? `by ${g.revoked_by ? ender : "an owner"}` : "the sweep ended it"}
      </div>
      <div className="flex justify-end">
        <Link
          to="/audit"
          className="text-[12px] font-medium text-link underline-offset-2 hover:underline"
        >
          In the Audit log →
        </Link>
      </div>
    </div>
  );
}

// A tiny Label helper: the S2 label primitive with the S2 text sizes.
function Label({
  htmlFor,
  children,
  ...rest
}: React.ComponentProps<"label">) {
  return (
    <label
      htmlFor={htmlFor}
      {...rest}
      className="text-[13px] font-medium text-foreground"
    >
      {children}
    </label>
  );
}
