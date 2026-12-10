import { Fragment, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  Check,
  CircleCheck,
  CircleX,
  Clock3,
  GitPullRequest,
  History,
  Hourglass,
  Undo2,
  X,
} from "lucide-react";
import type { LegacyColumnDef } from "@tanstack/react-table/legacy";
import {
  api,
  type ChangeApproval,
  type ChangeAction,
  type SessionInfo,
} from "../lib/api";
import {
  absoluteTime,
  dayLabel,
  humanize,
  relativeTime,
  shortText,
} from "../lib/format";
import {
  ACTION_LABEL,
  CHANGE_ACTIONS,
  HISTORY_STATUSES,
  decisionLabel,
  endedAt,
  isDecidable,
  mayApproveAction,
  autoElevationLine,
  paramsLine,
  statusTone,
} from "../lib/changeApprovals";
import { ApiError, policyApi, type SimulationResult } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { Button, buttonVariants } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Label } from "@/components/ui/label";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { DataTable } from "../components/DataTable";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import { Notice } from "../components/ui";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { cn } from "@/lib/utils";
import { Lock } from "lucide-react";
import { Segmented } from "../components/ui";
import {
  approverChannels,
  changePolicyApi,
  expiryLabel,
  type ChangePolicyRead,
} from "../lib/api-p8";

/**
 * Two-person change approval: a tenant can require a second, different
 * person to confirm four sensitive actions -- turning enforcement off,
 * changing retention, changing the billing plan, publishing policies (an
 * emergency publish always needs one). In the default mode
 * ("direct") nothing lands here; the covered handlers behave as before.
 *
 * The queue a decider works: pending rows, the two-distinct-approvers
 * rule (the requester cannot decide their own row), a decision with a
 * reason, and the settings that put an action behind two people in the
 * first place -- with the server's own warning that two-person approval on
 * the panic button delays the panic button.
 *
 * The expiry is the workspace's own window (24 h unless it chose 72 h or
 * 7 d, gaps-p8 GC6): a pending request nobody acts on lapses then, and the
 * queue shows each one's own deadline.
 */
export function ChangeApprovals({
  session,
  onUnauthenticated,
  embedded = false,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
  embedded?: boolean;
}) {
  const [error, setError] = useState<string | undefined>();
  const [done, setDone] = useState<string | undefined>();
  // CA-1: Cancel request asks first, and sends once however often it is
  // clicked (a second POST used to come back as a red "already decided").
  const [cancelTarget, setCancelTarget] = useState<ChangeApproval>();
  const [cancelling, setCancelling] = useState(false);
  const cancelInFlight = useRef(false);
  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({});
  const [openId, setOpenId] = useState<string>();

  // One request for every status, like the incident tabs: pending and
  // decided are split client-side, so a decision moves a row between the two
  // without the tabs drifting apart. Ten seconds, like the approval queue:
  // a pending row expires on the server's own clock, and the queue a
  // decider is working must feel live.
  const all = useAsync(() => api.changeApprovals(), [], {
    refreshMs: 10_000,
    onUnauthenticated,
  });
  // gaps-p8 (GC6): the workspace's approval rules.
  const policy = useAsync(
    () => changePolicyApi.get().catch(() => undefined),
    [],
    {
      onUnauthenticated,
    },
  );
  const expiry = expiryLabel(policy.data?.policy.expiry_hours ?? 24);

  const pendingRows = (all.data ?? []).filter((a) => a.status === "pending");
  // History: every decision, and the requests the server expired unanswered.
  const decidedRows = (all.data ?? [])
    .filter((a) => HISTORY_STATUSES.includes(a.status))
    .sort((a, b) => (endedAt(b) ?? "").localeCompare(endedAt(a) ?? ""));

  // An auditor decides nothing -- except an Owner/Admin grant, which any
  // other member of the workspace may approve (round 4; the server's
  // may_approve says so per row).
  const canDecide = session.role !== "auditor";

  const mineCount = pendingRows.filter(
    (a) => a.requested_by === session.user_id,
  ).length;
  const oldestWaiting = pendingRows.length
    ? pendingRows.reduce(
        (m, a) => (a.requested_at < m ? a.requested_at : m),
        pendingRows[0]!.requested_at,
      )
    : undefined;
  const now = new Date();
  const monthAgo = new Date(now.getTime() - 30 * 24 * 3600_000);
  const in30d = decidedRows.filter((a) => {
    const at = endedAt(a);
    return at !== undefined && new Date(at) >= monthAgo;
  });
  const approved30 = in30d.filter((a) => a.status === "approved").length;
  const applyFailed30 = in30d.filter(
    (a) => a.status === "approved_apply_failed",
  ).length;
  const rejectedExpired30 = in30d.filter(
    (a) => a.status === "denied" || a.status === "expired",
  ).length;

  const cells: StatCell[] = [
    {
      key: "waiting",
      icon: <Hourglass aria-hidden="true" />,
      tileTone: pendingRows.length ? "warn" : "ok",
      value: pendingRows.length,
      label:
        pendingRows.length > 0
          ? `waiting${mineCount > 0 ? ` · ${mineCount} ${mineCount === 1 ? "is" : "are"} yours` : ""}`
          : "waiting",
      hint: "Changes that still need a second, different person to decide. Yours are marked.",
    },
    {
      key: "oldest",
      icon: <Clock3 aria-hidden="true" />,
      tileTone: "neutral",
      valueLabel: oldestWaiting ? waitedFor(oldestWaiting) : "—",
      label: oldestWaiting ? "oldest waiting" : "no one is waiting",
      hint: oldestWaiting
        ? `The request at the back of the queue; every one expires on its own ${expiry} clock.`
        : "Nothing is in the queue, so there is no waiting time to report.",
      countUp: false,
    },
    {
      key: "approved",
      icon: <CircleCheck aria-hidden="true" />,
      tileTone: "ok",
      value: approved30 + applyFailed30,
      label: `approved in 30 days${applyFailed30 ? ` · ${applyFailed30} apply failed` : ""}`,
      hint: "Second-person approvals in the last 30 days; ones whose application then failed are counted apart.",
    },
    {
      key: "rejected",
      icon: <CircleX aria-hidden="true" />,
      tileTone: "danger",
      value: rejectedExpired30,
      label: "rejected or expired in 30 days",
      hint: `Decisions that kept a change from applying, or requests nobody decided within the workspace's ${expiry} window.`,
    },
  ];

  const decide = async (a: ChangeApproval, approve: boolean) => {
    setError(undefined);
    try {
      const note = noteDrafts[a.id]?.trim();
      if (approve) await api.changeApprove(a.id, note);
      else await api.changeDeny(a.id, note);
      setNoteDrafts((prev) => {
        const next = { ...prev };
        delete next[a.id];
        return next;
      });
      if (openId === a.id) setOpenId(undefined);
      all.reload();
    } catch (err) {
      // Self-approval is a 403 the server refuses again ("you cannot
      // decide your own request"); an expired row is a 409 ("ask again").
      // Both are worth reading, so the message is the response's own.
      setError(
        err instanceof Error ? err.message : "Could not record the decision",
      );
    }
  };

  const cancel = async (a: ChangeApproval) => {
    if (cancelInFlight.current) return;
    cancelInFlight.current = true;
    setCancelling(true);
    setError(undefined);
    setDone(undefined);
    try {
      await api.changeCancel(a.id);
      setDone(
        `Request cancelled: ${paramsLine(a) || (ACTION_LABEL[a.action] ?? a.action)}. Nothing changed.`,
      );
      all.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not cancel the request",
      );
    } finally {
      cancelInFlight.current = false;
      setCancelling(false);
      setCancelTarget(undefined);
    }
  };

  // The mockup's History: When · Change · Asked by · Decided by · Decision ·
  // Note. The action and the requester's reason (both columns or lines at
  // 934ea2b) stay, as a quiet line under the change.
  const decidedColumns: LegacyColumnDef<ChangeApproval>[] = [
    {
      id: "when",
      header: "When",
      meta: { label: "When" },
      enableSorting: false,
      cell: ({ row }) => {
        const at = endedAt(row.original);
        return (
          <span
            className="whitespace-nowrap text-[13px] text-muted-foreground tabular-nums"
            title={at ? absoluteTime(at) : ""}
          >
            {dayLabel(at)}
          </span>
        );
      },
    },
    {
      id: "change",
      header: "Change",
      meta: { label: "Change" },
      enableSorting: false,
      cell: ({ row }) => (
        <div className="min-w-0 py-2">
          <span
            className="text-[13.5px] font-medium"
            title={paramsLine(row.original)}
          >
            {shortText(paramsLine(row.original), 60) ||
              (ACTION_LABEL[row.original.action] ?? row.original.action)}
          </span>
          <span
            className="block max-w-[420px] truncate text-[12px] text-muted-foreground"
            title={row.original.reason || undefined}
          >
            {ACTION_LABEL[row.original.action] ?? row.original.action}
            {row.original.reason ? ` · Why: ${row.original.reason}` : ""}
          </span>
        </div>
      ),
    },
    {
      id: "requested_by",
      header: "Asked by",
      meta: { label: "Asked by" },
      enableSorting: false,
      cell: ({ row }) => (
        <span className="whitespace-nowrap text-[13px]">
          {row.original.requested_by_email || "—"}
        </span>
      ),
    },
    {
      id: "decided_by",
      header: "Decided by",
      meta: { label: "Decided by" },
      enableSorting: false,
      cell: ({ row }) => (
        <span className="whitespace-nowrap text-[13px]">
          {row.original.decided_by_email || "—"}
        </span>
      ),
    },
    {
      id: "decision",
      header: "Decision",
      meta: { label: "Decision" },
      enableSorting: false,
      cell: ({ row }) => <OutcomeBadge a={row.original} />,
    },
    {
      id: "note",
      header: "Note",
      meta: { label: "Note" },
      enableSorting: false,
      cell: ({ row }) => (
        <span
          className="block max-w-[320px] truncate text-[13px] text-foreground-secondary"
          title={row.original.decision_note}
        >
          {row.original.decision_note || "—"}
        </span>
      ),
    },
  ];

  return (
    <>
      {embedded ? (
        <div className="flex flex-wrap items-center justify-end gap-2">
          <InfoTooltip text="Opens the Audit log, where every decision and its note are recorded alongside the change they made.">
            <Link
              to="/audit"
              className={buttonVariants({ intent: "export", size: "sm" })}
            >
              <History aria-hidden="true" />
              Audit log
            </Link>
          </InfoTooltip>
        </div>
      ) : (
        <PageHeader
          title="Change approvals"
          description="A second person checks risky changes before they take effect. Nobody can approve their own change."
          actions={
            <InfoTooltip text="Opens the Audit log, where every decision and its note are recorded alongside the change they made.">
              <Link
                to="/audit"
                className={buttonVariants({ intent: "export", size: "sm" })}
              >
                <History aria-hidden="true" />
                Audit log
              </Link>
            </InfoTooltip>
          }
        />
      )}

      <div className="mt-4">
        <StatBand cells={cells} />
      </div>

      {error ? (
        <div className="mt-4">
          <Notice>{error}</Notice>
        </div>
      ) : null}
      {done && !error ? (
        <div className="mt-4">
          <Notice tone="success">{done}</Notice>
        </div>
      ) : null}
      {cancelTarget ? (
        <AlertDialog
          open
          onOpenChange={(o) => {
            if (!o && !cancelling) setCancelTarget(undefined);
          }}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Cancel this request?</AlertDialogTitle>
              <AlertDialogDescription>
                {lowerFirstCap(
                  paramsLine(cancelTarget) ||
                    (ACTION_LABEL[cancelTarget.action] ?? cancelTarget.action),
                )}{" "}
                will not apply, and nobody can approve it any more. A cancelled
                request can&apos;t be reopened: propose the change again if you
                still want it. The cancellation is recorded in the Audit log.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={cancelling}>
                Keep the request
              </AlertDialogCancel>
              <AlertDialogAction
                variant="destructive"
                disabled={cancelling}
                onClick={(e) => {
                  // Stay open until the server answers, so the busy state shows.
                  e.preventDefault();
                  void cancel(cancelTarget);
                }}
              >
                {cancelling ? "Cancelling…" : "Cancel request"}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      ) : null}

      <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="min-w-0 flex flex-col gap-6">
          <section aria-label="Waiting for approval">
            <div className="mb-2.5 flex flex-wrap items-baseline justify-between gap-2.5">
              <h2 className="text-[13px] font-semibold text-foreground-secondary">
                Waiting for approval
              </h2>
              <span className="text-[12px] text-muted-foreground">
                Requests expire after {expiry}
              </span>
            </div>
            {all.loading && !all.data ? (
              <div className="flex flex-col gap-3">
                {[0, 1, 2].map((i) => (
                  <div
                    key={i}
                    className="h-16 animate-pulse rounded-lg border border-border bg-card"
                    aria-hidden="true"
                  />
                ))}
              </div>
            ) : all.error ? (
              <div className="rounded-lg border border-border bg-card shadow-sm">
                <ErrorState
                  what="change approvals"
                  hint={all.error}
                  onRetry={all.reload}
                />
              </div>
            ) : pendingRows.length === 0 ? (
              <div className="rounded-lg border border-border bg-card shadow-sm">
                <EmptyState
                  title="Nothing is waiting on a second person."
                  hint="Changes that need a second person show up here."
                />
              </div>
            ) : (
              <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
                <div className="flex flex-col divide-y divide-border">
                  {pendingRows.map((a) => (
                    <PendingCard
                      key={a.id}
                      a={a}
                      session={session}
                      canDecide={canDecide}
                      open={openId === a.id}
                      onToggle={() =>
                        setOpenId(openId === a.id ? undefined : a.id)
                      }
                      note={noteDrafts[a.id] ?? ""}
                      onNoteChange={(note) =>
                        setNoteDrafts((prev) => ({ ...prev, [a.id]: note }))
                      }
                      onDecide={decide}
                      cancelling={cancelling && cancelTarget?.id === a.id}
                      onCancel={() => {
                        if (!cancelInFlight.current) setCancelTarget(a);
                      }}
                    />
                  ))}
                </div>
              </div>
            )}
          </section>
          <section aria-label="History">
            <div className="mb-2.5 flex flex-wrap items-baseline justify-between gap-2.5">
              <h2 className="text-[13px] font-semibold text-foreground-secondary">
                History
              </h2>
              <span className="text-[12px] text-muted-foreground">
                Every decision, newest first
              </span>
            </div>
            {/* One fetch feeds both lists; when it fails, the queue above
                  already shows the error and its retry. */}
            {all.error && !all.data ? (
              <p className="rounded-lg border border-border bg-card px-4 py-6 text-center text-[13px] text-foreground-secondary shadow-sm">
                The history loads with the queue above.
              </p>
            ) : (
              <DataTable
                columns={decidedColumns}
                data={decidedRows}
                getRowId={(r) => r.id}
                loading={all.loading && !all.data}
                error={all.error ? "change approvals" : undefined}
                onRetry={all.reload}
                totalRows={decidedRows.length}
                viewMenu={false}
                // The mockup pages History; "All" brings back the every-row
                // list the page showed before it was paged.
                allPageSize
                footerText={({ shown, total }) =>
                  `Showing ${shown} of ${total}`
                }
                renderRowCard={(r) => <HistoryCard a={r} />}
                emptyTitle="Nothing has been decided yet."
                emptyHint="Approved and rejected changes land here once someone weighs in."
                ariaLive="decided change approvals"
              />
            )}
          </section>
        </div>

        <aside className="flex h-fit flex-col gap-4">
          <SettingsCard
            session={session}
            onUnauthenticated={onUnauthenticated}
            policy={policy.data}
            onPolicyChanged={policy.reload}
          />
          <RulesCard
            session={session}
            read={policy.data}
            onChanged={policy.reload}
          />
        </aside>
      </div>
    </>
  );
}

/* --- The queue: one card per pending request, expandable to the diff ------ */

function PendingCard({
  a,
  session,
  canDecide,
  open,
  onToggle,
  note,
  onNoteChange,
  onDecide,
  onCancel,
  cancelling = false,
}: {
  a: ChangeApproval;
  session: SessionInfo;
  canDecide: boolean;
  cancelling?: boolean;
  open: boolean;
  onToggle: () => void;
  note: string;
  onNoteChange: (note: string) => void;
  onDecide: (a: ChangeApproval, approve: boolean) => Promise<void>;
  onCancel: () => void;
}) {
  const mine = a.requested_by === session.user_id;
  // An Owner/Admin grant is decided by any other member (round 4).
  const actionable = (canDecide || a.action === "role.grant_admin") && !mine;
  // The server says whether this caller may approve (N6); a row from an
  // older server falls back to the role rule.
  const mayApprove = a.may_approve ?? mayApproveAction(session.role, a.action);
  // "Waiting on you" only when this caller may approve it (D2): not a grant
  // that would elevate them, nor one filed with a token they minted.
  const waitingOnYou = actionable && mayApprove;
  const whyNot = a.why_not_approve
    ? `You can't approve this: ${a.why_not_approve}. You can reject it.`
    : "Approving applies the change, so it needs the permission to make it. You can reject it.";
  const decidable = isDecidable(a);
  const [busy, setBusy] = useState(false);

  // The last-week simulation needs permission to publish policies; a
  // decider without it is told that, not that the deployment lacks it.
  const impact = useAsync<ImpactRead | undefined>(
    () =>
      open && a.action === "bundle.publish"
        ? policyApi.simulateBundle().then(
            (result): ImpactRead => ({ result }),
            (err): ImpactRead => ({
              refused: err instanceof ApiError && err.status === 403,
            }),
          )
        : Promise.resolve(undefined),
    [open, a.id],
  );

  const decide = (approve: boolean) => {
    setBusy(true);
    void onDecide(a, approve).finally(() => setBusy(false));
  };

  const who = a.requested_by_email || "Someone";
  const handle = (a.requested_by_email || "?").split("@")[0] || "?";

  return (
    <article
      className={cn(
        "border-l-[3px]",
        open
          ? "border-l-ring bg-[color-mix(in_srgb,var(--primary)_9%,var(--card))]"
          : "border-l-transparent",
      )}
      aria-label={`${ACTION_LABEL[a.action] ?? a.action} requested by ${a.requested_by_email}`}
    >
      {/* The mockup's row: avatar · sentence and meta · chip and buttons;
          below 640 the chip and buttons drop under the sentence. */}
      <div className="grid grid-cols-[32px_minmax(0,1fr)] items-center gap-3 px-4 py-3.5 sm:grid-cols-[32px_minmax(0,1fr)_auto] sm:px-5">
        <span
          aria-hidden="true"
          className="grid size-8 shrink-0 place-items-center rounded-full bg-(--tile-indigo-bg) text-[11.5px] font-semibold text-(--tile-indigo-fg)"
        >
          {handle.slice(0, 2).toUpperCase()}
        </span>
        <div className="min-w-0">
          <div className="text-sm leading-[1.45] break-words">
            {/* The address as the server stores it, never re-cased. */}
            <strong className="font-semibold">{mine ? "You" : who}</strong>{" "}
            {autoElevationLine(a, mine) ? (
              <>{autoElevationLine(a, mine)}</>
            ) : paramsLine(a) ? (
              <>
                {mine ? "want" : "wants"} to {lowerFirst(paramsLine(a))}
              </>
            ) : (
              <>
                {mine ? "asked for" : "asks for"}:{" "}
                {ACTION_LABEL[a.action] ?? a.action.toLowerCase()}
              </>
            )}
          </div>
          <div className="mt-[3px] flex flex-wrap items-center gap-1.5 text-[12.5px] text-muted-foreground">
            <GitPullRequest aria-hidden="true" className="size-3.5" />
            <span>{ACTION_LABEL[a.action] ?? a.action}</span>
            <span aria-hidden="true">·</span>
            <span title={absoluteTime(a.requested_at)} className="tabular-nums">
              asked {relativeTime(a.requested_at)}
            </span>
            <span aria-hidden="true">·</span>
            {decidable ? (
              <span title={absoluteTime(a.expires_at)} className="tabular-nums">
                expires {relativeTime(a.expires_at)}
              </span>
            ) : (
              <span className="font-medium text-tone-danger-fg">expired</span>
            )}
          </div>
          {/* Closed, the reason stays readable at a glance (it was in the
              row at 934ea2b); open, it moves to the quote beside the diff. */}
          {a.reason && !open ? (
            <p
              className="mt-1 truncate text-[12.5px] text-foreground-secondary"
              title={a.reason}
            >
              <span className="font-medium">Why:</span> {a.reason}
            </p>
          ) : null}
        </div>
        <div className="col-start-2 flex flex-wrap items-center gap-2 sm:col-start-auto sm:justify-end">
          {mine ? (
            <>
              <StatusChip tone="neutral" dot>
                Yours
              </StatusChip>
              <InfoTooltip text="Asks first, then cancels your request; nothing changes, and the cancellation is recorded in the Audit log.">
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="text-foreground-secondary"
                  disabled={cancelling}
                  onClick={onCancel}
                >
                  <Undo2 aria-hidden="true" />
                  {cancelling ? "Cancelling…" : "Cancel request"}
                </Button>
              </InfoTooltip>
            </>
          ) : waitingOnYou ? (
            <StatusChip tone="warning" dot>
              Waiting on you
            </StatusChip>
          ) : (
            <StatusChip tone="neutral" dot>
              Waiting on a second person
            </StatusChip>
          )}
          <InfoTooltip
            text={
              open
                ? "Folds the details away again."
                : actionable && decidable
                  ? "Shows the details and lets you approve or reject with a note."
                  : "Shows the details of this request."
            }
          >
            <Button
              type="button"
              size="sm"
              variant="outline"
              aria-expanded={open}
              aria-controls={`diff-${a.id}`}
              onClick={onToggle}
            >
              {open ? "Hide details" : "Review"}
            </Button>
          </InfoTooltip>
        </div>
      </div>

      {open ? (
        <div
          id={`diff-${a.id}`}
          className="grid gap-4 px-4 pb-4 sm:px-5 lg:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)] lg:pb-[18px] lg:pl-16"
        >
          <DiffBox a={a} />
          <div className="flex min-w-0 flex-col gap-3">
            {a.reason ? (
              <div className="border-l-[3px] border-input py-0.5 pl-3 text-[13px] text-foreground-secondary">
                <b className="mb-0.5 block text-[12px] font-medium text-muted-foreground">
                  {handle}&apos;s reason
                </b>
                {a.reason}
              </div>
            ) : null}
            {a.action === "bundle.publish" ? (
              <ImpactCard
                read={impact.data}
                loading={impact.loading && !impact.data}
              />
            ) : null}
          </div>
          <div className="border-t border-dashed border-input pt-3.5 lg:col-span-2">
            {mine ? (
              <p className="text-[12.5px] text-muted-foreground">
                Your own request: a second, different person must decide it. You
                can cancel it above.
              </p>
            ) : !actionable ? (
              <p className="text-[12.5px] text-muted-foreground">
                Only a decider who is not the requester can act.
              </p>
            ) : null}
            {mine || !actionable ? null : a.action === "role.grant_admin" &&
              decidable ? (
              <p className="mb-2 text-[12.5px] text-muted-foreground">
                Any member of this workspace other than the person who asked and
                the person it promotes can approve this.
              </p>
            ) : null}
            {mine || !actionable ? null : decidable ? (
              <div className="grid items-end gap-3 sm:grid-cols-[minmax(0,1fr)_auto]">
                <div className="flex flex-col gap-1.5">
                  <Label
                    htmlFor={`note-${a.id}`}
                    className="text-[13px] font-medium"
                  >
                    Your note{" "}
                    <span className="font-normal text-muted-foreground">
                      (optional)
                    </span>
                  </Label>
                  <Textarea
                    id={`note-${a.id}`}
                    rows={2}
                    placeholder="Why are you approving or rejecting? It goes in the Audit log with your decision."
                    value={note}
                    onChange={(e) => onNoteChange(e.target.value)}
                  />
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <InfoTooltip text="Rejects the change; it does not apply and the requester sees your note.">
                    <Button
                      type="button"
                      size="sm"
                      variant="destructive-outline"
                      disabled={busy}
                      onClick={() => decide(false)}
                    >
                      <X aria-hidden="true" />
                      {busy ? "Working…" : "Reject"}
                    </Button>
                  </InfoTooltip>
                  <InfoTooltip
                    text={
                      !mayApprove
                        ? whyNot
                        : "Applies the change now; your note and name are recorded in the Audit log."
                    }
                  >
                    {/* A disabled button takes no hover, so the wrapper
                        carries the reason. */}
                    <span
                      className="inline-flex"
                      tabIndex={!mayApprove ? 0 : undefined}
                    >
                      <Button
                        type="button"
                        size="sm"
                        disabled={busy || !mayApprove}
                        onClick={() => decide(true)}
                      >
                        <Check aria-hidden="true" />
                        {busy ? "Working…" : "Approve and apply"}
                      </Button>
                    </span>
                  </InfoTooltip>
                </div>
                {!mayApprove && a.why_not_approve ? (
                  <p
                    className="text-[12.5px] text-muted-foreground sm:col-span-2"
                    role="note"
                  >
                    {whyNot}
                  </p>
                ) : null}
              </div>
            ) : (
              <p className="text-[13px] text-foreground-secondary">
                This request expired; ask{" "}
                {a.requested_by_email || "the requester"} to propose it again.
              </p>
            )}
          </div>
        </div>
      ) : null}
    </article>
  );
}

/** The sentence's first letter in capitals, the rest as written. */
function lowerFirstCap(text: string): string {
  return text ? text.charAt(0).toUpperCase() + text.slice(1) : text;
}

/** "Make Priya Admin" -> "make Priya Admin": only the sentence's first
 *  letter, so names, roles and acronyms keep their case (Govern live test). */
export function lowerFirst(text: string): string {
  if (text.length < 2 || text[1] !== text[1]!.toLowerCase()) return text;
  return text.charAt(0).toLowerCase() + text.slice(1);
}

/** The last-week simulation for a publish: its result, or why there is none. */
type ImpactRead = { result?: SimulationResult; refused?: boolean };

/** One parameter as words: a list joined, a nested object as key: value. */
function diffValue(v: unknown): string {
  if (Array.isArray(v)) return v.map(diffValue).join(", ");
  if (v && typeof v === "object")
    return Object.entries(v as Record<string, unknown>)
      .filter(([, x]) => x !== undefined && x !== null)
      .map(([k, x]) => `${humanize(k)}: ${diffValue(x)}`)
      .join(" · ");
  return String(v);
}

/** A replayed change's facts, as the server wrote them; anything that is
 *  not a label and a value is dropped. */
export function replayFacts(
  p: Record<string, unknown>,
): Array<{ label: string; value: string }> {
  const raw = p.facts;
  if (!Array.isArray(raw)) return [];
  return raw.flatMap((f) =>
    f &&
    typeof f === "object" &&
    typeof (f as { label?: unknown }).label === "string" &&
    typeof (f as { value?: unknown }).value === "string"
      ? [
          {
            label: (f as { label: string }).label,
            value: (f as { value: string }).value,
          },
        ]
      : [],
  );
}

/** The diff of what would change. */
function DiffBox({ a }: { a: ChangeApproval }) {
  const p = (a.params ?? {}) as Record<string, unknown>;
  const lines: Array<{ sign?: "+" | "−"; field: string; value: string }> = [];
  // A replayed change is one change, its summary; the rest is a note.
  const replay = "route" in p && "summary" in p;
  if (a.action === "bundle.publish" && "draft" in p) {
    const speed = String(p.speed ?? "standard");
    const n = Number(p.policies ?? 0);
    const scope = p.device_group_id ? "one device group" : "all devices";
    lines.push({
      field: "Publish",
      value: `${speed} rollout of ${n} policies to ${scope}`,
    });
    if (typeof p.source_version === "number")
      lines.push({ field: "From", value: `v${p.source_version}` });
    if (typeof p.target_version === "number")
      lines.push({ field: "To", value: `v${p.target_version}` });
    // The request carries the scope, speed, note and policy count -- no
    // action -- so nothing else is claimed here.
    if (typeof p.note === "string" && p.note.trim())
      lines.push({ field: "Note", value: p.note });
  } else if (replay) {
    // A replayed change (role grant, integration): its server-written
    // summary is the change, and its facts say what it does -- the
    // request's safe fields only (the server's replayFacts: a destination's
    // host, never its secret or full URL). The body is sealed until it
    // applies, so it is never shown, and the route and path values are
    // internal.
    lines.push({ field: "Change", value: String(p.summary) });
    for (const f of replayFacts(p))
      lines.push({ field: f.label, value: f.value });
    if (typeof p.sealed === "string" && p.sealed)
      lines.push({
        field: "Secrets",
        value: "Any password or token in it stays sealed until it applies.",
      });
    // Whose authority it applies with (D3): a console Owner/Admin grant
    // runs as the requester, checked again then; anything else as the
    // approver. Every check is repeated either way.
    if (a.applies_with === "requester")
      lines.push({
        field: "On approval",
        value: `It applies with ${a.requested_by_email || "the requester"}'s authority, checked again then; the approver is the second person, recorded with their step-up.`,
      });
    else if (a.applies_with === "approver")
      lines.push({
        field: "On approval",
        value: "It runs as the approver, with every check repeated.",
      });
  } else {
    for (const [k, v] of Object.entries(p))
      if (v !== undefined && v !== null) {
        lines.push({ field: humanize(k), value: diffValue(v) });
      }
  }

  return (
    <div
      className="min-w-0 overflow-hidden rounded-[10px] border border-border bg-card font-mono text-[12.5px]"
      aria-label="Changes in this request"
    >
      <div className="flex items-center justify-between gap-2 border-b border-border bg-head px-3 py-2 font-sans text-[12px] text-foreground-secondary">
        <b className="font-semibold text-foreground">
          {ACTION_LABEL[a.action] ?? a.action}
        </b>
        {replay ? null : (
          <span className="whitespace-nowrap tabular-nums">
            {lines.length} {lines.length === 1 ? "detail" : "details"}
          </span>
        )}
      </div>
      {lines.length === 0 ? (
        <p className="px-3 py-2 font-sans text-[13px] text-muted-foreground">
          No detail.
        </p>
      ) : (
        <ul>
          {lines.map((l, i) => (
            <li
              key={`${l.field}-${i}`}
              className={cn(
                "grid grid-cols-[20px_84px_minmax(0,1fr)] py-1 pr-3 leading-[1.55] sm:grid-cols-[22px_120px_minmax(0,1fr)]",
                l.sign === "+" && "bg-tone-success-bg text-tone-success-fg",
              )}
            >
              <span
                aria-hidden="true"
                className="text-center text-muted-foreground"
              >
                {l.sign ?? ""}
              </span>
              <span className="text-muted-foreground">{l.field}</span>
              <span className="min-w-0 break-words">{l.value}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** The last-week simulation for a publish: its result, or why there is none
 *  (the mockup's separate "Last 7 days" card). */
function ImpactCard({
  read,
  loading,
}: {
  read?: ImpactRead;
  loading: boolean;
}) {
  const impact = read?.result;
  return (
    <div className="rounded-[10px] border border-border bg-card px-3 py-2.5 text-[13px]">
      {loading ? (
        <span className="text-muted-foreground">
          Simulating the last week on the current settings…
        </span>
      ) : impact ? (
        <>
          <b className="font-semibold">Last 7 days:</b> {impact.matched} match
          {impact.matched === 1 ? "" : "es"}
          {impact.newly_blocked > 0
            ? `, ${impact.newly_blocked} of them would be blocked at the new action`
            : ""}
          .
          <span className="mt-1 block text-[12px] text-muted-foreground">
            Based on events, not a forecast.
          </span>
        </>
      ) : (
        <span className="text-muted-foreground">
          {read?.refused
            ? "The last-week impact needs permission to publish policies, which your role does not have."
            : "The last-week impact could not be worked out just now."}
        </span>
      )}
    </div>
  );
}

/* --- The rules card: how long, who is told, and what skips the queue ------ */

function RulesCard({
  session,
  read,
  onChanged,
}: {
  session: SessionInfo;
  read?: ChangePolicyRead;
  onChanged: () => void;
}) {
  const canConfigure = session.role === "owner" || session.role === "admin";
  const [message, setMessage] = useState<{
    tone: "success" | "error";
    text: string;
  }>();
  const [busy, setBusy] = useState(false);
  const save = async (
    change: Parameters<typeof changePolicyApi.set>[0],
    done: string,
  ) => {
    setBusy(true);
    setMessage(undefined);
    try {
      await changePolicyApi.set(change);
      onChanged();
      setMessage({ tone: "success", text: done });
    } catch (err) {
      setMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not save the rule",
      });
    } finally {
      setBusy(false);
    }
  };
  const hours = read?.policy.expiry_hours ?? 24;
  return (
    <section
      className="rounded-lg border border-border bg-card p-5 shadow-sm"
      aria-label="Rules"
    >
      <h3 className="text-[15px] leading-[1.5] font-semibold text-foreground">
        Rules
      </h3>
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
      <dl className="mt-0.5 flex flex-col divide-y divide-border border-t border-border text-[13px] [&>div:last-child]:pb-0">
        <div className="flex flex-wrap items-start gap-3 py-3">
          <div className="min-w-0 flex-1">
            <dt className="text-[13.5px] leading-[1.5] font-semibold">
              Expire unanswered requests after
            </dt>
            <dd className="ms-0 text-[12px] leading-[1.5] text-muted-foreground">
              A request nobody decides in that time lapses and the requester can
              propose it again. A change applies to requests made after it.
            </dd>
          </div>
          <dd className="ms-0 shrink-0">
            {read ? (
              <span
                className={cn(
                  !canConfigure || busy
                    ? "pointer-events-none opacity-60"
                    : undefined,
                )}
              >
                <Segmented<"24" | "72" | "168">
                  label="Expire unanswered requests after"
                  value={String(hours) as "24" | "72" | "168"}
                  onChange={(v) =>
                    void save(
                      { expiry_hours: Number(v) as 24 | 72 | 168 },
                      `Requests now expire after ${expiryLabel(Number(v))}.`,
                    )
                  }
                  options={[
                    {
                      value: "24",
                      label: "24 h",
                      hint: "A pending request lapses a day after it was made.",
                    },
                    {
                      value: "72",
                      label: "72 h",
                      hint: "A pending request lapses three days after it was made.",
                    },
                    {
                      value: "168",
                      label: "7 d",
                      hint: "A pending request lapses a week after it was made.",
                    },
                  ]}
                />
              </span>
            ) : (
              <span className="text-[12.5px] text-muted-foreground">24 h</span>
            )}
          </dd>
        </div>
        <div className="flex flex-wrap items-start gap-3 py-3">
          <div className="min-w-0 flex-1">
            <dt className="text-[13.5px] leading-[1.5] font-semibold">
              Tell approvers by
            </dt>
            <dd className="ms-0 text-[12px] leading-[1.5] text-muted-foreground">
              {read
                ? approverChannels(read)
                : "Each approver's own notification settings."}
              {read && read.approvers === 0
                ? " Nobody else holds that role yet."
                : ""}
              {
                " An Owner or Admin grant also tells every other member when no one in that role could approve it."
              }
            </dd>
            {read && canConfigure ? (
              <dd className="ms-0 mt-1.5">
                <div className="inline-flex items-center gap-2 text-[12.5px] text-foreground-secondary">
                  <span>Who</span>
                  <Select
                    value={read.policy.notify_roles}
                    disabled={busy}
                    onValueChange={(v) =>
                      void save(
                        {
                          notify_roles: v as "owners_admins" | "owners",
                        },
                        v === "owners"
                          ? "Only Owners are told a change is waiting."
                          : "Owners and Admins are told a change is waiting.",
                      )
                    }
                  >
                    <SelectTrigger
                      aria-label="Who is told a change is waiting"
                      size="sm"
                      className="h-7 text-[12.5px]"
                    >
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="owners_admins">
                        Owners and Admins
                      </SelectItem>
                      <SelectItem value="owners">Owners only</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </dd>
            ) : null}
          </div>
          <dd className="ms-0 shrink-0 pt-0.5">
            <InfoTooltip text="Where each person gets the notice, and which team channels carry it, is set in Notifications.">
              <Link
                to="/notifications"
                className="text-[13px] font-medium text-link underline-offset-2 hover:underline"
              >
                Change
              </Link>
            </InfoTooltip>
          </dd>
        </div>
        <div className="flex items-start gap-3 py-3">
          <div className="min-w-0 flex-1">
            <dt className="text-[13.5px] leading-[1.5] font-semibold">
              Emergency access
            </dt>
            <dd className="ms-0 text-[12px] leading-[1.5] text-muted-foreground">
              An analyst&apos;s break-glass elevation can wait for a second
              person when the owner turns the two-person rule on; every change
              made with it is still recorded.
            </dd>
          </div>
          <dd className="ms-0 shrink-0 pt-0.5">
            <Link
              to="/break-glass"
              className="text-[13px] font-medium text-link underline-offset-2 hover:underline"
            >
              Break-glass
            </Link>
          </dd>
        </div>
      </dl>
    </section>
  );
}

function OutcomeBadge({ a }: { a: ChangeApproval }) {
  return (
    <StatusChip tone={statusToneOf(statusTone(a.status))} dot>
      {decisionLabel(a.status)}
    </StatusChip>
  );
}

/** "26 h" / "40 min" / "3 d": how long the oldest request has waited. */
function waitedFor(iso: string, now = Date.now()): string {
  const minutes = Math.max(
    0,
    Math.round((now - new Date(iso).getTime()) / 60_000),
  );
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.round(minutes / 60);
  return hours < 48 ? `${hours} h` : `${Math.round(hours / 24)} d`;
}

/** The phone view of a History row (RESPONSIVE §4: rows become cards). */
function HistoryCard({ a }: { a: ChangeApproval }) {
  const at = endedAt(a);
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-start gap-2">
        <span className="min-w-0 flex-1 text-[13.5px] font-medium break-words">
          {paramsLine(a) || (ACTION_LABEL[a.action] ?? a.action)}
        </span>
        <OutcomeBadge a={a} />
      </div>
      <div className="text-[12px] text-muted-foreground">
        {ACTION_LABEL[a.action] ?? a.action}
        {" · "}
        <span title={at ? absoluteTime(at) : ""}>{dayLabel(at)}</span>
      </div>
      <div className="text-[12.5px] text-foreground-secondary">
        Asked by {a.requested_by_email || "—"} · decided by{" "}
        {a.decided_by_email || "—"}
      </div>
      {a.reason ? (
        <div
          className="text-[12.5px] text-foreground-secondary"
          title={a.reason}
        >
          <span className="font-medium">Why:</span> {shortText(a.reason, 120)}
        </div>
      ) : null}
      {a.decision_note ? (
        <div
          className="text-[12.5px] text-foreground-secondary"
          title={a.decision_note}
        >
          <span className="font-medium">Note:</span>{" "}
          {shortText(a.decision_note, 120)}
        </div>
      ) : null}
    </div>
  );
}

/** gaps-p8 (GC6): the mockup's row order -- policies, security controls,
 *  role grants, retention, integrations -- then the actions it does not
 *  draw. "lock" is the security-approvals lock. */
const SETTINGS_ORDER: readonly (ChangeAction | "lock")[] = [
  "bundle.publish",
  "lock",
  "agent.secrets.rotate",
  "enforcement.disable",
  "role.grant_admin",
  "retention.change",
  "integration.change",
  "billing.change",
  "patch.expedite",
  "label.downgrade",
];

/** gaps-p8 (GC6): rows in the mockup's words where an action maps to one. */
const SETTING_TITLE: Partial<Record<ChangeAction, string>> = {
  "role.grant_admin": "Making someone Owner or Admin",
  "retention.change": "Data retention",
  "integration.change": "Integrations",
  "label.downgrade": "Lowering a file's label",
};
const SETTING_SUB: Partial<Record<ChangeAction, string>> = {
  "role.grant_admin":
    "On by default. Waits for another member of this workspace (any role, never the person asking or the person promoted); other role changes apply straight away.",
  "integration.change":
    "SIEM, ticketing and playbooks wait for a second person.",
};
const SETTING_SUB_DIRECT: Partial<Record<ChangeAction, string>> = {
  "role.grant_admin":
    "Applies directly: one person can make anyone an Owner or Admin. When on, it waits for another member of this workspace.",
  "integration.change": "SIEM, ticketing and playbooks apply directly.",
};

/** H4 / CA-2: what switching each gate off exposes, for the confirm. */
const LOWER_EXPOSES: Record<ChangeAction, string> = {
  "enforcement.disable":
    "One person alone can turn enforcement off across every device.",
  "retention.change":
    "One person alone can shorten retention, and the next sweep deletes the older data for good.",
  "billing.change": "One person alone can change the billing plan.",
  "bundle.publish": "One person alone can publish policies to every device.",
  "agent.secrets.rotate": "One person alone can rotate every agent secret.",
  "patch.expedite":
    "One person alone can push a known-exploited patch past the rollout rings.",
  "breakglass.activate": "One person alone can take break-glass access.",
  "role.grant_admin":
    "One person alone can make anyone an Owner or Admin: on Members, by invitation, through SSO, SAML or SCIM mappings, and with Admin-level API keys and service accounts.",
  "integration.change":
    "One person alone can change where incidents and evidence are sent (SIEM, ticketing and playbooks).",
  "label.downgrade":
    "One person alone can lower a file's label, with a justification, and so take it out of the rules that protect its old label.",
};

/** A lowering waiting for its confirm. */
type Lowering = {
  title: string;
  exposes: string;
  confirmLabel: string;
  run: () => Promise<void>;
};

/**
 * Lowering a gate is at least as hard as using it (H4): a confirm saying
 * what it exposes, then the server's step-up -- a fresh second factor and a
 * required reason, recorded in the Audit log.
 */
function LowerConfirm({
  lowering,
  onClose,
}: {
  lowering: Lowering;
  onClose: () => void;
}) {
  const [busy, setBusy] = useState(false);
  return (
    <AlertDialog
      open
      onOpenChange={(o) => {
        if (!o && !busy) onClose();
      }}
    >
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{lowering.title}</AlertDialogTitle>
          <AlertDialogDescription>
            {lowering.exposes} Requests already waiting stay in the queue until
            someone decides them. Next you confirm it&apos;s you with your
            authenticator app or passkey and say why; the reason goes in the
            Audit log. You can turn it back on at any time.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>Keep it on</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            disabled={busy}
            onClick={(e) => {
              e.preventDefault();
              setBusy(true);
              void lowering.run().finally(() => {
                setBusy(false);
                onClose();
              });
            }}
          >
            {busy ? "Working…" : lowering.confirmLabel}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

/**
 * The mode of every covered action, and the warning that putting the
 * panic button behind two people delays the panic button. Only
 * approval.configure (the owner and the admin) may change them; a two-person
 * mode can be switched back off by an owner alone. Everyone else reads.
 */
function SettingsCard({
  session,
  onUnauthenticated,
  policy,
  onPolicyChanged,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
  /** gaps-p8 (GC6): the workspace's rules (lock, publish scope). */
  policy?: ChangePolicyRead;
  onPolicyChanged?: () => void;
}) {
  const isOwner = session.role === "owner";
  const canConfigure = session.role === "owner" || session.role === "admin";
  const [message, setMessage] = useState<
    { tone: "success" | "error"; text: string } | undefined
  >();

  const settings = useAsync(() => api.changeSettings(), [], {
    onUnauthenticated,
  });
  const [lowering, setLowering] = useState<Lowering>();
  const locked = policy?.policy.security_locked ?? false;
  const scope = policy?.policy.publish_scope ?? "all_rings";
  const setPolicy = async (
    change: Parameters<typeof changePolicyApi.set>[0],
    done: string,
  ) => {
    setMessage(undefined);
    try {
      await changePolicyApi.set(change);
      onPolicyChanged?.();
      settings.reload();
      setMessage({ tone: "success", text: done });
    } catch (err) {
      setMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not change the rule",
      });
    }
  };

  const setMode = async (
    action: ChangeAction,
    mode: "direct" | "two_person",
  ) => {
    setMessage(undefined);
    try {
      await api.changeSetSetting(action, mode);
      settings.reload();
      setMessage({
        tone: "success",
        text: `${ACTION_LABEL[action]} now ${mode === "two_person" ? "needs a second person" : "applies directly"}.`,
      });
    } catch (err) {
      setMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not change the mode",
      });
    }
  };

  if (settings.loading && !settings.data)
    return (
      <section
        className="rounded-lg border border-border bg-card p-5 shadow-sm"
        aria-label="What needs approval"
      >
        <h3 className="text-[15px] font-semibold">What needs approval</h3>
        <div className="mt-3 flex flex-col gap-2.5" aria-hidden="true">
          {CHANGE_ACTIONS.map((a) => (
            <div key={a} className="h-9 animate-pulse rounded bg-muted" />
          ))}
        </div>
      </section>
    );
  if (settings.error && !settings.data)
    return (
      <section
        className="rounded-lg border border-border bg-card shadow-sm"
        aria-label="What needs approval"
      >
        <h3 className="px-5 pt-5 text-[15px] font-semibold">
          What needs approval
        </h3>
        <div className="p-2">
          <ErrorState
            what="approval settings"
            hint={settings.error}
            onRetry={settings.reload}
          />
        </div>
      </section>
    );

  const s = settings.data;

  return (
    <section
      className="rounded-lg border border-border bg-card shadow-sm"
      aria-label="What needs approval"
    >
      <div className="px-5 pt-[18px] pb-1.5">
        <h3 className="text-[15px] leading-[1.5] font-semibold">
          What needs approval
        </h3>
        <p className="mt-0.5 text-[13px] leading-[1.5] text-foreground-secondary">
          Owners and admins can turn a two-person approval on. Only an owner can
          switch one off, after a confirm, a fresh second factor and a reason
          for the Audit log.
        </p>
        {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
        {lowering ? (
          <LowerConfirm
            lowering={lowering}
            onClose={() => setLowering(undefined)}
          />
        ) : null}
        {s?.warnings["enforcement.disable"] ? (
          <div className="mt-2.5 rounded-md border border-tone-warning-dot/40 bg-tone-warning-bg px-3 py-2 text-[12.5px] text-tone-warning-fg">
            {s.warnings["enforcement.disable"]}
          </div>
        ) : null}
      </div>
      <div className="flex flex-col divide-y divide-border border-t border-border">
        {SETTINGS_ORDER.map((action) => {
          if (action === "lock")
            return policy ? (
              <Fragment key="lock">
                <div className="flex items-center gap-3 px-5 py-3">
                  <div className="min-w-0 flex-1">
                    <div className="text-[13.5px] leading-[1.5] font-semibold">
                      Security controls
                    </div>
                    <div className="text-[12px] leading-[1.5] text-muted-foreground">
                      {locked ? (
                        <span className="inline-flex items-start gap-1">
                          <Lock
                            aria-hidden="true"
                            className="mt-[3px] size-3.5 shrink-0"
                          />
                          Always on: rotating agent secrets and turning
                          enforcement off always need a second approver
                        </span>
                      ) : (
                        "Lock rotating agent secrets and turning enforcement off behind a second approver"
                      )}
                    </div>
                  </div>
                  <InfoTooltip
                    text={
                      locked
                        ? "Locked on: those two switches below can't be turned off. Only an owner can unlock it."
                        : "When on, rotating agent secrets and turning enforcement off always need a second approver and can't be switched off one by one."
                    }
                  >
                    <span className="inline-flex" tabIndex={0}>
                      <Switch
                        checked={locked}
                        onCheckedChange={(v) =>
                          v
                            ? void setPolicy(
                                { security_locked: true },
                                "Security approvals are locked on.",
                              )
                            : setLowering({
                                title: "Unlock the security approvals?",
                                exposes:
                                  "Rotating agent secrets and turning enforcement off can then be switched to apply directly, one by one.",
                                confirmLabel: "Unlock",
                                run: () =>
                                  setPolicy(
                                    { security_locked: false },
                                    "Security approvals can be switched one by one again.",
                                  ),
                              })
                        }
                        aria-label="Security controls: always need a second approver"
                        disabled={!canConfigure || (locked && !isOwner)}
                      />
                    </span>
                  </InfoTooltip>
                </div>
              </Fragment>
            ) : null;
          const mode = s?.settings[action] ?? "direct";
          const warning = s?.warnings[action];
          const lockedRow =
            locked &&
            (action === "agent.secrets.rotate" ||
              action === "enforcement.disable");
          const pilotOnly =
            action === "bundle.publish" &&
            mode === "two_person" &&
            scope === "beyond_pilot";
          return (
            <div
              key={action}
              className="flex flex-wrap items-center gap-3 px-5 py-3"
            >
              <div className="min-w-0 flex-1">
                <div className="text-[13.5px] leading-[1.5] font-semibold">
                  {pilotOnly
                    ? "Policies on broad or general rings"
                    : (SETTING_TITLE[action] ?? ACTION_LABEL[action])}
                </div>
                <div className="text-[12px] leading-[1.5] text-muted-foreground">
                  {lockedRow ? (
                    <span className="inline-flex items-center gap-1">
                      <Lock aria-hidden="true" className="size-3.5" />
                      Always on
                    </span>
                  ) : pilotOnly ? (
                    "Pilot ring changes apply straight away; widening past the pilot ring waits for a second person."
                  ) : mode === "two_person" ? (
                    (warning ??
                    (action === "bundle.publish"
                      ? "Every publish and restore waits for a second person. Rolling back a rollout never does."
                      : (SETTING_SUB[action] ??
                        "Waits for a second person to decide it.")))
                  ) : action === "bundle.publish" ? (
                    "Applies directly, except an emergency publish, which always waits for a second person."
                  ) : (
                    (SETTING_SUB_DIRECT[action] ??
                    "Applies directly; no approval.")
                  )}
                </div>
                {action === "role.grant_admin" &&
                mode === "two_person" &&
                policy?.grant_admin_approvers !== undefined ? (
                  <div className="mt-1 text-[12px] leading-[1.5] text-muted-foreground">
                    <InfoTooltip text="Every other active member who signs in to the console, of any role. Service accounts and API keys never count.">
                      <span tabIndex={0}>
                        {policy.grant_admin_approvers === 0
                          ? "Nobody else could approve yet: invite a colleague first, at any role."
                          : `${policy.grant_admin_approvers} other ${policy.grant_admin_approvers === 1 ? "member" : "members"} could approve your request.`}
                      </span>
                    </InfoTooltip>
                  </div>
                ) : null}
                {action === "bundle.publish" &&
                mode === "two_person" &&
                policy ? (
                  <div
                    className={cn(
                      "mt-1.5",
                      !canConfigure
                        ? "pointer-events-none opacity-60"
                        : undefined,
                    )}
                  >
                    <Segmented<"all_rings" | "beyond_pilot">
                      label="Which publishes need a second person"
                      value={scope}
                      onChange={(v) =>
                        v === "beyond_pilot"
                          ? setLowering({
                              title:
                                "Let publishes reach the pilot ring without a second person?",
                              exposes:
                                "One person alone can then publish policies to the pilot ring's devices; only widening past it waits.",
                              confirmLabel: "Narrow the approval",
                              run: () =>
                                setPolicy(
                                  { publish_scope: v },
                                  "Publishes start on the pilot ring at once; widening past it waits for a second person.",
                                ),
                            })
                          : void setPolicy(
                              { publish_scope: v },
                              "Every publish waits for a second person before it starts.",
                            )
                      }
                      options={[
                        {
                          value: "all_rings",
                          label: "Every ring",
                          hint: "A publish waits for a second person before it reaches any device.",
                        },
                        {
                          value: "beyond_pilot",
                          label: "Broad and general only",
                          hint: "A publish starts on the pilot ring at once and stops there; widening it waits for a second person. Only an owner can choose this.",
                        },
                      ]}
                    />
                  </div>
                ) : null}
              </div>
              {(() => {
                if (lockedRow)
                  return (
                    <InfoTooltip text="Can't be turned off while security approvals are locked on; an owner can unlock them above.">
                      <span className="inline-flex" tabIndex={0}>
                        <Switch
                          checked
                          aria-label={`${ACTION_LABEL[action]}: two-person approval`}
                          disabled
                        />
                      </span>
                    </InfoTooltip>
                  );
                const ownerOnly =
                  canConfigure && mode === "two_person" && !isOwner;
                // round 4: say how many others could approve an Owner/Admin grant.
                const sw = (
                  <Switch
                    checked={mode === "two_person"}
                    onCheckedChange={(v) =>
                      v
                        ? void setMode(action, "two_person")
                        : setLowering({
                            title: `Switch off two-person approval for "${SETTING_TITLE[action] ?? ACTION_LABEL[action]}"?`,
                            exposes: LOWER_EXPOSES[action],
                            confirmLabel: "Switch it off",
                            run: () => setMode(action, "direct"),
                          })
                    }
                    aria-label={`${ACTION_LABEL[action]}: two-person approval`}
                    disabled={
                      !canConfigure || (mode === "two_person" && !isOwner)
                    }
                  />
                );
                // A disabled switch takes no hover, so the wrapper carries
                // the reason.
                return ownerOnly ? (
                  <InfoTooltip text="Only an owner can switch a two-person approval off, with step-up and a reason.">
                    <span
                      className="inline-flex"
                      tabIndex={0}
                      title="Only an owner can switch a two-person approval off."
                    >
                      {sw}
                    </span>
                  </InfoTooltip>
                ) : (
                  sw
                );
              })()}
            </div>
          );
        })}
      </div>
      <p className="border-t border-border px-5 py-3 text-[12px] text-muted-foreground">
        Always need a second person: high-tier scripts, unattended remote
        sessions
        {", and break-glass when the owner requires it."}
      </p>
      {!canConfigure ? (
        <p className="px-5 pb-4 text-[12.5px] text-muted-foreground">
          Only Owners and Admins can change this; a two-person mode can be
          switched off only by an owner, with step-up and a reason.
        </p>
      ) : null}
    </section>
  );
}
