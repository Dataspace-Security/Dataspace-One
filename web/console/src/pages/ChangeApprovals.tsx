import { useState } from "react";
import { Link } from "react-router-dom";
import {
  Check,
  CircleAlert,
  Clock3,
  GitPullRequest,
  History,
  Hourglass,
  ShieldCheck,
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
import { absoluteTime, humanize, relativeTime, shortText } from "../lib/format";
import {
  ACTION_LABEL,
  CHANGE_ACTIONS,
  DECIDED_STATUSES,
  isDecidable,
  mayApproveAction,
  paramsLine,
  statusLabel,
  statusTone,
} from "../lib/changeApprovals";
import { policyApi, type SimulationResult } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { Button, buttonVariants } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { DataTable } from "../components/DataTable";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import { Notice } from "../components/ui";
import { cn } from "@/lib/utils";

type Tab = "pending" | "decided";

const TABS: readonly { value: Tab; label: string }[] = [
  { value: "pending", label: "Pending" },
  { value: "decided", label: "Decided" },
];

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
 * The expiry is the server's 24 hours: a pending request the nobody acts
 * on lapses after a day, and the queue shows each one's own deadline.
 */
export function ChangeApprovals({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [tab, setTab] = useState<Tab>("pending");
  const [error, setError] = useState<string | undefined>();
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

  const pendingRows = (all.data ?? []).filter((a) => a.status === "pending");
  const decidedRows = (all.data ?? [])
    .filter((a) => DECIDED_STATUSES.includes(a.status))
    .sort((a, b) => (b.decided_at ?? "").localeCompare(a.decided_at ?? ""));

  const canDecide = session.role !== "auditor";

  const mineCount = pendingRows.filter((a) => a.requested_by === session.user_id).length;
  const oldestWaiting = pendingRows.length
    ? pendingRows.reduce((m, a) => (a.requested_at < m ? a.requested_at : m), pendingRows[0]!.requested_at)
    : undefined;
  const now = new Date();
  const monthAgo = new Date(now.getTime() - 30 * 24 * 3600_000);
  const decided = (all.data ?? []).filter((a) => DECIDED_STATUSES.includes(a.status));
  const in30d = decided.filter((a) => a.decided_at && new Date(a.decided_at) >= monthAgo);
  const approved30 = in30d.filter((a) => a.status === "approved").length;
  const applyFailed30 = in30d.filter((a) => a.status === "approved_apply_failed").length;
  const rejectedExpired30 = in30d.filter(
    (a) => a.status === "denied" || a.status === "expired",
  ).length;

  const cells: StatCell[] = [
    {
      key: "waiting",
      icon: <Hourglass aria-hidden="true" />,
      tileTone: pendingRows.length ? "orange" : "emerald",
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
      tileTone: oldestWaiting ? "orange" : "indigo",
      valueLabel: oldestWaiting ? relativeTime(oldestWaiting).replace("ago", "") : "—",
      label: oldestWaiting ? "oldest waiting" : "no one is waiting",
      hint: oldestWaiting
        ? "The request at the back of the queue; every one expires on its own 24-hour clock."
        : "Nothing is in the queue, so there is no waiting time to report.",
      countUp: false,
    },
    {
      key: "approved",
      icon: <ShieldCheck aria-hidden="true" />,
      tileTone: "emerald",
      value: approved30 + applyFailed30,
      label: `approved in 30 days${applyFailed30 ? ` · ${applyFailed30} apply failed` : ""}`,
      hint: "Second-person approvals in the last 30 days; ones whose application then failed are counted apart.",
    },
    {
      key: "rejected",
      icon: <CircleAlert aria-hidden="true" />,
      tileTone: rejectedExpired30 ? "orange" : "indigo",
      value: rejectedExpired30,
      label: "rejected or expired in 30 days",
      hint: "Decisions that kept a change from applying, or requests nobody decided before their 24 hours ran out.",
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
    setError(undefined);
    try {
      await api.changeCancel(a.id);
      all.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not cancel the request",
      );
    }
  };

  const decidedColumns: LegacyColumnDef<ChangeApproval>[] = [
    {
      id: "decided",
      meta: { label: "Decided" },
      enableSorting: true,
      sortFn: (x, y) =>
        ((x.original as ChangeApproval).decided_at ?? "").localeCompare(
          (y.original as ChangeApproval).decided_at ?? "",
        ),
      cell: ({ row }) => (
        <span
          className="text-[13px] text-foreground-secondary tabular-nums"
          title={row.original.decided_at ? absoluteTime(row.original.decided_at) : ""}
        >
          {row.original.decided_at ? relativeTime(row.original.decided_at) : "—"}
        </span>
      ),
    },
    {
      id: "outcome",
      meta: { label: "Outcome" },
      enableSorting: false,
      cell: ({ row }) => <OutcomeBadge a={row.original} />,
    },
    {
      id: "action",
      meta: { label: "Action" },
      enableSorting: false,
      cell: ({ row }) =>
        ACTION_LABEL[row.original.action] ?? row.original.action,
    },
    {
      id: "change",
      meta: { label: "Change" },
      enableSorting: false,
      cell: ({ row }) => (
        <div className="min-w-0">
          <span className="text-[13px] text-foreground-secondary" title={paramsLine(row.original)}>
            {shortText(paramsLine(row.original), 60) || "—"}
          </span>
          <Why reason={row.original.reason} />
        </div>
      ),
    },
    {
      id: "requested_by",
      meta: { label: "Requested by" },
      enableSorting: false,
      cell: ({ row }) => (
        <span className="text-[13px] text-foreground-secondary">
          {row.original.requested_by_email || "—"}
        </span>
      ),
    },
    {
      id: "decided_by",
      meta: { label: "Decided by" },
      enableSorting: false,
      cell: ({ row }) => (
        <span className="text-[13px] text-foreground-secondary">
          {row.original.decided_by_email || "—"}
        </span>
      ),
    },
    {
      id: "note",
      meta: { label: "Note" },
      enableSorting: false,
      cell: ({ row }) => (
        <span className="block max-w-[320px] truncate text-[13px]" title={row.original.decision_note}>
          {row.original.decision_note ? shortText(row.original.decision_note, 48) : "—"}
        </span>
      ),
    },
  ];

  // Pending and Decided are two views of one fetch; the switch sits in the
  // list's own heading row, as the mockup heads its lists.
  const tabStrip = (
    <div
      className="inline-flex rounded-lg border border-border bg-muted p-0.5"
      role="tablist"
      aria-label="Filter by status"
    >
      {TABS.map((t) => (
        <button
          key={t.value}
          type="button"
          role="tab"
          aria-selected={tab === t.value}
          onClick={() => setTab(t.value)}
          className={cn(
            "inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-semibold",
            tab === t.value
              ? "bg-primary text-primary-foreground shadow-sm"
              : "text-foreground-secondary hover:text-foreground",
          )}
        >
          {t.label}
          <span
            className={cn(
              "rounded-full px-1.5 py-0.5 text-[10.5px] tabular-nums",
              tab === t.value
                ? "bg-primary-foreground/15 text-primary-foreground"
                : "bg-muted text-foreground-secondary",
            )}
          >
            {t.value === "pending" ? pendingRows.length : decidedRows.length}
          </span>
        </button>
      ))}
    </div>
  );

  return (
    <>
      <PageHeader
        title="Change approvals"
        description="A second person checks risky changes before they take effect. Nobody can approve their own change."
        actions={
          <InfoTooltip text="Opens the Audit log, where every decision and its note are recorded alongside the change they made.">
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

      {error ? (
        <div className="mt-4">
          <Notice>{error}</Notice>
        </div>
      ) : null}

      <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="min-w-0 flex flex-col gap-6">
          {tab === "pending" ? (
            <section aria-label="Waiting for approval">
              <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-3">
                  <h2 className="text-[13px] font-semibold text-foreground-secondary">
                    Waiting for approval
                  </h2>
                  {tabStrip}
                </div>
                <span className="text-[12.5px] text-muted-foreground">
                  Requests expire after 24 h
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
                <div className="rounded-xl border border-border bg-card shadow-sm">
                  <ErrorState what="change approvals" hint={all.error} onRetry={all.reload} />
                </div>
              ) : pendingRows.length === 0 ? (
                <div className="rounded-xl border border-border bg-card shadow-sm">
                  <EmptyState
                    title="Nothing is waiting on a second person."
                    hint="Changes that need a second person show up here."
                  />
                </div>
              ) : (
                <div className="overflow-hidden rounded-xl border border-border bg-card shadow-sm">
                  <div className="flex flex-col divide-y divide-border">
                    {pendingRows.map((a) => (
                      <PendingCard
                        key={a.id}
                        a={a}
                        session={session}
                        canDecide={canDecide}
                        open={openId === a.id}
                        onToggle={() => setOpenId(openId === a.id ? undefined : a.id)}
                        note={noteDrafts[a.id] ?? ""}
                        onNoteChange={(note) =>
                          setNoteDrafts((prev) => ({ ...prev, [a.id]: note }))
                        }
                        onDecide={decide}
                        onCancel={() => void cancel(a)}
                      />
                    ))}
                  </div>
                </div>
              )}
            </section>
          ) : (
            <section aria-label="History">
              <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-3">
                  <h2 className="text-[13px] font-semibold text-foreground-secondary">
                    History
                  </h2>
                  {tabStrip}
                </div>
                <span className="text-[12.5px] text-muted-foreground">
                  All decisions
                </span>
              </div>
              {all.error && !all.data ? (
                <div className="rounded-xl border border-border bg-card shadow-sm">
                  <ErrorState what="change approvals" hint={all.error} onRetry={all.reload} />
                </div>
              ) : (
              <DataTable
                columns={decidedColumns}
                data={decidedRows}
                getRowId={(r) => r.id}
                loading={all.loading && !all.data}
                error={all.error ? "change approvals" : undefined}
                onRetry={all.reload}
                totalRows={decidedRows.length}
                paginate={false}
                emptyTitle="Nothing has been decided yet."
                emptyHint="Approved and rejected changes land here once someone weighs in."
                ariaLive="decided change approvals"
              />
              )}
            </section>
          )}
        </div>

        <aside className="flex h-fit flex-col gap-4">
          <SettingsCard session={session} onUnauthenticated={onUnauthenticated} />
          <RulesCard />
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
}: {
  a: ChangeApproval;
  session: SessionInfo;
  canDecide: boolean;
  open: boolean;
  onToggle: () => void;
  note: string;
  onNoteChange: (note: string) => void;
  onDecide: (a: ChangeApproval, approve: boolean) => Promise<void>;
  onCancel: () => void;
}) {
  const mine = a.requested_by === session.user_id;
  const actionable = canDecide && !mine;
  const mayApprove = mayApproveAction(session.role, a.action);
  const decidable = isDecidable(a);
  const [busy, setBusy] = useState(false);

  const impact = useAsync(
    () =>
      open && a.action === "bundle.publish"
        ? policyApi.simulateBundle().catch(() => undefined)
        : Promise.resolve(undefined),
    [open, a.id],
  );

  const decide = (approve: boolean) => {
    setBusy(true);
    void onDecide(a, approve).finally(() => setBusy(false));
  };

  return (
    <article
      className={cn("border-l-[3px] px-5 py-3.5", open ? "border-l-ring bg-primary/5" : "border-l-transparent")}
      aria-label={`${ACTION_LABEL[a.action] ?? a.action} requested by ${a.requested_by_email}`}
    >
      <div className="flex flex-wrap items-start gap-3">
        <span className="size-8 shrink-0 rounded-full bg-muted text-center text-xs font-semibold leading-8 text-foreground-secondary">
          {((a.requested_by_email || "?").split("@")[0] ?? "A").slice(0, 2).toUpperCase()}
        </span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-semibold">
            <strong>{humanize(a.requested_by_email || "Someone")}</strong>{" "}
            {paramsLine(a) ? (
              <>wants to {paramsLine(a).toLowerCase()}</>
            ) : (
              <>{ACTION_LABEL[a.action] ?? a.action.toLowerCase()}.</>
            )}
          </div>
          <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12.5px] text-muted-foreground">
            <span className="inline-flex items-center gap-1.5">
              <GitPullRequest aria-hidden="true" className="size-3.5" />
              {ACTION_LABEL[a.action] ?? a.action}
            </span>
            <span title={absoluteTime(a.requested_at)} className="tabular-nums">
              asked {relativeTime(a.requested_at)}
            </span>
            {decidable ? (
              <span title={absoluteTime(a.expires_at)} className="tabular-nums">
                expires in {relativeTime(a.expires_at).replace("in ", "")}
              </span>
            ) : (
              <span className="font-medium text-tone-danger-fg">expired</span>
            )}
          </div>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          {mine ? (
            <>
              <StatusChip tone="neutral" dot>
                Yours
              </StatusChip>
              <InfoTooltip text="Cancels your request; nothing changes, and the cancellation is recorded in the Audit log.">
                <Button type="button" variant="outline" size="sm" intent="undo" onClick={onCancel}>
                  <Undo2 aria-hidden="true" />
                  Cancel request
                </Button>
              </InfoTooltip>
            </>
          ) : actionable ? (
            <StatusChip tone="warning" dot>
              Waiting on you
            </StatusChip>
          ) : (
            <StatusChip tone="neutral" dot>
              Waiting on a second person
            </StatusChip>
          )}
          <button
            type="button"
            className={buttonVariants({ size: "sm", intent: "neutral" })}
            aria-expanded={open}
            aria-controls={`diff-${a.id}`}
            onClick={onToggle}
          >
            {open ? "Hide details" : "Review"}
          </button>
        </div>
      </div>

      {a.reason ? <Why reason={a.reason} /> : null}

      {open ? (
        <div id={`diff-${a.id}`} className={cn("mt-3 grid gap-4 border-t border-border pt-3", "sm:grid-cols-2")}>
          <DiffBox a={a} impact={impact.data} loading={impact.loading && !impact.data} />
          <div className="flex flex-col gap-3">
            {decidable && actionable ? (
              <div className="flex flex-col gap-1.5">
                <Label htmlFor={`note-${a.id}`} className="text-[12px] text-muted-foreground">
                  Your note (optional)
                </Label>
                <Textarea
                  id={`note-${a.id}`}
                  rows={3}
                  placeholder="Why are you approving or rejecting? It goes in the Audit log with your decision."
                  value={note}
                  onChange={(e) => onNoteChange(e.target.value)}
                />
              </div>
            ) : null}
            {mine ? (
              <p className="text-[12.5px] text-muted-foreground">
                Your own request: a second, different person must decide it. You can
                cancel it above.
              </p>
            ) : !actionable ? (
              <p className="text-[12.5px] text-muted-foreground">
                Only a decider who is not the requester can act.
              </p>
            ) : decidable ? (
                <div className="flex flex-wrap items-center justify-end gap-2">
                  <InfoTooltip
                    text={
                      !decidable
                        ? "This request expired; ask the requester to propose it again."
                        : "Rejects the change; it does not apply and the requester sees your note."
                    }
                  >
                    <Button
                      type="button"
                      size="sm"
                      intent="danger"
                      disabled={busy || !decidable}
                      onClick={() => decide(false)}
                    >
                      <X aria-hidden="true" />
                      {busy ? "Working…" : "Reject"}
                    </Button>
                  </InfoTooltip>
                  <InfoTooltip
                    text={
                      !mayApprove
                        ? "Approving applies the change, so it needs the permission to make it. You can reject it."
                        : "Applies the change now; your note and name are recorded in the Audit log."
                    }
                  >
                    <Button
                      type="button"
                      size="sm"
                      intent="approve"
                      disabled={busy || !decidable || !mayApprove}
                      onClick={() => decide(true)}
                    >
                      <Check aria-hidden="true" />
                      {busy ? "Working…" : "Approve and apply"}
                    </Button>
                  </InfoTooltip>
                </div>
            ) : (
              <p className="text-[13px] text-foreground-secondary">
                This request expired; ask {a.requested_by_email || "the requester"} to propose it
                again.
              </p>
            )}
          </div>
        </div>
      ) : null}
    </article>
  );
}

/** The diff of what would change, with the last-week impact for publishes. */
function DiffBox({
  a,
  impact,
  loading,
}: {
  a: ChangeApproval;
  impact?: SimulationResult;
  loading: boolean;
}) {
  const p = (a.params ?? {}) as Record<string, unknown>;
  const lines: Array<{ sign?: "+" | "−"; field: string; value: string }> = [];
  if (a.action === "bundle.publish" && "draft" in p) {
    const speed = String(p.speed ?? "standard");
    const n = Number(p.policies ?? 0);
    const scope = p.device_group_id ? "one device group" : "all devices";
    lines.push({ field: "Publish", value: `${speed} rollout of ${n} policies to ${scope}` });
    if (typeof p.source_version === "number") lines.push({ field: "From", value: `v${p.source_version}` });
    if (typeof p.target_version === "number") lines.push({ field: "To", value: `v${p.target_version}` });
    lines.push({ sign: "+", field: "Action", value: String(p.action ?? "Monitor") });
  } else {
    for (const [k, v] of Object.entries(p)) if (v !== undefined && v !== null) {
      lines.push({ field: humanize(k), value: String(v) });
    }
  }

  return (
    <div className="min-w-0 rounded-lg border border-border">
      <div className="flex items-center justify-between border-b border-border bg-muted px-3 py-1.5 text-[12.5px]">
        <span className="font-semibold">
          {ACTION_LABEL[a.action] ?? a.action}
        </span>
        <span className="text-muted-foreground tabular-nums">
          {lines.length} change{lines.length === 1 ? "" : "s"}
        </span>
      </div>
      {lines.length === 0 ? (
        <p className="px-3 py-2 text-[13px] text-muted-foreground">No detail.</p>
      ) : (
        <ul className="divide-y divide-border">
          {lines.map((l, i) => (
            <li
              key={`${l.field}-${i}`}
              className={cn(
                "grid grid-cols-[22px_92px_minmax(0,1fr)] items-baseline gap-2 px-3 py-1.5 font-mono text-[12.5px]",
                l.sign === "+" && "bg-tone-success-bg/40 text-tone-success-fg",
              )}
            >
              <span aria-hidden="true">{l.sign ?? ""}</span>
              <span className="text-foreground-secondary">{l.field}</span>
              <span className="min-w-0 break-words">{l.value}</span>
            </li>
          ))}
        </ul>
      )}
      {a.action === "bundle.publish" ? (
        loading ? (
          <p className="border-t border-border px-3 py-2 text-[12.5px] text-muted-foreground">
            Simulating the last week on the current settings…
          </p>
        ) : impact ? (
          <p className="border-t border-border px-3 py-2 text-[12.5px] text-foreground-secondary">
            <strong>Last 7 days:</strong> {impact.matched} match{impact.matched === 1 ? "" : "es"}
            {impact.newly_blocked > 0 ? `, ${impact.newly_blocked} of them would be blocked at the new action` : ""}
            . Based on events, not a forecast.
          </p>
        ) : (
          <p className="border-t border-border px-3 py-2 text-[12.5px] text-muted-foreground">
            The last-week impact is not available on this deployment.
          </p>
        )
      ) : null}
    </div>
  );
}

/* --- The rules card: how long, who is told, and what skips the queue ------ */

function RulesCard() {
  return (
    <section
      className="rounded-xl border border-border bg-card px-5 pt-5 pb-1 shadow-sm"
      aria-label="Rules"
    >
      <h3 className="text-[15px] font-semibold text-foreground">Rules</h3>
      <dl className="mt-3 flex flex-col divide-y divide-border text-[13px]">
        <div className="flex items-start gap-3 py-3.5">
          <div className="min-w-0 flex-1">
            <dt className="text-sm font-semibold">Expire unanswered requests after</dt>
            <dd className="ms-0 mt-0.5 text-[12.5px] text-muted-foreground">
              A request nobody decides in that time lapses and the requester can propose it
              again.
            </dd>
          </div>
          <dd className="ms-0 flex shrink-0 items-center gap-1.5">
            <span className="inline-flex h-7 items-center rounded-md bg-primary px-2.5 text-[12.5px] font-semibold text-primary-foreground tabular-nums">
              24 h
            </span>
            <InfoTooltip text="The server's own clock expires a pending request after 24 hours; a longer window would need a server change that does not exist yet.">
              <button
                type="button"
                className="text-[12px] font-medium text-link underline-offset-2 hover:underline"
              >
                why
              </button>
            </InfoTooltip>
          </dd>
        </div>
        <div className="flex items-start gap-3 py-3.5">
          <div className="min-w-0 flex-1">
            <dt className="text-sm font-semibold">Emergency access</dt>
            <dd className="ms-0 mt-0.5 text-[12.5px] text-muted-foreground">
              An analyst&apos;s break-glass elevation can wait for a second person when the
              owner turns the two-person rule on; every change made with it is still
              recorded.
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
  const tone = statusTone(a.status);
  const label =
    a.status === "approved_apply_failed"
      ? "approved, apply failed"
      : statusLabel(a.status);
  return (
    <StatusChip tone={statusToneOf(tone)} dot>
      {label}
    </StatusChip>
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
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const isOwner = session.role === "owner";
  const canConfigure = session.role === "owner" || session.role === "admin";
  const [message, setMessage] = useState<
    { tone: "success" | "error"; text: string } | undefined
  >();

  const settings = useAsync(() => api.changeSettings(), [], {
    onUnauthenticated,
  });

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
      <section className="rounded-xl border border-border bg-card p-5 shadow-sm" aria-label="What needs approval">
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
      <section className="rounded-xl border border-border bg-card shadow-sm" aria-label="What needs approval">
        <h3 className="px-5 pt-5 text-[15px] font-semibold">What needs approval</h3>
        <div className="p-2">
          <ErrorState what="approval settings" hint={settings.error} onRetry={settings.reload} />
        </div>
      </section>
    );

  const s = settings.data;

  return (
    <section
      className="rounded-xl border border-border bg-card shadow-sm"
      aria-label="What needs approval"
    >
      <div className="px-5 pt-5 pb-3.5">
      <h3 className="text-[15px] font-semibold">What needs approval</h3>
      <p className="mt-1 text-[13px] leading-[1.5] text-foreground-secondary">
        Owners and admins can change this; the change applies at once, and only an
        owner can switch a two-person approval off.
      </p>
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
      {s?.warnings["enforcement.disable"] ? (
        <div className="mt-2.5 rounded-md border border-tone-warning-dot/40 bg-tone-warning-bg px-3 py-2 text-[12.5px] text-tone-warning-fg">
          {s.warnings["enforcement.disable"]}
        </div>
      ) : null}
      </div>
      <div className="flex flex-col divide-y divide-border border-t border-border">
        {CHANGE_ACTIONS.map((action) => {
          const mode = s?.settings[action] ?? "direct";
          const warning = s?.warnings[action];
          return (
            <div key={action} className="flex items-center gap-3 px-5 py-3.5">
              <div className="min-w-0 flex-1">
                <div className="text-sm font-semibold">{ACTION_LABEL[action]}</div>
                <div className="mt-0.5 text-[12.5px] text-muted-foreground">
                  {mode === "two_person"
                    ? (warning ??
                      (action === "bundle.publish"
                        ? "Every publish and restore waits for a second person. Rolling back a rollout never does."
                        : "Waits for a second person to decide it."))
                    : action === "bundle.publish"
                      ? "Applies directly, except an emergency publish, which always waits for a second person."
                      : "Applies directly; no approval."}
                </div>
              </div>
              {(() => {
                const ownerOnly = canConfigure && mode === "two_person" && !isOwner;
                const sw = (
                  <Switch
                    checked={mode === "two_person"}
                    onCheckedChange={(v) =>
                      void setMode(action, v ? "two_person" : "direct")
                    }
                    aria-label={`${ACTION_LABEL[action]}: two-person approval`}
                    disabled={!canConfigure || (mode === "two_person" && !isOwner)}
                  />
                );
                // A disabled switch takes no hover, so the wrapper carries
                // the reason.
                return ownerOnly ? (
                  <InfoTooltip text="Only an owner can switch a two-person approval off.">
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
      <p className="border-t border-border px-5 py-3.5 text-[12.5px] text-muted-foreground">
        Always need a second person: high-tier scripts, unattended remote sessions
        {", and break-glass when the owner requires it."}
      </p>
      {!canConfigure ? (
        <p className="px-5 pb-4 text-[12.5px] text-muted-foreground">
          Only Owners and Admins can change this; a two-person mode can be
          switched off by an owner alone.
        </p>
      ) : null}
    </section>
  );
}

/** The requester's stated reason, which the person deciding has to weigh. */
function Why({ reason }: { reason: string }) {
  if (!reason) return null;
  return (
    <p className="mt-1.5 border-l-2 border-border pl-2.5 text-[12.5px] text-foreground-secondary">
      <strong className="font-medium">Why:</strong> {shortText(reason, 200)}
    </p>
  );
}
