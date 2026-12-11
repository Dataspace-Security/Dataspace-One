import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Plus } from "lucide-react";
import { ApiError, type SessionInfo } from "../lib/api";
import { v2Enabled } from "../lib/v2flag";
import {
  filterRequests,
  parseSource,
  parseWho,
  stepName,
  typesIn,
  WHO_LABEL,
  type Who,
} from "../lib/requestsInbox";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  approvalFlowApi,
  EMERGENCY_REASON_MIN,
  EVENT_LABEL,
  progressLabel,
  statusLabel,
  statusTone,
  type FlowRequest,
  type FlowStatus,
  type StageProgress,
} from "../lib/approvalFlow";
import { serviceRequestsApi, type ServiceRequest } from "../lib/dlpFollowUp";
import { StatusChip } from "@/components/ui/status-chip";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { ErrorState } from "../components/ErrorState";

/**
 * The unified approvals inbox (PRD 17): every request -- a two-person
 * change, a request someone filed from their device, an automation action
 * waiting for a person, or one filed here (temporary access, a driver,
 * firmware, ...) -- with its stage progress. A change or a device request
 * is decided on its own page, which carries that flow's checks; the rest
 * are decided here.
 */

const STATUSES: { value: FlowStatus | ""; label: string }[] = [
  { value: "pending", label: "Waiting" },
  { value: "", label: "All" },
  { value: "approved", label: "Approved" },
  { value: "rejected", label: "Rejected" },
  { value: "emergency_approved", label: "Emergency" },
];

/** The self-service queue's status for each of the inbox's tabs; null
 *  where it has none (a self-service request has no emergency approval). */
const SERVICE_STATUS: Partial<Record<FlowStatus | "", string | null>> = {
  pending: "pending",
  "": "",
  approved: "approved",
  rejected: "denied",
  emergency_approved: null,
};

const SERVICE_KIND: Record<string, string> = {
  usb_access: "USB access",
  dlp_exception: "DLP exception",
  software: "Software",
};

const SERVICE_STATUS_LABEL: Record<string, string> = {
  pending: "Waiting",
  approved: "Approved",
  denied: "Denied",
  withdrawn: "Withdrawn",
};

/**
 * Self-service portal requests (PRD 40) for a tab of the inbox. They have
 * their own queue and are decided on its page; a person who may not read
 * that queue simply sees none here.
 */
export function serviceRequestsFor(
  status: FlowStatus | "",
): Promise<ServiceRequest[]> {
  const s = SERVICE_STATUS[status];
  if (s === null || s === undefined) return Promise.resolve([]);
  return serviceRequestsApi
    .queue(s)
    .then((r) => r.requests ?? [])
    .catch(() => []);
}

function message(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  return "Something went wrong. Try again.";
}

/** The stage track: one pill per stage, done, current or waiting. */
export function StageTrack({ stages }: { stages: StageProgress[] }) {
  return (
    <ol className="flex flex-wrap items-center gap-1" aria-label="Stages">
      {stages.map((s, i) => (
        <li
          key={i}
          data-state={s.state}
          className={
            "rounded-md border px-2 py-0.5 text-xs " +
            (s.state === "done"
              ? "border-transparent bg-intent-approve text-intent-approve-foreground"
              : s.state === "current"
                ? "border-primary font-semibold"
                : s.state === "skipped"
                  ? "border-dashed text-muted-foreground line-through"
                  : "text-muted-foreground")
          }
          title={s.approvers.join(", ")}
        >
          {s.name} {s.have}/{s.need}
        </li>
      ))}
    </ol>
  );
}

function NewRequest({
  onDone,
  onCancel,
}: {
  onDone: () => void;
  onCancel: () => void;
}) {
  const policies = useAsync(() => approvalFlowApi.policies(), []);
  const [type, setType] = useState("temporary_access");
  const [title, setTitle] = useState("");
  const [reason, setReason] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const types = (policies.data ?? []).filter((p) => p.native);
  return (
    <section
      aria-label="New request"
      className="space-y-3 rounded-lg border bg-card p-4"
    >
      <h2 className="text-sm font-semibold">Ask for approval</h2>
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1">
          <Label htmlFor="nr-type">What for</Label>
          <Select value={type} onValueChange={setType}>
            <SelectTrigger id="nr-type" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {types.map((p) => (
                <SelectItem key={p.request_type} value={p.request_type}>
                  {p.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="space-y-1">
          <Label htmlFor="nr-title">Title</Label>
          <Input
            id="nr-title"
            value={title}
            maxLength={300}
            onChange={(e) => setTitle(e.target.value)}
          />
        </div>
      </div>
      <div className="space-y-1">
        <Label htmlFor="nr-reason">Why (at least 10 characters)</Label>
        <Textarea
          id="nr-reason"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
        />
      </div>
      {err ? <Notice>{err}</Notice> : null}
      <div className="flex gap-2">
        <Button
          disabled={busy || !title.trim() || reason.trim().length < 10}
          onClick={async () => {
            setBusy(true);
            setErr("");
            try {
              await approvalFlowApi.submit({
                request_type: type,
                title: title.trim(),
                reason: reason.trim(),
              });
              onDone();
            } catch (e) {
              setErr(message(e));
            } finally {
              setBusy(false);
            }
          }}
        >
          Submit
        </Button>
        <Button intent="neutral" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </section>
  );
}

/** One request, opened: stages, history, versions and what you can do. */
export function RequestDetail({
  request: r,
  session,
  onChanged,
}: {
  request: FlowRequest;
  session: SessionInfo;
  onChanged: () => void;
}) {
  const [note, setNote] = useState("");
  const [err, setErr] = useState("");
  const [done, setDone] = useState("");
  const [busy, setBusy] = useState(false);
  const [emergency, setEmergency] = useState(false);
  const [why, setWhy] = useState("");
  const here = r.decide_at === "/approval-inbox";
  const mine = r.requested_by === session.user_id;
  const act = async (f: () => Promise<unknown>, ok: string) => {
    setBusy(true);
    setErr("");
    try {
      await f();
      setDone(ok);
      onChanged();
    } catch (e) {
      setErr(message(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <section
      aria-label="Request detail"
      className="space-y-3 rounded-lg border bg-card p-4"
    >
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-sm font-semibold">{r.title}</h2>
        <StatusChip tone={statusTone(r.status)}>
          {statusLabel(r.status)}
        </StatusChip>
        {r.version > 1 ? (
          <span className="text-xs text-muted-foreground">
            Version {r.version}
          </span>
        ) : null}
        {r.risk_level ? (
          <StatusChip tone="warning" variant="tint">
            {r.risk_level}
          </StatusChip>
        ) : null}
      </div>
      <p className="text-sm text-muted-foreground">
        {r.type_label} · asked by{" "}
        {r.requested_by_email || r.requester_label || "a device user"}{" "}
        {relativeTime(r.requested_at)}
      </p>
      {r.reason ? <p className="text-sm">{r.reason}</p> : null}
      {r.recovery_plan ? (
        <p className="text-sm">
          <span className="font-medium">Recovery plan:</span> {r.recovery_plan}
        </p>
      ) : null}
      <StageTrack stages={r.stages} />
      {r.status === "pending" && r.deadline ? (
        <p
          className={
            "text-xs " +
            (r.overdue ? "text-destructive" : "text-muted-foreground")
          }
        >
          {r.overdue ? "Past its SLA since " : "Due by "}
          {absoluteTime(r.deadline)}
        </p>
      ) : null}
      {r.rejection_reason ? (
        <Notice tone="warning">Rejected: {r.rejection_reason}</Notice>
      ) : null}
      {r.emergency_reason ? (
        <Notice tone="warning">Emergency approval: {r.emergency_reason}</Notice>
      ) : null}
      {done ? <Notice tone="success">{done}</Notice> : null}
      {err ? <Notice>{err}</Notice> : null}

      {r.status === "pending" && !here ? (
        <p className="text-sm">
          This request is decided on its own page, with that page's checks:{" "}
          <Link className="underline" to={r.decide_at}>
            open it
          </Link>
          .
        </p>
      ) : null}
      {r.status === "pending" && here && r.waiting_for_you ? (
        <div className="space-y-2">
          <Label htmlFor="flow-note">Note (a rejection needs one)</Label>
          <Textarea
            id="flow-note"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
          <div className="flex gap-2">
            <Button
              intent="approve"
              disabled={busy}
              onClick={() =>
                act(
                  () => approvalFlowApi.decide(r.id, true, note),
                  "Your approval is recorded.",
                )
              }
            >
              Approve
            </Button>
            <Button
              intent="neutral"
              disabled={busy || note.trim().length < 3}
              onClick={() =>
                act(
                  () => approvalFlowApi.decide(r.id, false, note),
                  "Rejected.",
                )
              }
            >
              Reject
            </Button>
          </div>
        </div>
      ) : null}
      {r.status === "pending" && here && !r.waiting_for_you && r.why_not ? (
        <p className="text-xs text-muted-foreground">
          You can't decide this: {r.why_not}.
        </p>
      ) : null}
      {r.status === "pending" &&
      r.policy_view.allow_emergency &&
      session.role === "owner" &&
      !mine ? (
        <div className="space-y-2 rounded-md border border-dashed p-3">
          {!emergency ? (
            <Button intent="neutral" onClick={() => setEmergency(true)}>
              Emergency approval…
            </Button>
          ) : (
            <>
              <p className="text-sm">
                An emergency approval skips every remaining stage. It is
                recorded in the audit log and every owner and admin is told.
              </p>
              <Label htmlFor="flow-emergency">
                Why it cannot wait (at least {EMERGENCY_REASON_MIN} characters)
              </Label>
              <Textarea
                id="flow-emergency"
                value={why}
                onChange={(e) => setWhy(e.target.value)}
              />
              <Button
                variant="destructive"
                disabled={busy || why.trim().length < EMERGENCY_REASON_MIN}
                onClick={() =>
                  act(async () => {
                    const out = await approvalFlowApi.emergency(r.id, why);
                    if (!out.final && out.message) setDone(out.message);
                  }, "Emergency approval recorded.")
                }
              >
                Approve in an emergency
              </Button>
            </>
          )}
        </div>
      ) : null}
      {r.status === "pending" && mine && r.source_kind === "native" ? (
        <Button
          intent="neutral"
          disabled={busy}
          onClick={() =>
            act(() => approvalFlowApi.cancel(r.id), "Request withdrawn.")
          }
        >
          Withdraw
        </Button>
      ) : null}
      {mine &&
      (r.status === "rejected" ||
        r.status === "expired" ||
        r.status === "cancelled") &&
      (r.source_kind === "native" || r.source_kind === "change_approval") ? (
        <div className="space-y-2">
          <Label htmlFor="flow-resubmit">
            Resubmit with a new reason (a new version, linked to this one)
          </Label>
          <Textarea
            id="flow-resubmit"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
          <Button
            disabled={busy || note.trim().length < 10}
            onClick={() =>
              act(
                () => approvalFlowApi.resubmit(r.id, note.trim()),
                "Resubmitted.",
              )
            }
          >
            Resubmit
          </Button>
        </div>
      ) : null}

      {r.events && r.events.length > 0 ? (
        <div>
          <h3 className="mb-1 text-xs font-semibold text-muted-foreground">
            History
          </h3>
          <ul className="space-y-0.5 text-xs" aria-label="History">
            {r.events.map((e) => (
              <li key={e.id}>
                {absoluteTime(e.at)} · {EVENT_LABEL[e.kind] ?? e.kind}
                {e.kind === "stage_approved" ? ` (stage ${e.stage + 1})` : ""}
                {e.actor_email ? " · " + e.actor_email : ""}
                {e.note ? " · " + e.note : ""}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {r.versions && r.versions.length > 1 ? (
        <div className="text-xs">
          Versions:{" "}
          {r.versions.map((v) => (
            <span key={v.id} className="mr-2">
              v{v.version} {statusLabel(v.status)}
            </span>
          ))}
        </div>
      ) : null}
    </section>
  );
}

export function ApprovalInbox({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [params, setParams] = useSearchParams();
  const v2 = v2Enabled();
  // The old pages' addresses land here with ?who=, ?type=, ?source= and
  // ?status= (an empty status is "All"); only read with the v2 flag on.
  const who = v2 ? parseWho(params.get("who")) : "all";
  const typeFilter = v2 ? (params.get("type") ?? "") : "";
  const source = v2 ? parseSource(params.get("source")) : "";
  const [status, setStatus] = useState<FlowStatus | "">(
    v2 && params.has("status")
      ? ((params.get("status") ?? "") as FlowStatus | "")
      : "pending",
  );
  const [asking, setAsking] = useState(false);
  const setFilter = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    next.delete("id");
    setParams(next);
  };
  const open = params.get("id") ?? "";
  const list = useAsync(() => approvalFlowApi.inbox(status), [status], {
    onUnauthenticated,
    refreshMs: 30_000,
  });
  const service = useAsync(() => serviceRequestsFor(status), [status], {
    refreshMs: 30_000,
  });
  const rows = list.data
    ? filterRequests(
        list.data,
        { who, type: typeFilter, source },
        session.user_id,
      )
    : undefined;
  // Self-service portal rows carry no type or owner here, so they show only
  // while nothing narrows the list to something they are not.
  const showService = who === "all" && !typeFilter && source !== "device";
  const detail = useAsync(
    () => (open ? approvalFlowApi.get(open) : Promise.resolve(null)),
    [open],
    { onUnauthenticated },
  );

  return (
    <div className="space-y-4">
      <PageHeader
        title="Approvals"
        description="Every request waiting for a decision, from changes, devices, automation and people, with where it is in its approval policy."
        actions={
          <Button onClick={() => setAsking(true)}>
            <Plus className="size-4" /> Ask for approval
          </Button>
        }
      />
      {asking ? (
        <NewRequest
          onCancel={() => setAsking(false)}
          onDone={() => {
            setAsking(false);
            list.reload();
          }}
        />
      ) : null}
      <div className="flex flex-wrap gap-1" role="tablist">
        {STATUSES.map((s) => (
          <Button
            key={s.value || "all"}
            size="sm"
            intent={status === s.value ? "primary" : "neutral"}
            role="tab"
            aria-selected={status === s.value}
            onClick={() => setStatus(s.value)}
          >
            {s.label}
          </Button>
        ))}
      </div>
      {v2 ? (
        <div
          className="flex flex-wrap items-center gap-2"
          role="group"
          aria-label="Filters"
        >
          {/* Whose requests: tabs like the status row above, so the page
              keeps one look for its filters. */}
          <div
            className="flex flex-wrap gap-1"
            role="tablist"
            aria-label="Whose requests"
          >
            {(Object.keys(WHO_LABEL) as Who[]).map((w) => (
              <Button
                key={w}
                size="sm"
                intent={who === w ? "primary" : "neutral"}
                role="tab"
                aria-selected={who === w}
                onClick={() => setFilter("who", w === "all" ? "" : w)}
              >
                {WHO_LABEL[w]}
              </Button>
            ))}
          </div>
          <select
            aria-label="Type"
            className="h-8 rounded-md border bg-background px-2 text-[13px]"
            value={typeFilter}
            onChange={(e) => setFilter("type", e.target.value)}
          >
            <option value="">All types</option>
            {typesIn(list.data ?? []).map((t) => (
              <option key={t.value} value={t.value}>
                {t.label}
              </option>
            ))}
          </select>
          <select
            aria-label="Source"
            className="h-8 rounded-md border bg-background px-2 text-[13px]"
            value={source}
            onChange={(e) => setFilter("source", e.target.value)}
          >
            <option value="">All sources</option>
            <option value="device">From a device</option>
            <option value="self-service">Self-service</option>
          </select>
        </div>
      ) : null}
      {open && detail.data ? (
        <RequestDetail
          request={detail.data}
          session={session}
          onChanged={() => {
            detail.reload();
            list.reload();
          }}
        />
      ) : null}
      <section aria-label="Requests" className="rounded-lg border bg-card">
        {list.error ? (
          <ErrorState what="approval requests" onRetry={list.reload} />
        ) : !list.data ? (
          <BlockSkeleton />
        ) : (rows ?? []).length === 0 &&
          (!showService || (service.data ?? []).length === 0) ? (
          <p className="p-6 text-center text-sm text-muted-foreground">
            Nothing here.
          </p>
        ) : (
          <table className="w-full text-[13px]">
            <thead>
              <tr className="text-left text-muted-foreground">
                <th className="p-2">Request</th>
                <th className="p-2">Type</th>
                <th className="p-2">Asked</th>
                <th className="p-2">Progress</th>
                {v2 ? <th className="p-2">Step</th> : null}
                <th className="p-2" />
              </tr>
            </thead>
            <tbody>
              {(rows ?? []).map((r) => (
                <tr key={r.id} className="border-t">
                  <td className="p-2 font-medium">
                    {r.title}
                    {r.waiting_for_you ? (
                      <StatusChip tone="info" variant="tint" className="ml-2">
                        For you
                      </StatusChip>
                    ) : null}
                    {r.overdue ? (
                      <StatusChip tone="danger" variant="tint" className="ml-2">
                        Overdue
                      </StatusChip>
                    ) : null}
                  </td>
                  <td className="p-2">{r.type_label}</td>
                  <td className="p-2">{relativeTime(r.requested_at)}</td>
                  <td className="p-2">
                    <div className="space-y-1">
                      <span>{progressLabel(r)}</span>
                      <StageTrack stages={r.stages} />
                    </div>
                  </td>
                  {v2 ? <td className="p-2">{stepName(r)}</td> : null}
                  <td className="p-2 text-right">
                    <Button
                      intent="neutral"
                      size="sm"
                      onClick={() => setParams({ id: r.id })}
                    >
                      Open
                    </Button>
                  </td>
                </tr>
              ))}
              {(showService ? (service.data ?? []) : []).map((r) => (
                <tr key={"sr-" + r.id} className="border-t">
                  <td className="p-2 font-medium">
                    {r.subject}
                    <span className="ml-2 font-normal text-muted-foreground">
                      for {r.requester_email}
                    </span>
                  </td>
                  <td className="p-2">
                    Self-service: {SERVICE_KIND[r.kind] ?? r.kind}
                  </td>
                  <td className="p-2">{relativeTime(r.created_at)}</td>
                  <td className="p-2">
                    {SERVICE_STATUS_LABEL[r.status] ?? r.status}
                  </td>
                  {v2 ? (
                    <td className="p-2">
                      {SERVICE_STATUS_LABEL[r.status] ?? r.status}
                    </td>
                  ) : null}
                  <td className="p-2 text-right">
                    <Button asChild intent="neutral" size="sm">
                      <Link to="/service-requests">Open</Link>
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
