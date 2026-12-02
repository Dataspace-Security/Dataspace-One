import { Link } from "react-router-dom";
import { ListTree } from "lucide-react";
import { api, type AuditEntry } from "../lib/api";
import { actionParts, type Part } from "../lib/auditWords";
import { absoluteTime, relativeTime } from "../lib/format";
import type { RemoteSession } from "../lib/remote";
import { useAsync } from "../lib/useAsync";
import { cn } from "@/lib/utils";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { BlockSkeleton } from "../components/BlockSkeleton";

/**
 * A remote session's activity (remote-session.html's Activity card, and
 * the list's "View log"): every audit entry written about the session
 * (target_type "remote_session", target_id its id), oldest first. When the
 * audit log cannot be read -- a role without it, or an error -- the
 * session's own timestamps stand in, and the card says so.
 */

export type ActivityTone = "ok" | "pri" | "warn" | undefined;

export interface ActivityItem {
  key: string;
  at: string;
  parts: Part[];
  tone: ActivityTone;
  /** The audit action key, when the line comes from the audit log. */
  action?: string;
}

/** Owners, administrators and auditors read the audit log (the server's
 *  requireAuditor). */
export function mayReadAudit(role: string): boolean {
  return role === "owner" || role === "admin" || role === "auditor";
}

/** The audit link for one session's entries. */
export function sessionAuditHref(id: string): string {
  return `/audit?target_type=remote_session&target_id=${encodeURIComponent(id)}`;
}

const s = (d: Record<string, unknown> | undefined, k: string) =>
  typeof d?.[k] === "string" && (d[k] as string).trim()
    ? (d[k] as string).trim()
    : undefined;

/** One audit entry as a line of the session's activity. */
export function activityFromEntry(e: AuditEntry): ActivityItem {
  const d = e.detail;
  const person = s(d, "local_user") ?? "The person";
  const base = { key: `a${e.seq}`, at: e.occurred_at, action: e.action };
  switch (e.action) {
    case "remote.session.request":
      return {
        ...base,
        tone: undefined,
        parts: [
          "Request sent by ",
          { b: e.actor ?? s(d, "technician") ?? "a technician" },
        ],
      };
    case "remote.session.approve":
      return {
        ...base,
        tone: "ok",
        parts: ["Approved by ", { b: e.actor ?? "a second person" }],
      };
    case "remote.session.dispatch":
      return {
        ...base,
        tone: "pri",
        parts: ["Sent to the device by ", { b: e.actor ?? "the technician" }],
      };
    case "remote.session.consent": {
      const outcome = s(d, "outcome");
      if (outcome === "accepted")
        return { ...base, tone: "ok", parts: [{ b: person }, " accepted"] };
      if (outcome === "denied")
        return { ...base, tone: "warn", parts: [{ b: person }, " declined"] };
      if (outcome === "timed_out")
        return { ...base, tone: "warn", parts: ["No answer in time"] };
      break;
    }
    case "remote.session.capability.granted":
      return {
        ...base,
        tone: undefined,
        parts: [
          { b: person },
          ` allowed ${s(d, "capability") ?? "a capability"}`,
        ],
      };
    case "remote.session.capability.revoked":
      return {
        ...base,
        tone: undefined,
        parts: [
          { b: person },
          ` took back ${s(d, "capability") ?? "a capability"}`,
        ],
      };
    case "remote.session.closed": {
      const state = s(d, "state");
      const by = s(d, "ended_by");
      if (state === "ended")
        return {
          ...base,
          tone: undefined,
          parts: by ? ["Session ended by ", { b: by }] : ["Session ended"],
        };
      return {
        ...base,
        tone: undefined,
        parts: ["Request closed; nothing was shared"],
      };
    }
  }
  return { ...base, tone: undefined, parts: actionParts(e) };
}

/** The session's own timestamps as activity, when the log is not read. */
export function activityFromTimes(r: RemoteSession): ActivityItem[] {
  const person = r.local_user || "The person";
  const out: ActivityItem[] = [
    {
      key: "requested",
      at: r.requested_at,
      tone: undefined,
      parts: [
        "Request sent by ",
        { b: r.technician_email || r.technician_name },
      ],
    },
  ];
  if (r.prompted_at)
    out.push({
      key: "prompted",
      at: r.prompted_at,
      tone: undefined,
      parts: [`Request shown to ${r.local_user || "the person at the device"}`],
    });
  if (r.decided_at) {
    if (r.consent === "accepted")
      out.push({
        key: "decided",
        at: r.decided_at,
        tone: "ok",
        parts: [{ b: person }, " accepted"],
      });
    else if (r.consent === "denied")
      out.push({
        key: "decided",
        at: r.decided_at,
        tone: "warn",
        parts: [{ b: person }, " declined"],
      });
    else if (r.consent === "timed_out")
      out.push({
        key: "decided",
        at: r.decided_at,
        tone: "warn",
        parts: ["No answer in time"],
      });
  }
  if (r.started_at)
    out.push({
      key: "started",
      at: r.started_at,
      tone: "pri",
      parts: ["Connected"],
    });
  if (r.ended_at && r.state === "ended")
    out.push({
      key: "ended",
      at: r.ended_at,
      tone: undefined,
      parts: r.ended_by
        ? ["Session ended by ", { b: r.ended_by }]
        : ["Session ended"],
    });
  return out.sort((a, b) => a.at.localeCompare(b.at));
}

/**
 * The activity for one session: the audit log's entries when the role may
 * read them and the read works, else the session's timestamps. Re-read
 * every 15 s while the session is live.
 */
export function useSessionActivity(
  r: RemoteSession | undefined,
  canRead: boolean,
  live: boolean,
  enabled = true,
) {
  const id = r?.id;
  const log = useAsync(
    () =>
      id && canRead && enabled
        ? api.auditLog({
            target_type: "remote_session",
            target_id: id,
            limit: 100,
          })
        : Promise.resolve(undefined),
    [id, canRead, enabled],
    { refreshMs: live && enabled ? 15_000 : undefined },
  );
  const fromLog =
    log.data && log.data.entries.length > 0
      ? [...log.data.entries]
          .sort((a, b) => a.seq - b.seq)
          .map(activityFromEntry)
      : undefined;
  const source: "audit" | "times" = fromLog ? "audit" : "times";
  const items = fromLog ?? (r ? activityFromTimes(r) : []);
  return {
    items,
    source,
    loading: canRead && enabled && log.loading && !log.data && !log.error,
    error: log.error,
  };
}

function clock(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function PartsText({ parts }: { parts: Part[] }) {
  return (
    <>
      {parts.map((p, i) =>
        typeof p === "string" ? (
          <span key={i}>{p}</span>
        ) : (
          <b key={i} className="font-semibold text-foreground">
            {p.b}
          </b>
        ),
      )}
    </>
  );
}

/** The mockup's `.log` timeline: time, a dot on a hairline, the sentence. */
export function ActivityList({ items }: { items: ActivityItem[] }) {
  return (
    <ol aria-label="Activity" className="relative m-0 mt-2.5 list-none p-0">
      {items.map((it, i) => (
        <li
          key={it.key}
          data-tone={it.tone}
          className="relative grid grid-cols-[58px_14px_minmax(0,1fr)] gap-2 py-1.5 text-[12.5px] leading-[1.4]"
        >
          <span
            aria-hidden="true"
            className={cn(
              "absolute left-[71px] w-px bg-border",
              i === 0 ? "top-3" : "top-0",
              i === items.length - 1 ? "bottom-[calc(100%-12px)]" : "bottom-0",
            )}
          />
          <time
            dateTime={it.at}
            title={`${absoluteTime(it.at)} · ${relativeTime(it.at)}`}
            className="pt-px font-mono text-[11.5px] tabular-nums text-muted-foreground"
          >
            {clock(it.at)}
          </time>
          <span
            aria-hidden="true"
            className={cn(
              "relative z-[1] mt-1 size-[9px] justify-self-center rounded-full border-2",
              it.tone === "ok"
                ? "border-tone-success-dot bg-tone-success-dot"
                : it.tone === "pri"
                  ? "border-primary bg-primary"
                  : it.tone === "warn"
                    ? "border-tone-warning-dot bg-tone-warning-dot"
                    : "border-input bg-card",
            )}
          />
          <span className="text-foreground-secondary" title={it.action}>
            <PartsText parts={it.parts} />
          </span>
        </li>
      ))}
    </ol>
  );
}

/** Why the activity shows the session's times rather than the log. */
export function timesNote(canRead: boolean, error?: string): string {
  if (!canRead)
    return "From the session's own times: reading the audit log needs an owner, admin or auditor role.";
  if (error)
    return `From the session's own times: the audit log could not be read (${error}).`;
  return "From the session's own times: the audit log has no entry for this session yet.";
}

/** The list's "View log": the session's activity in a side sheet. */
export function SessionLogSheet({
  session: r,
  canRead,
  onClose,
}: {
  session: RemoteSession | undefined;
  canRead: boolean;
  onClose: () => void;
}) {
  const act = useSessionActivity(r, canRead, r?.state === "active", Boolean(r));
  return (
    <Sheet open={Boolean(r)} onOpenChange={(o) => (o ? null : onClose())}>
      <SheetContent className="flex w-full flex-col gap-0 overflow-y-auto p-0 sm:w-[420px] sm:max-w-[420px]">
        <SheetHeader className="border-b border-border px-5 py-4">
          <SheetTitle className="flex items-center gap-2 text-[15px]">
            <ListTree
              aria-hidden="true"
              className="size-4 text-muted-foreground"
            />
            Session log
          </SheetTitle>
          <SheetDescription className="text-[13px]">
            {r
              ? `${r.hostname} · requested ${relativeTime(r.requested_at)}. Every step of this session, from request and consent to the end.`
              : ""}
          </SheetDescription>
        </SheetHeader>
        <div className="flex flex-col gap-3 px-5 py-4">
          {act.loading ? (
            <BlockSkeleton rows={5} size="sm" />
          ) : (
            <>
              <ActivityList items={act.items} />
              <p className="m-0 text-[12.5px] text-muted-foreground">
                {act.source === "audit"
                  ? "Every line is an entry in the tamper-evident audit log."
                  : timesNote(canRead, act.error)}
              </p>
            </>
          )}
          {r && canRead ? (
            <Link
              to={sessionAuditHref(r.id)}
              className="text-[13px] font-medium text-link underline-offset-2 hover:underline"
            >
              Open these entries in the Audit log →
            </Link>
          ) : null}
        </div>
      </SheetContent>
    </Sheet>
  );
}
