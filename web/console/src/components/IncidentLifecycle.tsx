// The incident lifecycle (PRD 51) and the user-action grouping of events
// (PRD 50) on the incident and event pages.
//
// StatusHistory shows every status change the server recorded (0451): from,
// to, who, why, and whether it was a reopen. CorrelatedAction shows the other
// events of the same user action -- the forty files of one copy -- so an
// analyst reads one action, not forty unrelated rows.

import { useState } from "react";
import { Link } from "react-router-dom";
import {
  api,
  type CorrelatedEvents,
  type IncidentStatusHistory,
} from "../lib/api";
import { statusLabel } from "../lib/incidentLifecycle";
import { StatusBadge } from "./ui";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

function when(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

/** Every status change of an incident, oldest first. */
export function StatusHistory({
  history,
  loading,
  error,
  className,
}: {
  history?: IncidentStatusHistory | null;
  loading?: boolean;
  error?: string;
  className?: string;
}) {
  return (
    <section className={className} aria-labelledby="incident-status-history">
      <h2
        id="incident-status-history"
        className="m-0 mb-3 text-[15px] font-semibold text-foreground"
      >
        Status history
        {history && history.reopen_count > 0 ? (
          <span className="ml-2 text-xs font-normal text-warning">
            reopened {history.reopen_count}{" "}
            {history.reopen_count === 1 ? "time" : "times"}
          </span>
        ) : null}
      </h2>
      {error ? (
        <p className="text-[13px] text-foreground-secondary">
          The status history could not be loaded.
        </p>
      ) : loading && !history ? (
        <p className="text-[13px] text-foreground-secondary">Loading…</p>
      ) : !history || history.history.length === 0 ? (
        <p className="text-[13px] text-foreground-secondary">
          No status changes yet: it has been {statusLabel(history?.status ?? "new").toLowerCase()} since it opened.
        </p>
      ) : (
        <ol className="m-0 list-none space-y-2 p-0" aria-label="Status changes">
          {history.history.map((c) => (
            <li key={c.id} className="text-[13px]">
              <div className="flex flex-wrap items-center gap-1.5">
                <StatusBadge status={c.from_status} />
                <span aria-hidden="true">→</span>
                <span className="sr-only">to</span>
                <StatusBadge status={c.to_status} />
                {c.reopened ? (
                  <span className="text-xs font-semibold text-warning">
                    Reopened
                  </span>
                ) : null}
              </div>
              <div className="mt-0.5 text-xs text-muted-foreground">
                {c.actor === "system" ? "By the system" : `By ${c.actor}`} ·{" "}
                {when(c.created_at)}
              </div>
              {c.reason ? (
                <div className="mt-0.5 text-foreground-secondary">
                  {c.reason}
                </div>
              ) : null}
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

/**
 * "1 of 40 in this action": a button beside an event that is one of several
 * from one user action, which lists the others when pressed. Renders nothing
 * for an event that is alone (or from an agent older than correlation ids).
 */
export function CorrelatedAction({
  correlationId,
  count,
  currentEventId,
  className,
}: {
  correlationId?: string;
  count?: number;
  currentEventId?: string;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  const [data, setData] = useState<CorrelatedEvents | null>(null);
  const [error, setError] = useState<string | undefined>();
  if (!correlationId || !count || count < 2) return null;

  const toggle = async () => {
    const next = !open;
    setOpen(next);
    if (next && !data) {
      try {
        setData(await api.correlatedEvents(correlationId));
      } catch (err) {
        setError(
          err instanceof Error ? err.message : "Could not load the action",
        );
      }
    }
  };

  return (
    <div className={cn("text-xs", className)}>
      <Button
        type="button"
        variant="link"
        size="sm"
        className="h-auto p-0 text-xs"
        aria-expanded={open}
        onClick={() => void toggle()}
      >
        One of {count} events in this action
      </Button>
      {open ? (
        error ? (
          <p className="mt-1 text-foreground-secondary">{error}</p>
        ) : !data ? (
          <p className="mt-1 text-foreground-secondary">Loading…</p>
        ) : (
          <ul
            className="mt-1 list-none space-y-0.5 p-0"
            aria-label="Events in this action"
          >
            {data.events.map((e) => (
              <li
                key={e.id}
                className={cn(
                  "[overflow-wrap:anywhere]",
                  e.id === currentEventId && "font-semibold",
                )}
              >
                {when(e.occurred_at)} · {e.operation} ·{" "}
                {e.object_path || e.channel} · {e.verdict}
                {e.incident_id ? (
                  <>
                    {" "}
                    ·{" "}
                    <Link to={`/incidents/${e.incident_id}`}>incident</Link>
                  </>
                ) : null}
              </li>
            ))}
            {data.truncated ? (
              <li className="text-muted-foreground">
                The first {data.events.length} of {data.total} are shown.
              </li>
            ) : null}
          </ul>
        )
      ) : null}
    </div>
  );
}
