import { useState } from "react";
import {
  api,
  isIncidentChanged,
  type EvidenceItem,
  type Incident,
  type SessionInfo,
} from "../lib/api";
import { assignableMembers, memberLabel } from "../lib/assign";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Notice } from "./ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { incidentIsOpen } from "../lib/incidentLifecycle";

/**
 * Ownership, status, and the written record for one incident.
 *
 * Sits above the event list rather than below it: an incident with forty events
 * would otherwise bury every action on the page under a scroll.
 */
export function TriagePanel({
  incident,
  session,
  canTriage,
  onChanged,
  variant = "panel",
  showNotes = true,
  noteExtra,
}: {
  incident: Incident;
  session: SessionInfo;
  canTriage: boolean;
  /** message: what happened, for a page that reports it (Reopen says so,
   *  replacing a stale "resolved as" line). */
  onChanged: (message?: string) => void;
  /** "detail": the incident page's foot -- the owner line, then one row of
   *  note input, "Add note" and `noteExtra` (the mockup's note bar). */
  variant?: "panel" | "detail";
  /** List the notes here; the detail page's Story timeline draws them as
   *  marks instead. */
  showNotes?: boolean;
  /** Controls placed after "Add note" in the detail variant. */
  noteExtra?: React.ReactNode;
}) {
  const notes = useAsync(() => api.incidentNotes(incident.id), [incident.id]);
  // Who else the case can go to; only fetched for someone who may assign.
  const members = useAsync(
    () => (canTriage ? api.users() : Promise.resolve([])),
    [canTriage],
  );
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [draft, setDraft] = useState("");

  const act = async (fn: () => Promise<unknown>, message?: string) => {
    setBusy(true);
    setError(undefined);
    try {
      await fn();
      onChanged(message);
      notes.reload();
    } catch (err) {
      // A stale refusal is told by the incident page, which reloads.
      if (isIncidentChanged(err)) return;
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(false);
    }
  };

  // Each write names the owner and status this panel last showed, so a
  // stale tab is refused (409) rather than overriding a colleague.
  const owner = { assigned_to: incident.assigned_to ?? null };
  const takeIt = () =>
    act(() => api.assignIncident(incident.id, session.user_id, owner));
  const release = () => act(() => api.assignIncident(incident.id, null, owner));
  const handTo = (userId: string) =>
    act(() => api.assignIncident(incident.id, userId, owner));
  const others = assignableMembers(members.data ?? [], session.user_id).filter(
    (u) => u.id !== incident.assigned_to,
  );
  const reopen = () =>
    act(
      () =>
        api.setIncidentStatus(incident.id, "investigating", {
          status: incident.status,
        }),
      "Reopened.",
    );

  const addNote = (event: React.FormEvent) => {
    event.preventDefault();
    const body = draft.trim();
    if (!body) return;
    void act(async () => {
      await api.addIncidentNote(incident.id, body);
      setDraft("");
    });
  };

  const mine = incident.assigned_to === session.user_id;

  return (
    <div style={{ marginTop: 10 }}>
      {error ? <Notice>{error}</Notice> : null}

      <div className="filters" style={{ marginBottom: 8 }}>
        <span className="muted" style={{ fontSize: 12.5 }}>
          {incident.assigned_email
            ? `Assigned to ${incident.assigned_email}`
            : "Unassigned"}
        </span>

        {canTriage && !mine ? (
          <Button variant="outline" size="sm" onClick={takeIt} disabled={busy}>
            {incident.assigned_email ? "Take over" : "Assign to me"}
          </Button>
        ) : null}
        {canTriage && mine ? (
          <Button variant="outline" size="sm" onClick={release} disabled={busy}>
            Release
          </Button>
        ) : null}
        {canTriage && others.length > 0 ? (
          <Select
            value=""
            disabled={busy}
            onValueChange={(v) => {
              if (v) void handTo(v);
            }}
          >
            <SelectTrigger
              size="sm"
              aria-label="Assign to someone else"
              className="w-fit min-w-[130px] text-[12.5px]"
            >
              <SelectValue placeholder="Assign to…" />
            </SelectTrigger>
            <SelectContent>
              {others.map((u) => (
                <SelectItem key={u.id} value={u.id}>
                  {memberLabel(u)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        ) : null}

        {canTriage && !incidentIsOpen(incident.status) ? (
          <Button variant="outline" size="sm" onClick={reopen} disabled={busy}>
            Reopen
          </Button>
        ) : null}
      </div>

      {incident.resolved_email ? (
        <p
          className="text-xs text-muted-foreground mt-1.5"
          style={{ marginTop: -2 }}
        >
          Closed as {incident.resolution?.replace("_", " ")} by{" "}
          {incident.resolved_email}
          {incident.resolved_at ? (
            <span title={absoluteTime(incident.resolved_at)}>
              , {relativeTime(incident.resolved_at)}
            </span>
          ) : null}
          .
        </p>
      ) : null}

      {/* The written record. Append-only in the database, so the list only ever
          grows and nothing here offers to edit an entry. */}
      {showNotes ? (
        <div style={{ marginTop: 8 }}>
          {(notes.data ?? []).map((note) => (
            <div key={note.id} className="note">
              <div className="note-meta">
                <strong>{note.author_email}</strong>
                <span title={absoluteTime(note.created_at)}>
                  {relativeTime(note.created_at)}
                </span>
              </div>
              <div className="note-body">{note.body}</div>
            </div>
          ))}
          {(notes.data ?? []).length === 0 && variant === "panel" ? (
            <p className="text-xs text-muted-foreground mt-1.5">
              No notes yet.
            </p>
          ) : null}
        </div>
      ) : null}

      {variant === "detail" ? (
        <form
          className="mt-3 flex flex-wrap items-center gap-2 border-t border-border pt-3"
          onSubmit={addNote}
          aria-label="Add a note"
        >
          {canTriage ? (
            <>
              <Input
                id={`note-${incident.id}`}
                type="text"
                aria-label="Add a note for the team"
                className="h-9 min-w-0 flex-1 basis-[220px]"
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
                placeholder="Add a note for the team…"
                maxLength={8000}
              />
              <Button
                variant="outline"
                intent="neutral"
                type="submit"
                disabled={busy || !draft.trim()}
              >
                Add note
              </Button>
            </>
          ) : null}
          {noteExtra}
        </form>
      ) : canTriage ? (
        <form className="inline-form" onSubmit={addNote}>
          <div className="field" style={{ margin: 0, flex: 1 }}>
            <label htmlFor={`note-${incident.id}`}>Add a note</label>
            <Input
              id={`note-${incident.id}`}
              type="text"
              value={draft}
              onChange={(event) => setDraft(event.target.value)}
              placeholder="What did you find?"
              maxLength={8000}
            />
          </div>
          <Button
            variant="outline"
            size="sm"
            type="submit"
            disabled={busy || !draft.trim()}
          >
            Add
          </Button>
        </form>
      ) : null}
    </div>
  );
}

/**
 * Masked match evidence for one event.
 *
 * Two deliberate choices. It is never fetched until someone asks — every call
 * is written to the tenant's audit log, and a panel that loaded on render would
 * fill that log with entries nobody made, which is exactly how an access record
 * stops being worth reading. And a viewer without the grant is told the grant
 * exists rather than shown nothing, because a missing panel reads as a bug and
 * sends them to support instead of to their administrator.
 */
/** "No evidence was captured…": the server's sentence, capitalised. */
function sentenceCase(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function EvidencePanel({
  eventID,
  session,
  label = "Show evidence",
  icon,
  intent,
  stacked = false,
}: {
  eventID: string;
  session: SessionInfo;
  /** The button's words; "Evidence" in the detail page's note bar. */
  label?: string;
  icon?: React.ReactNode;
  intent?: "neutral";
  /** In a narrow column (the Events row's Actions): the answer wraps on
   *  its own line under the button instead of running off to its right. */
  stacked?: boolean;
}) {
  const [items, setItems] = useState<EvidenceItem[] | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);

  if (!session.may_view_evidence) {
    return (
      <span className="muted" style={{ fontSize: 12.5 }}>
        Evidence requires a separate grant
      </span>
    );
  }

  if (items) {
    return (
      <span
        className={
          stacked ? "evidence flex min-w-0 flex-wrap gap-1" : "evidence"
        }
      >
        {items.map((item) => (
          <Badge variant="muted" key={item.detector}>
            <span
              className="size-1.5 shrink-0 rounded-full bg-current"
              aria-hidden="true"
            />
            {item.detector} {item.redacted ?? ""}
            {item.count > 1 ? ` ×${item.count}` : ""}
            {item.content_sha256 ? (
              <span
                className="font-mono text-muted-foreground"
                title={`SHA-256 of the file inspected: ${item.content_sha256}`}
              >
                {" "}
                file {item.content_sha256.slice(0, 12)}…
              </span>
            ) : null}
          </Badge>
        ))}
      </span>
    );
  }

  const load = async () => {
    setBusy(true);
    setError(undefined);
    try {
      setItems(await api.eventEvidence(eventID));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load evidence");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Button
        variant="outline"
        size={intent ? "default" : "sm"}
        intent={intent}
        type="button"
        onClick={load}
        disabled={busy}
      >
        {icon}
        {busy ? "Loading…" : label}
      </Button>
      {error ? (
        stacked ? (
          <span
            role="status"
            className="block min-w-0 text-[12.5px] break-words whitespace-normal text-muted-foreground"
          >
            {sentenceCase(error)}
          </span>
        ) : (
          <span className="muted" style={{ fontSize: 12.5, marginLeft: 8 }}>
            {error}
          </span>
        )
      ) : null}
    </>
  );
}
