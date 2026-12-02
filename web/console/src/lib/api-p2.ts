import {
  request,
  type EventQuery,
  type EventRow,
  type Incident,
  type IncidentNote,
  type RiskFactor,
} from "./api";
import { withViewerTimeZone } from "./format";

/*
 * The p2 package's client: the single-incident read with its timeline (G6),
 * the grouped and totalled event page (GA12), the CSV export (GA13),
 * "Not sensitive?" (GA14) and record numbers (GA16). Server side:
 * internal/server/api/gaps_p2.go.
 */

/** INC-1043 for an incident with a number; the id's first eight characters
 *  (mono) for one from before numbers existed, never an invented number. */
export function incidentRef(i: Pick<Incident, "id" | "number">): string {
  return i.number
    ? `INC-${String(i.number).padStart(4, "0")}`
    : i.id.slice(0, 8);
}

/** REQ-0412 for a request with a number; its id's first eight otherwise. */
export function requestRef(r: { id: string; number?: number }): string {
  return r.number
    ? `REQ-${String(r.number).padStart(4, "0")}`
    : r.id.slice(0, 8);
}

/* --- GA12 ---------------------------------------------------------------- */

/** The event filters, with channel and verdict taking several values. */
export interface EventGroupQuery extends Omit<
  EventQuery,
  "channel" | "verdict" | "before"
> {
  channel?: string[] | string;
  verdict?: string[] | string;
  /** Fold repeats (the default) or list every event. */
  group?: boolean;
  offset?: number;
}

export interface EventOccurrence {
  id: string;
  occurred_at: string;
  operation: string;
  verdict: string;
  enforced: boolean;
  object_size?: number;
}

export interface EventGroup {
  /** The newest event of the run. */
  event: EventRow;
  count: number;
  first: string;
  last: string;
  /** Newest first, at most 50; `count` is always exact. */
  occurrences: EventOccurrence[];
  not_sensitive?: { count: number; mine: boolean; my_detector?: string };
}

export interface EventCounts {
  events: number;
  /** block and quarantine verdicts, enforced or not. */
  blocked: number;
  /** how many of `blocked` a device actually stopped. */
  blocked_enforced: number;
  /** warn and justify verdicts. */
  warned: number;
  /** events carrying a reason the person gave. */
  justified: number;
  by_channel: Record<string, number>;
}

export interface EventGroupPage {
  groups: EventGroup[];
  total_groups: number;
  total_events: number;
  offset: number;
  limit: number;
  grouped: boolean;
  counts: EventCounts;
}

/** The query string for the event filters, lists joined with commas. */
export function eventQueryString(q: EventGroupQuery): string {
  const out = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v === undefined || v === "" || v === null) continue;
    if (k === "group") {
      if (v === false) out.set("group", "0");
      continue;
    }
    if (Array.isArray(v)) {
      if (v.length) out.set(k, v.join(","));
      continue;
    }
    if (typeof v === "number" && v === 0 && k !== "offset") continue;
    if (k === "offset" && v === 0) continue;
    out.set(k, String(v));
  }
  const s = out.toString();
  return s ? `?${s}` : "";
}

/* --- G6 ------------------------------------------------------------------ */

export type TimelineKind =
  | "events"
  | "opened"
  | "assigned"
  | "status"
  | "note"
  | "tagged"
  | "ticket"
  | "escalated"
  | "sla_passed"
  | "resolved";

export interface TimelineItem {
  kind: TimelineKind;
  at: string;
  until?: string;
  actor?: string;
  /** For "assigned": who it went to; absent when it was unassigned. */
  assignee?: string;
  status?: string;
  resolution?: string;
  detail?: string;
  ok?: boolean;
  tags?: string[];
  removed?: boolean;
  note?: IncidentNote;
  event?: EventRow;
  count?: number;
  occurrences?: EventOccurrence[];
  policy_version?: number;
  sla_hours?: number;
}

export interface IncidentDetailResponse {
  incident: Incident;
  /** Oldest first. */
  timeline: TimelineItem[];
  event_groups: number;
  events_total: number;
  related: Incident[];
  same_person_others: number;
  why?: RiskFactor[];
}

export interface DetectorFeedback {
  detector: string;
  reports: number;
  events: number;
  last_at: string;
}

export const p2Api = {
  /** GET /api/v1/incidents/:id -- the incident, its story, why, related. */
  incident: (id: string) =>
    request<IncidentDetailResponse>(
      `/api/v1/incidents/${encodeURIComponent(id)}`,
    ).then((r) => ({
      ...r,
      timeline: r.timeline ?? [],
      related: r.related ?? [],
    })),

  /** GET /api/v1/events/groups -- one page of folded events, with totals. */
  eventGroups: (q: EventGroupQuery) =>
    request<EventGroupPage>(`/api/v1/events/groups${eventQueryString(q)}`).then(
      (r) => ({
        ...r,
        groups: r.groups ?? [],
      }),
    ),

  /** The CSV export's address for the same filters (a download link). */
  exportUrl: (q: EventGroupQuery) => {
    const { group: _g, offset: _o, limit: _l, ...filters } = q;
    void _g;
    void _o;
    void _l;
    return withViewerTimeZone(
      `/api/v1/events/export.csv${eventQueryString(filters)}`,
    );
  },

  /** POST /api/v1/events/:id/feedback -- "Not sensitive?". */
  reportNotSensitive: (eventId: string, detector?: string, note?: string) =>
    request<{ id: string; detector: string }>(
      `/api/v1/events/${encodeURIComponent(eventId)}/feedback`,
      {
        method: "POST",
        body: JSON.stringify({
          not_sensitive: true,
          detector: detector ?? "",
          note: note ?? "",
        }),
      },
    ),

  /** DELETE /api/v1/events/:id/feedback -- withdraw one's own report. */
  withdrawNotSensitive: (eventId: string) =>
    request<{ withdrawn: boolean }>(
      `/api/v1/events/${encodeURIComponent(eventId)}/feedback`,
      { method: "DELETE" },
    ),

  /** GET /api/v1/event-feedback/summary -- reports per detector. */
  feedbackSummary: (days = 30) =>
    request<{ days: number; detectors: DetectorFeedback[] | null }>(
      `/api/v1/event-feedback/summary?days=${days}`,
    ).then((r) => r.detectors ?? []),
};
