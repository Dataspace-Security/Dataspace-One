import {
  incidentWrite,
  request,
  type EventRow,
  type Incident,
  type IncidentExpectation,
} from "./api";
import {
  INCIDENT_STATUSES,
  STATUS_LABELS,
  incidentIsOpen,
} from "./incidentLifecycle";
import { v2Enabled } from "./v2flag";

/**
 * The triage inbox: the Incidents page an analyst clears a day's queue from.
 *
 * Status tabs with counts, multi-select with bulk actions, tags, false
 * positives that record what misfired, escalation to the subject's manager,
 * the tuning view those false positives feed, and trusted activity -- the
 * destinations whose events are recorded but open no incident.
 *
 * Server: internal/server/api/triage_inbox.go; migration 0103.
 */

export type IncidentStatus = Incident["status"];

/** Every incident by status, across the tenant -- not just the loaded page. */
export type StatusCounts = Record<IncidentStatus, number>;

export type InboxTab = IncidentStatus | "all";

export const INBOX_TABS: readonly { value: InboxTab; label: string }[] = [
  ...INCIDENT_STATUSES.map((value) => ({ value, label: STATUS_LABELS[value] })),
  { value: "all", label: "All" },
];

export const RESOLUTIONS = [
  { value: "true_positive", label: "True positive" },
  { value: "false_positive", label: "False positive" },
  { value: "accepted_risk", label: "Accepted risk" },
] as const;
export type ResolutionValue = (typeof RESOLUTIONS)[number]["value"];

/** Why a false positive misfired; the closed set 0103 checks. */
export const FP_CAUSES = [
  { value: "detector", label: "Detector matched the wrong thing" },
  { value: "destination", label: "Destination is sanctioned" },
  { value: "policy", label: "Rule is broader than intended" },
  { value: "other", label: "Something else" },
] as const;
export type FPCause = (typeof FP_CAUSES)[number]["value"];

/**
 * The counts for the tabs. The server's are the whole tenant; without them
 * (an older server) they are counted from the incidents loaded.
 */
export function statusCounts(
  incidents: readonly Pick<Incident, "status">[],
  server?: Partial<StatusCounts> | null,
): Record<InboxTab, number> {
  const local = Object.fromEntries(
    INCIDENT_STATUSES.map((s) => [s, 0]),
  ) as StatusCounts;
  for (const i of incidents) {
    if (i.status in local) local[i.status] += 1;
  }
  const counts = Object.fromEntries(
    INCIDENT_STATUSES.map((s) => [s, server?.[s] ?? local[s]]),
  ) as StatusCounts;
  return {
    ...counts,
    all: INCIDENT_STATUSES.reduce((n, s) => n + counts[s], 0),
  };
}

/** Open, past its SLA. Computed here rather than trusting the sweep's
 *  escalated_at, which runs on its own interval. */
export function isOverdue(
  incident: Pick<Incident, "status" | "sla_due_at">,
  now = Date.now(),
): boolean {
  return (
    incidentIsOpen(incident.status) &&
    !!incident.sla_due_at &&
    new Date(incident.sla_due_at).getTime() < now
  );
}

export interface QueueFilter {
  /** A status, "all", or "open" (every status but resolved and closed). */
  tab: InboxTab | "open";
  highOnly: boolean;
  overdueOnly: boolean;
  /** Only incidents carrying this tag; empty for any. */
  tag: string;
  /** "me", "none" (unassigned) or a user id; empty for anyone. */
  assignee?: string;
  /** The signed-in user, for assignee "me". */
  selfId?: string;
  /** Only this channel; empty for any. */
  channel?: string;
  /** Only incidents whose user reads exactly this (the value the list
   *  shows: a pseudonym while pseudonyms are on); empty for anyone. */
  user?: string;
}

export function filterQueue<T extends Incident>(
  incidents: readonly T[],
  f: QueueFilter,
  now = Date.now(),
): T[] {
  return incidents.filter(
    (i) =>
      (f.tab === "all" ||
        (f.tab === "open" ? incidentIsOpen(i.status) : i.status === f.tab)) &&
      (!f.highOnly || i.risk_score >= 60) &&
      (!f.assignee ||
        (f.assignee === "me"
          ? i.assigned_to === f.selfId
          : f.assignee === "none"
            ? !i.assigned_to
            : i.assigned_to === f.assignee)) &&
      (!f.channel || i.channel === f.channel) &&
      (!f.user || i.user_ref === f.user) &&
      (!f.overdueOnly || isOverdue(i, now)) &&
      (!f.tag || (i.tags ?? []).includes(f.tag)),
  );
}

/** Every tag in use on the loaded incidents, with how many carry it. */
export function tagCounts(
  incidents: readonly Pick<Incident, "tags">[],
): { tag: string; count: number }[] {
  const m = new Map<string, number>();
  for (const i of incidents) {
    for (const t of i.tags ?? []) m.set(t, (m.get(t) ?? 0) + 1);
  }
  return [...m.entries()]
    .map(([tag, count]) => ({ tag, count }))
    .sort((a, b) => b.count - a.count || a.tag.localeCompare(b.tag));
}

/** Lower-cases and collapses spaces, as the server does; "" if not a tag. */
export function normaliseTag(raw: string): string {
  const t = raw.trim().toLowerCase().split(/\s+/).join(" ");
  return /^[a-z0-9][a-z0-9 _.:/-]{0,39}$/.test(t) ? t : "";
}

/* --- Selection ----------------------------------------------------------- */

/** Toggles one id. Returns a new set. */
export function toggleSelected(
  selected: ReadonlySet<string>,
  id: string,
): Set<string> {
  const next = new Set(selected);
  if (next.has(id)) next.delete(id);
  else next.add(id);
  return next;
}

/** "Select all" on the visible rows: selects them all, or -- when they are
 *  all already selected -- clears them. Selections outside the view stay. */
export function toggleAllVisible(
  selected: ReadonlySet<string>,
  visibleIds: readonly string[],
): Set<string> {
  const next = new Set(selected);
  if (allVisibleSelected(selected, visibleIds)) {
    for (const id of visibleIds) next.delete(id);
  } else {
    for (const id of visibleIds) next.add(id);
  }
  return next;
}

export function allVisibleSelected(
  selected: ReadonlySet<string>,
  visibleIds: readonly string[],
): boolean {
  return visibleIds.length > 0 && visibleIds.every((id) => selected.has(id));
}

/**
 * Keeps only selected ids that are still visible. A bulk action acts on what
 * the analyst can see: an incident that left the tab after a reload must not
 * be resolved by a click made while looking at something else.
 */
export function pruneSelection(
  selected: ReadonlySet<string>,
  visibleIds: readonly string[],
): Set<string> {
  const visible = new Set(visibleIds);
  return new Set([...selected].filter((id) => visible.has(id)));
}

/** Tags carried by any selected incident: what "Remove tag" can offer. */
export function tagsInSelection(
  incidents: readonly Pick<Incident, "id" | "tags">[],
  selected: ReadonlySet<string>,
): string[] {
  const out = new Set<string>();
  for (const i of incidents) {
    if (selected.has(i.id)) for (const t of i.tags ?? []) out.add(t);
  }
  return [...out].sort();
}

/* --- False positives ----------------------------------------------------- */

/**
 * The detector to blame by default: the one reporting the most matches
 * across the incident's events. Ties go to the alphabetically first so the
 * default does not flicker between renders.
 */
export function likelyDetector(
  events: readonly Pick<EventRow, "matches">[],
): string {
  const totals = new Map<string, number>();
  for (const e of events) {
    for (const [d, m] of Object.entries(e.matches ?? {})) {
      totals.set(d, (totals.get(d) ?? 0) + (m?.count ?? 0));
    }
  }
  let best = "";
  let n = -1;
  for (const [d, c] of [...totals.entries()].sort(([a], [b]) =>
    a.localeCompare(b),
  )) {
    if (c > n) {
      best = d;
      n = c;
    }
  }
  return best;
}

/** The detectors the events reported, for the "what misfired" choice. */
export function detectorsIn(
  events: readonly Pick<EventRow, "matches">[],
): string[] {
  const out = new Set<string>();
  for (const e of events)
    for (const d of Object.keys(e.matches ?? {})) out.add(d);
  return [...out].sort();
}

/* --- Tuning -------------------------------------------------------------- */

export type SuggestionKind =
  | "raise_min_count"
  | "raise_confidence"
  | "trust_destination"
  | "move_to_simulate";

export interface TuningSuggestion {
  kind: SuggestionKind;
  policy_id: string;
  policy_name: string;
  detector?: string;
  destination?: string;
  current?: string;
  proposed?: string;
  avoided: number;
  kept_true: number;
  false_positives: number;
  resolved: number;
  rate: number;
  reason: string;
  score: number;
}

export interface PolicyRate {
  policy_id: string;
  policy_name: string;
  stage: string;
  resolved: number;
  false_positives: number;
  rate: number;
  top_detector?: string;
}

export interface DetectorRate {
  detector: string;
  resolved: number;
  false_positives: number;
  rate: number;
  policies: number;
}

export interface WarningPolicy {
  policy_id: string;
  policy_name: string;
  verdict: "warn" | "justify";
  prompts: number;
  proceeded: number;
  cancelled: number;
  justified: number;
  proceed_rate: number;
  reasons: { reason: string; count: number }[];
}

export interface TuningReport {
  days: number;
  policies: PolicyRate[];
  detectors: DetectorRate[];
  suggestions: TuningSuggestion[];
  warnings: WarningPolicy[];
}

/** Fewer closed cases than this is anecdote, not a rate (the server's
 *  minResolved). */
export const MIN_RESOLVED_FOR_RATE = 3;

/**
 * Orders suggestions for the page: the most misfires avoided first, weighted
 * by how bad the policy's rate is; then the narrower fix before the broader
 * one (a threshold or a trusted destination before sending a whole policy
 * back to Simulate); then by policy name, so the order is stable.
 */
export function rankSuggestions(
  suggestions: readonly TuningSuggestion[],
): TuningSuggestion[] {
  const breadth: Record<SuggestionKind, number> = {
    raise_min_count: 0,
    raise_confidence: 1,
    trust_destination: 2,
    move_to_simulate: 3,
  };
  const score = (s: TuningSuggestion) => s.avoided * (0.5 + s.rate);
  return [...suggestions].sort(
    (a, b) =>
      score(b) - score(a) ||
      breadth[a.kind] - breadth[b.kind] ||
      a.policy_name.localeCompare(b.policy_name),
  );
}

/** Rates worth showing: enough verdicts to mean something, worst first. */
export function rankRates<
  T extends { resolved: number; false_positives: number; rate: number },
>(rows: readonly T[], minResolved = MIN_RESOLVED_FOR_RATE): T[] {
  return rows
    .filter((r) => r.resolved >= minResolved && r.false_positives > 0)
    .sort(
      (a, b) =>
        b.rate - a.rate ||
        b.false_positives - a.false_positives ||
        b.resolved - a.resolved,
    );
}

/** The one-line change a suggestion proposes, in the editor's words. */
export function suggestionTitle(s: TuningSuggestion): string {
  switch (s.kind) {
    case "raise_min_count":
      return `Raise ${s.detector} min_count from ${s.current} to ${s.proposed}`;
    case "raise_confidence":
      return `Raise ${s.detector} confidence from ${s.current} to ${s.proposed}`;
    case "trust_destination":
      return `Add ${s.destination} to trusted activity`;
    case "move_to_simulate":
      return `Move back to Simulate (now ${s.current})`;
  }
}

/** Where a suggestion is acted on: the policy editor, deep-linked. Under
 *  v2 the editor is /policies/<id>/edit (/policies/<id> is the policy's own
 *  page); with v2 off it is /policies/<id>, as before. */
export function policyEditorLink(policyId: string): string {
  const id = encodeURIComponent(policyId);
  return v2Enabled() ? `/policies/${id}/edit` : `/policies/${id}`;
}

export function percent(rate: number): string {
  return `${Math.round(rate * 100)}%`;
}

/* --- Escalation and trusted activity -------------------------------------- */

export interface EscalationState {
  available: boolean;
  reason?: string;
  manager?: string;
  subject?: string;
  escalated_at?: string;
}

export interface TrustedActivity {
  id: string;
  destination?: string;
  destination_group?: string;
  policy_id?: string;
  policy_name?: string;
  note?: string;
  events_kept: number;
  last_kept_at?: string;
  created_by_email?: string;
  created_at: string;
  removed_at?: string;
  removed_by_email?: string;
}

export interface TrustedInput {
  destination?: string;
  destination_group?: string;
  policy_id?: string;
  note?: string;
}

/** What an entry trusts, in words. */
export function trustedScope(t: TrustedActivity): string {
  const where = t.destination
    ? t.destination
    : `destination group "${t.destination_group}"`;
  const which = t.policy_id
    ? t.policy_name
      ? `"${t.policy_name}"`
      : "a deleted policy"
    : "every policy";
  return `${where}, for ${which}`;
}

/** The host an event went to, when it has one worth trusting. */
export function trustableHost(
  e: Pick<EventRow, "destination_kind" | "destination_detail">,
): string {
  if (e.destination_kind !== "external" && e.destination_kind !== "personal")
    return "";
  return (e.destination_detail ?? "").trim().toLowerCase();
}

export type BulkAction =
  | { action: "assign"; assigned_to: string | null }
  | {
      action: "resolve";
      resolution: ResolutionValue;
      fp_detector?: string;
      fp_cause?: FPCause;
      /** Why: written to each incident closed as a note, and pointed at
       *  from its audit entry. */
      note?: string;
    }
  | { action: "tag" | "untag"; tags: string[] };

export interface BulkResult {
  action: string;
  changed: string[];
  skipped: number;
}

/** The queue's page size: the server's own ceiling per request. */
export const QUEUE_PAGE = 500;

/** The server's whole-workspace queue figures beside the status counts. */
export interface QueueCounts {
  /** Incidents matching the status asked for, in all. */
  matching: number;
  /** Open incidents past their SLA. */
  overdue: number;
  /** Open incidents nobody owns. */
  unassigned: number;
}

/** The server's status for a queue tab: "all" is every status. */
export function serverStatus(tab: InboxTab | "open"): string {
  return tab === "all" ? "" : tab;
}

/** One line saying what a bulk action did, including what it left alone. */
export function bulkSummary(r: BulkResult, verb: string): string {
  const n = r.changed.length;
  const head = `${verb} ${n} incident${n === 1 ? "" : "s"}.`;
  if (!r.skipped) return head;
  return `${head} ${r.skipped} skipped (already resolved, or no longer there).`;
}

export const inboxApi = {
  /** One page of the queue, highest risk first. status is a status,
   *  "open" or "" for all; queue says how many match it in all (so the page
   *  can say "the first N of M") and the open incidents past SLA or with no
   *  owner, across the whole workspace. */
  incidents: (
    opts: {
      status?: string;
      offset?: number;
      limit?: number;
      /** The tenant structure as filter dimensions (PRD 15). */
      org?: {
        business_unit_id?: string | null;
        department_id?: string | null;
        location_id?: string | null;
      };
    } = {},
  ) => {
    const q = new URLSearchParams({ limit: String(opts.limit ?? QUEUE_PAGE) });
    if (opts.status) q.set("status", opts.status);
    if (opts.offset) q.set("offset", String(opts.offset));
    for (const [k, v] of Object.entries(opts.org ?? {})) if (v) q.set(k, v);
    return request<{
      incidents: Incident[] | null;
      counts?: Partial<StatusCounts>;
      queue?: QueueCounts;
    }>(`/api/v1/incidents?${q.toString()}`).then((r) => ({
      incidents: r.incidents ?? [],
      counts: r.counts,
      queue: r.queue,
    }));
  },
  resolve: (
    id: string,
    resolution: ResolutionValue,
    fp?: { fp_detector?: string; fp_cause?: FPCause },
    expect?: IncidentExpectation,
  ) =>
    incidentWrite<{ status: string }>(
      id,
      `/api/v1/incidents/${id}/resolve`,
      { resolution, ...(fp ?? {}) },
      expect,
    ),
  tags: (id: string, change: { add?: string[]; remove?: string[] }) =>
    request<{ tags: string[] }>(`/api/v1/incidents/${id}/tags`, {
      method: "POST",
      body: JSON.stringify(change),
    }),
  bulk: (ids: readonly string[], action: BulkAction) =>
    request<BulkResult>("/api/v1/incidents/bulk", {
      method: "POST",
      body: JSON.stringify({ ids, ...action }),
    }),
  escalation: (id: string) =>
    request<EscalationState>(`/api/v1/incidents/${id}/escalation`),
  escalate: (id: string, note: string) =>
    request<{ manager: string; escalated_at: string }>(
      `/api/v1/incidents/${id}/escalate`,
      { method: "POST", body: JSON.stringify({ note }) },
    ),
  tuning: (days = 30) =>
    request<TuningReport>(`/api/v1/incidents/tuning?days=${days}`).then(
      (r) => ({
        ...r,
        policies: r.policies ?? [],
        detectors: r.detectors ?? [],
        suggestions: r.suggestions ?? [],
        warnings: (r.warnings ?? []).map((w) => ({
          ...w,
          reasons: w.reasons ?? [],
        })),
      }),
    ),
  trusted: (includeRemoved = false) =>
    request<{ entries: TrustedActivity[] | null }>(
      `/api/v1/trusted-activity${includeRemoved ? "?removed=1" : ""}`,
    ).then((r) => r.entries ?? []),
  trust: (input: TrustedInput) =>
    request<TrustedActivity>("/api/v1/trusted-activity", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  untrust: (id: string) =>
    request<{ id: string }>(`/api/v1/trusted-activity/${id}/remove`, {
      method: "POST",
    }),
  restoreTrust: (id: string) =>
    request<{ id: string }>(`/api/v1/trusted-activity/${id}/restore`, {
      method: "POST",
    }),
};
