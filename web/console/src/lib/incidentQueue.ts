import type { Incident } from "./api";
import { incidentRef } from "./api-p2";
import { toCsv } from "./csv";
import { channelLabel, type RiskBand } from "./format";
import { incidentSentence as plainSentence } from "./incidentSentence";
import { isOverdue, type InboxTab } from "./inbox";
import { INCIDENT_STATUSES, incidentIsOpen } from "./incidentLifecycle";

/*
 * The triage queue's own words and orders, as plain functions: the
 * "what happened" sentence, the risk floors, the row order, the SLA cell
 * and the URL filters. Kept beside lib/inbox.ts (the queue's data layer)
 * as its view layer, and unit-testable without a DOM.
 */

/**
 * The "What happened" line of a queue row, from the incident's own fields —
 * never a per-row fetch. The match counts a richer sentence would name
 * live on the events, not on the incident record, so until they ride the
 * record (GA6/GA19) the row says the burst's shape: how many, over which
 * channel, under which policy.
 */
export function incidentSentence(
  incident: Pick<
    Incident,
    "channel" | "event_count" | "policy_name" | "summary"
  >,
): string {
  // With the incident's top event in brief (the server sends it on every
  // incident row), the plain sentence the mockup shows: "Copied a file with
  // 412 Aadhaar numbers to a USB drive, 6 times" (lib/incidentSentence.ts).
  if (incident.summary) return plainSentence(incident);
  const n = incident.event_count;
  const where = channelLabel(incident.channel).toLowerCase();
  const policy = incident.policy_name
    ? `under "${incident.policy_name}"`
    : "under a deleted policy";
  return `${n} ${where} event${n === 1 ? "" : "s"} matched ${policy}`;
}

/**
 * The "Risk at least" floors, the same numbers the Events page's risk
 * filter offers (events.md §4.3: ≥ Low 20, ≥ Medium 40, ≥ High 60) — the
 * queue's old "Risk ≥ High" chip was the ≥ 60 floor, so "High" keeps its
 * meaning. "Critical" is the top step (≥ 80, where bandOf turns
 * critical).
 */
export const RISK_MIN: Record<RiskBand, number> = {
  low: 20,
  medium: 40,
  high: 60,
  critical: 80,
};

export const QUEUE_RISK_VALUES: readonly RiskBand[] = [
  "low",
  "medium",
  "high",
  "critical",
];

/** The floor a ?risk= value carries; undefined (no floor) for "any". */
export function riskFloor(risk: string | undefined): number | undefined {
  if (!risk) return undefined;
  return RISK_MIN[risk as RiskBand];
}

export type QueueSort = "default" | "risk" | "sla" | "time";

/**
 * The queue's order. The default puts the worst first: overdue, then risk
 * descending, then the oldest first_seen (the case that has been open the
 * longest among equals).
 */
export function queueSort<T extends Incident>(
  rows: readonly T[],
  sort: QueueSort,
  now = Date.now(),
): T[] {
  const out = [...rows];
  switch (sort) {
    case "risk":
      out.sort((a, b) => b.risk_score - a.risk_score);
      break;
    case "sla":
      out.sort((a, b) => slaKey(a, now) - slaKey(b, now));
      break;
    case "time":
      out.sort(
        (a, b) =>
          new Date(b.first_seen).getTime() - new Date(a.first_seen).getTime(),
      );
      break;
    default:
      out.sort(
        (a, b) =>
          (isOverdue(a, now) ? 0 : 1) - (isOverdue(b, now) ? 0 : 1) ||
          b.risk_score - a.risk_score ||
          new Date(a.first_seen).getTime() - new Date(b.first_seen).getTime(),
      );
  }
  return out;
}

/**
 * The "SLA" sort key: the past deadline sorts first (most overdue first),
 * then the nearest coming deadline, then the no-deadline rows last. One
 * monotonic value keeps the direction the same as the default's "worst
 * first".
 */
function slaKey(incident: Pick<Incident, "sla_due_at">, now: number): number {
  if (!incident.sla_due_at) return Number.MAX_SAFE_INTEGER;
  const t = new Date(incident.sla_due_at).getTime();
  return t <= now ? t : now + (Number.MAX_SAFE_INTEGER / 2 + (t - now) / 1e6);
}

/* --- The SLA cell (C11): badge word, tone and the 4 px bar -------------- */

export interface SlaCell {
  label: string;
  tone: "danger" | "warning" | "success" | "neutral";
  /** The bar's fill, 0–100; null when no SLA was ever set. */
  fill: number | null;
  /** The deadline has passed and the case is still open. */
  overdue: boolean;
}

/**
 * "Overdue 4 h" (red, full bar), "6 h left" (amber under 24 h), "2 d left"
 * (green). An incident with no `sla_due_at` never had an SLA set: the cell
 * says so in neutral with no bar, instead of a fake 0 %.
 */
export function slaCell(
  incident: Pick<Incident, "status" | "sla_due_at" | "first_seen">,
  now = Date.now(),
): SlaCell {
  if (!incident.sla_due_at)
    return { label: "No SLA set", tone: "neutral", fill: null, overdue: false };
  const due = new Date(incident.sla_due_at).getTime();
  const ms = due - now;
  const hours = Math.max(1, Math.round(Math.abs(ms) / 3_600_000));
  const word = hours < 48 ? `${hours} h` : `${Math.round(hours / 24)} d`;
  if (ms < 0)
    return {
      label: `Overdue ${word}`,
      tone: "danger",
      fill: 100,
      overdue: incidentIsOpen(incident.status),
    };
  // The bar is the window's elapsed share: from first_seen to the
  // deadline, so a half-used window paints half the bar.
  const opened = new Date(incident.first_seen).getTime();
  const windowMs = due - Math.min(opened, due);
  const elapsed = Math.min(Math.max(0, now - Math.min(opened, now)), windowMs);
  return {
    label: `${word} left`,
    tone: ms < 24 * 3_600_000 ? "warning" : "success",
    fill: windowMs > 0 ? Math.round((elapsed / windowMs) * 100) : 0,
    overdue: false,
  };
}

/* --- The URL filters ------------------------------------------------------ */

/**
 * The status tab's filter. "open" (the queue's default) is every status
 * except resolved — an incident somebody picked up and left is still open
 * and still overdue-able, which is why the default is not just "new".
 */
export function statusMatches(
  incident: Pick<Incident, "status">,
  status: string | undefined,
): boolean {
  if (!status || status === "open") return incidentIsOpen(incident.status);
  if (status === "all") return true;
  return incident.status === status;
}

/** The assignee filter: "me", "none", or a user id. */
export function assigneeMatches(
  incident: Pick<Incident, "assigned_to">,
  filter: string | undefined,
  selfId?: string,
): boolean {
  if (!filter) return true;
  if (filter === "me") return incident.assigned_to === selfId;
  if (filter === "none") return !incident.assigned_to;
  return incident.assigned_to === filter;
}

/* --- Saved views (localStorage only, per person, per browser) ----------- */

export interface SavedView {
  name: string;
  status?: string;
  risk?: string;
  assignee?: string;
  channel?: string;
  overdue?: boolean;
  tag?: string;
  sort?: string;
  /** The person filter (?user=), as the list shows them. */
  user?: string;
  /** The search box (?q=). */
  q?: string;
  savedAt: string;
}

export function savedViewsKey(userId: string): string {
  return `dlp-saved-views:${userId}`;
}

export function readSavedViews(userId: string): SavedView[] {
  try {
    const raw = localStorage.getItem(savedViewsKey(userId));
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as SavedView[]) : [];
  } catch {
    // Corrupt JSON or no storage: the list is empty, nothing is lost
    // silently.
    return [];
  }
}

export function writeSavedViews(userId: string, views: SavedView[]): void {
  try {
    localStorage.setItem(savedViewsKey(userId), JSON.stringify(views));
  } catch {
    // Private window: views live for the session only. The feature still
    // works; persistence is the one thing that quietly goes away.
  }
}

/* --- The queue's filters in the URL (FUNCTIONAL: useSearchParams) -------- */

export type QueueTab = InboxTab | "open";

export const QUEUE_TABS: readonly QueueTab[] = [
  "open",
  ...INCIDENT_STATUSES,
  "all",
];

/** The Risk select: a floor from RISK_MIN, or "" for any. */
export type QueueRisk = "" | RiskBand;

export interface QueueUrlState {
  status: QueueTab;
  /** A floor ("high" is risk 60+, as it always was) or "" for any. */
  risk: QueueRisk;
  /** "me", "none" or a user id; "" for anyone. */
  assignee: string;
  channel: string;
  overdue: boolean;
  tag: string;
  /** The row order; "default" is overdue, then risk, then oldest. */
  sort: QueueSort;
  /** One person, as the list shows them (the Overview's people links);
   *  "" for anyone. Optional so older callers keep compiling. */
  user?: string;
  /** The search box: words matched against what the row shows (see
   *  matchesQueueSearch); "" for none. Optional, as user is. */
  q?: string;
}

const QUEUE_SORTS: readonly QueueSort[] = ["default", "risk", "sla", "time"];

function readRisk(v: string | null | undefined): QueueRisk {
  return (QUEUE_RISK_VALUES as readonly string[]).includes(v ?? "")
    ? (v as RiskBand)
    : "";
}

/** The tab a link with no ?status= opens on: Open, as the mockup does, or
 *  All when it arrives for overdue incidents (the Overview's link). */
function defaultStatus(overdue: boolean): QueueTab {
  return overdue ? "all" : "open";
}

/** The queue's filters from the address bar. */
export function readQueueUrl(params: URLSearchParams): QueueUrlState {
  const overdue = params.get("overdue") === "1";
  const raw = params.get("status") ?? "";
  const status = (QUEUE_TABS as readonly string[]).includes(raw)
    ? (raw as QueueTab)
    : defaultStatus(overdue);
  return {
    status,
    risk: readRisk(params.get("risk")),
    assignee: params.get("assignee") ?? "",
    channel: params.get("channel") ?? "",
    overdue,
    tag: params.get("tag") ?? "",
    sort: (QUEUE_SORTS as readonly string[]).includes(params.get("sort") ?? "")
      ? (params.get("sort") as QueueSort)
      : "default",
    // Only when present, so a plain queue's state (and a saved view made
    // from it) has the same shape as before.
    ...(params.get("user") ? { user: params.get("user")! } : {}),
    ...(params.get("q") ? { q: params.get("q")! } : {}),
  };
}

/** The address for a set of filters, keeping every other parameter (?id=,
 *  ?view=). Defaults are left out, so the plain queue stays /incidents. */
export function writeQueueUrl(
  params: URLSearchParams,
  s: QueueUrlState,
): URLSearchParams {
  const next = new URLSearchParams(params);
  const set = (k: string, v: string) => (v ? next.set(k, v) : next.delete(k));
  set("status", s.status === defaultStatus(s.overdue) ? "" : s.status);
  set("risk", s.risk);
  set("assignee", s.assignee);
  set("channel", s.channel);
  set("overdue", s.overdue ? "1" : "");
  set("tag", s.tag);
  set("sort", s.sort === "default" ? "" : s.sort);
  set("user", s.user ?? "");
  set("q", (s.q ?? "").trim() ? (s.q ?? "") : "");
  return next;
}

/** A saved view's filters as URL state (fields an older entry lacks are
 *  the defaults). */
export function viewToUrlState(v: SavedView): QueueUrlState {
  const overdue = !!v.overdue;
  return {
    status: (QUEUE_TABS as readonly string[]).includes(v.status ?? "")
      ? (v.status as QueueTab)
      : defaultStatus(overdue),
    risk: readRisk(v.risk),
    assignee: v.assignee ?? "",
    channel: v.channel ?? "",
    overdue,
    tag: v.tag ?? "",
    sort: (QUEUE_SORTS as readonly string[]).includes(v.sort ?? "")
      ? (v.sort as QueueSort)
      : "default",
    ...(v.user ? { user: v.user } : {}),
    ...(v.q ? { q: v.q } : {}),
  };
}

/** Adds or replaces (by name, case-insensitive) a saved view. */
export function upsertSavedView(
  views: readonly SavedView[],
  name: string,
  s: QueueUrlState,
  now = new Date(),
): SavedView[] {
  const clean = name.trim().slice(0, 60);
  const entry: SavedView = {
    name: clean,
    status: s.status,
    risk: s.risk || undefined,
    assignee: s.assignee || undefined,
    channel: s.channel || undefined,
    overdue: s.overdue || undefined,
    tag: s.tag || undefined,
    sort: s.sort === "default" ? undefined : s.sort,
    user: s.user || undefined,
    q: s.q?.trim() || undefined,
    savedAt: now.toISOString(),
  };
  return [
    ...views.filter((v) => v.name.toLowerCase() !== clean.toLowerCase()),
    entry,
  ];
}

/** The keyboard cursor after J (down) or K (up), clamped to the list. */
export function moveCursor(
  cursor: number,
  key: "j" | "k",
  length: number,
): number {
  if (length === 0) return -1;
  if (cursor < 0) return 0;
  return key === "j"
    ? Math.min(cursor + 1, length - 1)
    : Math.max(cursor - 1, 0);
}

/* --- The way back from an incident to the queue ------------------------- */

/** Where the incident page's "Incidents" crumb and Esc return to: the queue
 *  with the filters it was opened from. Kept for this tab only. */
export const QUEUE_BACK_KEY = "dlp-incidents-back";

export function rememberQueue(search: string): void {
  try {
    sessionStorage.setItem(QUEUE_BACK_KEY, search);
  } catch {
    // No storage: the crumb opens the plain queue.
  }
}

/** The address of one incident's page. */
export function incidentPath(id: string): string {
  return `/incidents/${encodeURIComponent(id)}`;
}

/* --- Search and export (I-4) --------------------------------------------- */

/** The INC number a query names: "INC-0043", "inc43", "#43" or "43". */
function numberQuery(q: string): number | undefined {
  const m = /^(?:inc[-\s]?|#)?0*(\d{1,9})$/i.exec(q.trim());
  return m ? Number(m[1]) : undefined;
}

/**
 * Whether a queue row matches the search box. Every word must match one of
 * what the row shows or opens: the INC number or id, the "what happened"
 * sentence, the person as shown (a pseudonym while pseudonyms are on, so a
 * search never answers who a pseudonym is), the device, the file, the
 * policy, the channel, the owner and the tags. Case-insensitive.
 */
export function matchesQueueSearch(incident: Incident, q: string): boolean {
  const query = q.trim();
  if (!query) return true;
  const n = numberQuery(query);
  if (n !== undefined && incident.number === n) return true;
  const hay = [
    incidentRef(incident),
    incident.id,
    incidentSentence(incident),
    incident.user_ref ?? "",
    incident.hostname ?? "",
    incident.summary?.object_path ?? "",
    incident.summary?.destination_detail ?? "",
    incident.policy_name ?? "",
    incident.channel ? channelLabel(incident.channel) : "",
    incident.assigned_email ?? "",
    ...(incident.tags ?? []),
  ]
    .join("\n")
    .toLowerCase();
  return query
    .toLowerCase()
    .split(/\s+/)
    .every((word) => hay.includes(word));
}

/** An ISO UTC time for a CSV cell, or "" when there is none. */
function isoCell(t: string | undefined | null): string {
  if (!t) return "";
  const d = new Date(t);
  return Number.isNaN(d.getTime()) ? "" : d.toISOString();
}

/**
 * The CSV of the queue rows on screen, in their order. Times are ISO UTC,
 * as the Events export writes them; every cell goes through lib/csv, so a
 * hostname, tag or file name someone else chose can never run as a
 * spreadsheet formula.
 */
export function queueCsv(rows: readonly Incident[], now = Date.now()): string {
  const head = [
    "Reference",
    "Risk",
    "What happened",
    "Person",
    "Device",
    "Channel",
    "Policy",
    "Status",
    "Resolution",
    "Owner",
    "SLA due (UTC)",
    "Overdue",
    "First seen (UTC)",
    "Last seen (UTC)",
    "Events",
    "Tags",
    "Incident ID",
  ];
  return toCsv(
    head,
    rows.map((i) => [
      incidentRef(i),
      i.risk_score,
      incidentSentence(i),
      i.user_ref ?? "",
      i.hostname ?? "",
      i.channel ? channelLabel(i.channel) : "",
      i.policy_name ?? "",
      i.status,
      i.resolution ?? "",
      i.assigned_email ?? "",
      isoCell(i.sla_due_at),
      isOverdue(i, now) ? "yes" : "no",
      isoCell(i.first_seen),
      isoCell(i.last_seen),
      i.event_count,
      (i.tags ?? []).join("; "),
      i.id,
    ]),
  );
}
