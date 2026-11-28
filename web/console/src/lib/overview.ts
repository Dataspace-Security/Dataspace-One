import type { Incident, Summary, SummaryRange } from "./api";
import { isOverdue } from "./inbox";
import { bandOf, type RiskBand } from "./format";

/*
 * The Overview's numbers as plain functions: the Open incidents card's
 * figures and the hero's words. Nothing here renders, so the tests call
 * it directly. Every figure is computed from the same incident list the
 * queue reads, so the card, the sidebar badge and the Incidents stat band
 * cannot disagree.
 */

export interface OpenIncidentStats {
  open: number;
  overdue: number;
  /** Counts by the incident's own severity, for the distribution bar (C9). */
  severity: Record<RiskBand, number>;
  unassigned: number;
  /** Open and assigned to this person. */
  assignedToYou: number;
  /** How long the longest-open case has been open, as a word; null when
   *  nothing is open. */
  oldest: string | null;
  /** The three most recently opened cases, newest first. */
  newest: Incident[];
}

/** "40 h" / "3 d": the card's oldest-open figure, one word. */
export function ageWord(ms: number): string {
  const hours = Math.max(1, Math.round(ms / 3_600_000));
  if (hours < 48) return `${hours} h`;
  return `${Math.round(hours / 24)} d`;
}

export function openIncidentStats(
  incidents: readonly Incident[],
  selfId: string,
  now = Date.now(),
): OpenIncidentStats {
  const open = incidents.filter((i) => i.status !== "resolved");
  const severity: Record<RiskBand, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  let overdue = 0;
  let unassigned = 0;
  let assignedToYou = 0;
  let oldestMs: number | null = null;
  for (const i of open) {
    // The bar splits by the recorded severity; a score outside the known
    // severities falls into the band its score earns (bandOf), so the bar
    // still sums to the open count.
    const sev = (i.severity.toLowerCase() as RiskBand) in severity
      ? (i.severity.toLowerCase() as RiskBand)
      : bandOf(i.risk_score);
    severity[sev] = (severity[sev] ?? 0) + 1;
    if (isOverdue(i, now)) overdue += 1;
    if (!i.assigned_to) unassigned += 1;
    else if (i.assigned_to === selfId) assignedToYou += 1;
    const t = new Date(i.first_seen).getTime();
    if (oldestMs === null || t < oldestMs) oldestMs = t;
  }
  const newest = [...open]
    .sort(
      (a, b) =>
        new Date(b.first_seen).getTime() - new Date(a.first_seen).getTime(),
    )
    .slice(0, 3);
  return {
    open: open.length,
    overdue,
    severity,
    unassigned,
    assignedToYou,
    oldest: oldestMs === null ? null : ageWord(now - oldestMs),
    newest,
  };
}

/**
 * The hero's headline phrase, from the protection share. The G2 posture
 * score does not exist yet, so the words track the one real figure the
 * ring shows: how many of the live fleet are protected. No invented 0–100
 * score, no grade pill (that needs a week-over-week delta).
 */
export function protectionPhrase(
  protectedCount: number,
  fleetCount: number,
): string {
  if (fleetCount === 0) return "waiting for your first device";
  const share = Math.round((protectedCount / fleetCount) * 100);
  if (share === 100) return "fully protected";
  if (share >= 75) return "mostly protected";
  if (share >= 50) return "largely protected";
  if (share >= 25) return "partly protected";
  if (share > 0) return "only partly protected";
  return "not protected yet";
}

/** morning before 12:00, afternoon before 17:00, evening after. */
export function greeting(hour: number): string {
  if (hour < 12) return "Good morning";
  if (hour < 17) return "Good afternoon";
  return "Good evening";
}

/**
 * The first word of a display name, else the capitalised local part of the
 * email: "Samiran Patel" → "Samiran", "samiran@acme.in" → "Samiran".
 * Members is admin-only, so analysts read the name from their own email
 * (the server's session line), which always exists.
 */
export function firstName(
  display: string | undefined,
  email: string,
): string {
  const d = display?.trim();
  if (d) return d.split(/\s+/)[0] ?? d;
  const local = (email.split("@")[0] ?? email).trim();
  if (!local) return "there";
  return local.charAt(0).toUpperCase() + local.slice(1);
}

/**
 * The newest-incidents table: the first `limit` incidents still in "new",
 * in the order the server lists them (newest first), as the pre-revamp
 * Home showed. An incident somebody has picked up is in the queue, not
 * here.
 */
export function newIncidents(
  incidents: readonly Incident[] | undefined,
  limit = 8,
): Incident[] {
  return (incidents ?? []).filter((i) => i.status === "new").slice(0, limit);
}

/**
 * How many incidents are open, from the server's summary: every incident
 * not resolved, counted on the server, so the figure does not stop at the
 * length of the list page the browser holds.
 */
export function openCount(
  s: Pick<Summary, "incidents_open" | "incidents_investigating">,
): number {
  return s.incidents_open + s.incidents_investigating;
}

/**
 * The hero's sentence under the headline, as clauses joined by "; ". Each
 * clause is there only when its fact is: the monitor clause when no device
 * enforces and some record, the bundle clause while a rollout is active,
 * the blocked clause when anything was. "Blocked" is said only when a
 * device can enforce; while the whole fleet only records, the same count
 * is what would have been stopped, as the stat tile says.
 */
export function heroLede(input: {
  /** No device is set to enforce (lib/dashboard's monitorOnly). */
  monitorOnly: boolean;
  /** Devices set to monitor mode (EnforcementCapability.monitoring): what
   *  they are set to, not whether they have reported. */
  monitoring?: number;
  /** Devices that reported today (the page's reporting tile), when known. */
  reporting?: number;
  activeRollout?: { bundle_version: number; ring_name: string };
  /** Events with a block or quarantine verdict in the window. */
  blocked: number;
  range: SummaryRange;
}): string[] {
  const out: string[] = [];
  const m = input.monitoring ?? 0;
  if (input.monitorOnly && m > 0) {
    const set =
      m === 1
        ? "the 1 device is set to Monitor mode"
        : `all ${m} devices are set to Monitor mode`;
    out.push(
      input.reporting === 0
        ? `${set}; none has reported today`
        : `${set}, so nothing is blocked yet`,
    );
  }
  if (input.activeRollout)
    out.push(
      `bundle v${input.activeRollout.bundle_version} is at the ${input.activeRollout.ring_name} ring`,
    );
  if (input.blocked > 0) {
    const n = input.blocked;
    const events = `${n.toLocaleString()} ${n === 1 ? "event" : "events"}`;
    out.push(
      input.monitorOnly
        ? `${events} would have been stopped in the ${windowWords(input.range)}`
        : `${events} ${n === 1 ? "was" : "were"} blocked in the ${windowWords(input.range)}`,
    );
  }
  return out;
}

/** The lede as one sentence: its clauses joined, the first letter capital. */
export function ledeSentence(clauses: readonly string[]): string {
  const s = clauses.join("; ");
  return s ? `${s.charAt(0).toUpperCase()}${s.slice(1)}.` : "";
}

function windowWords(range: SummaryRange): string {
  return range === "7d"
    ? "last 7 days"
    : range === "30d"
      ? "last 30 days"
      : "last 24 hours";
}
