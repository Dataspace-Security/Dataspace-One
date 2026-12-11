import { request } from "./api";

/** One (day, channel) row of what agents evaluated. */
export interface ActivityDay {
  day: string;
  channel: string;
  evaluated: number;
  reported: number;
  not_inspected: number;
  excluded: number;
}

export interface ActivityDaily {
  days: ActivityDay[];
  since: string;
  /** Whether this deployment keeps the full records (the activity archive). */
  archive: boolean;
}

/** One evaluated operation, flagged or not: metadata only, never content. */
export interface ActivityRecord {
  activity_id: string;
  device_id: string;
  occurred_at: string;
  channel: string;
  operation: string;
  correlation_id?: string;
  actor: { user: string; process?: string };
  object: { path: string; size: number; sha256?: string; true_type?: string };
  destination?: {
    kind?: string;
    domain?: string;
    path?: string;
    account?: string;
  };
  label?: string;
  inspected: boolean;
  detectors?: { detector: string; count: number; confidence: number }[];
  datasets?: unknown[];
  fingerprints?: unknown[];
  verdict: string;
  applied?: boolean;
  policy_id?: string;
  agent_version?: string;
  bundle_version: number;
  mode?: string;
  event_id?: string;
}

export interface ActivityPage {
  enabled: boolean;
  day?: string;
  records: ActivityRecord[];
  total?: number;
  next_offset?: number;
  truncated?: boolean;
}

export interface ActivityQuery {
  day: string;
  deviceId?: string;
  channel?: string;
  verdict?: string;
  show?: "" | "flagged" | "clean";
  q?: string;
  offset?: number;
  limit?: number;
}

export const activityApi = {
  deviceDaily: (deviceId: string, days = 30) =>
    request<ActivityDaily>(
      `/api/v1/devices/${encodeURIComponent(deviceId)}/activity/daily?days=${days}`,
    ),
  daily: (days = 30) =>
    request<ActivityDaily>(`/api/v1/activity/daily?days=${days}`),
  records: (q: ActivityQuery) => {
    const p = new URLSearchParams({ day: q.day });
    if (q.deviceId) p.set("device_id", q.deviceId);
    if (q.channel) p.set("channel", q.channel);
    if (q.verdict) p.set("verdict", q.verdict);
    if (q.show) p.set("show", q.show);
    if (q.q) p.set("q", q.q);
    if (q.offset) p.set("offset", String(q.offset));
    if (q.limit) p.set("limit", String(q.limit));
    return request<ActivityPage>(`/api/v1/activity?${p.toString()}`);
  },
};

/** A day's totals over its channels, newest day first. */
export interface DayTotal {
  day: string;
  evaluated: number;
  reported: number;
  notInspected: number;
  channels: { channel: string; evaluated: number; reported: number }[];
}

export function dayTotals(rows: ActivityDay[]): DayTotal[] {
  const byDay = new Map<string, DayTotal>();
  for (const r of rows) {
    let d = byDay.get(r.day);
    if (!d) {
      d = {
        day: r.day,
        evaluated: 0,
        reported: 0,
        notInspected: 0,
        channels: [],
      };
      byDay.set(r.day, d);
    }
    d.evaluated += r.evaluated;
    d.reported += r.reported;
    d.notInspected += r.not_inspected;
    d.channels.push({
      channel: r.channel,
      evaluated: r.evaluated,
      reported: r.reported,
    });
  }
  const out = [...byDay.values()].sort((a, b) => (a.day < b.day ? 1 : -1));
  for (const d of out) d.channels.sort((a, b) => b.evaluated - a.evaluated);
  return out;
}

/** Whether a record matched anything or became an event. */
export function isFlagged(r: ActivityRecord): boolean {
  return (
    (r.detectors?.length ?? 0) > 0 ||
    (r.datasets?.length ?? 0) > 0 ||
    (r.fingerprints?.length ?? 0) > 0 ||
    !!r.event_id
  );
}

/** Today's UTC day, YYYY-MM-DD: the activity log's days are UTC. */
export function utcToday(now = new Date()): string {
  return now.toISOString().slice(0, 10);
}
