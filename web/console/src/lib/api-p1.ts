import { request } from "./api";
import type { SummaryRange } from "./api";

/*
 * Build package p1 (Overview and shell): the posture score (G2, GA5), where
 * data tried to go (G5) and what each OS can block (GA7). The G1/G3 fields
 * ride on RangedSummary in api.ts.
 */

/** One of the posture score's four parts (GET /api/v1/posture). */
export interface PostureFactor {
  key: "devices" | "policies" | "sla" | "patches";
  label: string;
  /** 0..max (25). */
  points: number;
  max: number;
  numerator: number;
  denominator: number;
  /** The share, rounded; null when nothing is measured yet. */
  percent: number | null;
  measured: boolean;
  /** What the part counts, or why it is not measured. */
  detail: string;
  /** False when the workspace cannot raise it itself (Patcher not in the plan). */
  actionable: boolean;
  /** "Policies enforcing" only: the devices checking in set to Enforce mode,
   *  of those checking in -- the scale on the policies' share. */
  devices_enforcing?: number;
  devices_live?: number;
}

export interface PostureQuickWin {
  key: PostureFactor["key"];
  label: string;
  /** Points the part is short of its 25. */
  gain: number;
  action: string;
}

export interface PostureDay {
  /** UTC date, YYYY-MM-DD. */
  day: string;
  /** Null on a day with no stored snapshot. */
  score: number | null;
  devices_protected: number | null;
  devices_fleet: number | null;
  /** Today, computed now. */
  live: boolean;
}

export interface Posture {
  score: number;
  max: number;
  factors: PostureFactor[];
  quick_wins: PostureQuickWin[];
  /** "well protected" | "mostly protected" | "partly protected" | "exposed". */
  band: string;
  /** The formula as one sentence, for the tooltip. */
  formula: string;
  /** The stored score of seven days ago; null (with change) without one. */
  previous: number | null;
  previous_on: string | null;
  change: number | null;
  /** Seven days, oldest first, today last (live). */
  history: PostureDay[];
  /** Requests waiting at each of the history's days; null for a role that
   *  may not read the pending queue. */
  requests_pending_series: number[] | null;
  computed_at: string;
}

/** One place the window's events tried to send data (G5). */
export interface TopDestination {
  channel: string;
  kind: string;
  detail: string;
  label: string;
  count: number;
}

export interface TopDestinations {
  range: SummaryRange;
  destinations: TopDestination[];
  /** Every event with a destination in the window. */
  total: number;
}

/** The enrolled fleet on one OS and what it can block (GA7). */
export interface OsCapability {
  /** windows | darwin | linux (the agent's runtime name). */
  os: string;
  devices: number;
  can_block: number;
  records_only: number;
  in_enforce: number;
  monitoring: number;
  /** Why devices on this OS only record; absent when all can block. */
  reason?: string;
}

/** One person in "People with the most risk" (G4). */
export interface PersonRisk {
  /** What the caller may see: a pseudonym while pseudonyms are on. */
  user_ref: string;
  display: string;
  user_pseudonymous?: boolean;
  /** Not recorded by the product today; absent. */
  dept?: string;
  /** Sum of the risk scores of their incidents first seen in the range,
   *  false positives left out (see `formula`). */
  score: number;
  events: number;
  incidents: number;
  /** PRD 4/5: over the repeat-incident threshold. An indicator to review
   *  (Rule 23), not a finding. */
  repeat_offender?: boolean;
}

export interface PeopleRisk {
  range: SummaryRange;
  people: PersonRisk[];
  /** The workspace shows pseudonyms to this caller. */
  pseudonymous: boolean;
  /** The score's one-sentence explanation. */
  formula: string;
}

export const p1Api = {
  // GET /api/v1/people/risk?range=&limit= -- the incident readers only.
  peopleRisk: (range: SummaryRange, limit = 5) =>
    request<PeopleRisk>(`/api/v1/people/risk?range=${range}&limit=${limit}`),
  // GET /api/v1/posture -- every role.
  posture: () => request<Posture>("/api/v1/posture"),
  // GET /api/v1/destinations/top?range=&limit= -- every role.
  topDestinations: (range: SummaryRange, limit = 5) =>
    request<TopDestinations>(
      `/api/v1/destinations/top?range=${range}&limit=${limit}`,
    ),
  // GET /api/v1/enforcement/by-os -- every role.
  enforcementByOS: () =>
    request<{ by_os: OsCapability[] }>("/api/v1/enforcement/by-os"),
};
