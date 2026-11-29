/**
 * The console client for the server side of Data types, Destinations,
 * Device control and Data flow (internal/server/api/gaps_p6.go).
 */
import { request } from "./api";

export type StatsRange = "7d" | "30d";

/** Data flow also keeps the page's two wider windows. */
export type DataFlowRange = StatsRange | "90d" | "all";

/* --- Data types -------------------------------------------------------------- */

/** detection.Info: product copy about one built-in detector. */
export interface DetectorInfo {
  id: string;
  description?: string;
  /** How a candidate is checked, e.g. "Verhoeff checksum; …". */
  validation?: string;
  region?: string;
  passed?: string;
  failed?: string;
  /** A synthetic example masked the way evidence is; never real data. */
  sample?: string;
}

export interface ClassifierStats {
  range: StatsRange;
  since: string;
  detectors: { id: string; matches: number; events: number }[];
  total: number;
  disabled: string[];
  catalogue: DetectorInfo[];
}

export interface ClassifierSwitchResult {
  id: string;
  enabled: boolean;
  changed: boolean;
  /** The enabled policies that name it, each in quotes. */
  policies_using: string[];
}

export interface TestFinding {
  id: string;
  /** UTF-16 offsets into the text sent. */
  start: number;
  end: number;
  counted: boolean;
  reason: string;
}

export interface ClassifierTestResult {
  findings: TestFinding[];
  counts: Record<string, number>;
  label: string;
  detectors_run: number;
  include_disabled: boolean;
  disabled: string[];
}

/* --- Destinations ------------------------------------------------------------ */

export interface DestinationHostStat {
  pattern: string;
  matched_by: "domain" | "subdomains";
  note: string;
  events: number;
}

export interface DestinationGroupStat {
  slug: string;
  account_kind: string;
  events: number;
  hosts: DestinationHostStat[];
}

export interface DestinationStats {
  range: StatsRange;
  since: string;
  groups: DestinationGroupStat[];
  risky_events: number;
  corporate_events: number;
}

/* --- Device control ---------------------------------------------------------- */

export interface RemovableSeenRow {
  vid?: string;
  pid?: string;
  serial?: string;
  class: string;
  device_id: string;
  hostname: string;
  user_ref?: string;
  user_pseudonym?: boolean;
  last_seen: string;
  events: number;
  events_7d: number;
  blocked_7d: number;
  would_block_7d: number;
  copies_7d: number;
  top_label?: string;
  allowed_rule_id?: string;
  /** The allow rule is in Enforce, so it exempts the device. */
  allowed_enforcing?: boolean;
  /** The restricting rule that decides for this device here, in evaluation
   *  order; absent when no device rule restricts it. */
  restricted_rule_id?: string;
  restricted_action?: "block" | "read_only" | "encrypted_only";
  /** That rule is in Enforce; false means Simulate or Notify. */
  restricted_enforcing?: boolean;
}

/* --- Data flow ---------------------------------------------------------------- */

export interface GroupFlow {
  /** "" for devices in no group ("Other"). */
  group_id: string;
  group_name: string;
  channel: string;
  allowed: number;
  warned: number;
  would_block: number;
  blocked: number;
  top_destination?: string;
  top_label?: string;
}

export interface DataFlowByGroup {
  range: DataFlowRange;
  since: string;
  total: number;
  outcomes: {
    allowed: number;
    warned: number;
    would_block: number;
    blocked: number;
  };
  flows: GroupFlow[];
}

export const p6Api = {
  classifierStats: (range: StatsRange = "7d") =>
    request<ClassifierStats>(`/api/v1/classifiers/stats?range=${range}`),
  setClassifierEnabled: (id: string, enabled: boolean) =>
    request<ClassifierSwitchResult>(
      `/api/v1/classifiers/${encodeURIComponent(id)}`,
      { method: "PUT", body: JSON.stringify({ enabled }) },
    ),
  testClassifiers: (text: string, includeDisabled: boolean) =>
    request<ClassifierTestResult>("/api/v1/classifiers/test", {
      method: "POST",
      body: JSON.stringify({ text, include_disabled: includeDisabled }),
    }),
  destinationStats: (range: StatsRange = "7d") =>
    request<DestinationStats>(
      `/api/v1/destination-groups/stats?range=${range}`,
    ),
  removableSeen: (days = 30) =>
    request<{
      days: number;
      since: string;
      devices: RemovableSeenRow[] | null;
    }>(`/api/v1/device-control/seen?days=${days}`).then((r) => r.devices ?? []),
  dataFlowByGroup: (range: DataFlowRange = "7d") =>
    request<DataFlowByGroup>(
      `/api/v1/analytics/data-flow?by=group&range=${range}`,
    ),
  /** The server CSV of the same counts; the download is audited. */
  dataFlowCsvUrl: (range: DataFlowRange) =>
    `/api/v1/analytics/data-flow.csv?range=${range}`,
};
