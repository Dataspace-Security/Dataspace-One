import { request } from "./api";

/**
 * Configuration baselines (server api/baselines.go): CIS-style checks the
 * devices evaluate, drift over time, and remediations an administrator
 * approves. Configuration findings, never patches (Rule 12).
 */

export interface BaselineCheck {
  id: string;
  os: string;
  title: string;
  why: string;
  value?: number;
  value_label?: string;
  min?: number;
  max?: number;
  remediable: boolean;
  roll_back: boolean;
  no_remediation?: string;
  level1: boolean;
}

export interface BaselineRule {
  id: string;
  value?: number;
}

export interface Baseline {
  id: string;
  name: string;
  os: string;
  rules: BaselineRule[];
  enabled: boolean;
  builtin?: string;
  device_group_id?: string;
  group_name?: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface BaselineDeviceResult {
  device_id: string;
  hostname: string;
  os: string;
  rule_id: string;
  status: "pass" | "fail" | "error" | "not_applicable";
  observed?: string;
  checked_at: string;
  status_since: string;
}

export interface BaselineRuleSummary {
  rule_id: string;
  title: string;
  os: string;
  pass: number;
  fail: number;
  error: number;
  not_applicable: number;
  remediable: boolean;
}

export interface BaselineCompliance {
  results: BaselineDeviceResult[];
  rules: BaselineRuleSummary[];
  devices: number;
  compliant: number;
}

export interface BaselineDrift {
  device_id: string;
  hostname: string;
  rule_id: string;
  from_status: string;
  to_status: string;
  observed?: string;
  at: string;
}

export interface Remediation {
  id: string;
  device_id: string;
  hostname: string;
  rule_id: string;
  action: "remediate" | "rollback";
  value?: number;
  state: "approved" | "applied" | "failed" | "rolled_back" | "not_possible";
  approved_by: string;
  approved_at: string;
  reason?: string;
  rolls_back?: string;
  detail?: string;
  previous?: string;
  done_at?: string;
}

export const baselinesApi = {
  catalog: () =>
    request<{ checks: BaselineCheck[] }>("/api/v1/baselines/catalog"),
  list: () => request<{ baselines: Baseline[] }>("/api/v1/baselines"),
  create: (b: {
    name: string;
    os: string;
    builtin?: string;
    rules?: BaselineRule[];
  }) =>
    request<Baseline>("/api/v1/baselines", {
      method: "POST",
      body: JSON.stringify(b),
    }),
  update: (
    id: string,
    b: { name: string; enabled?: boolean; rules?: BaselineRule[] },
  ) =>
    request<Baseline>(`/api/v1/baselines/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(b),
    }),
  remove: (id: string) =>
    request<void>(`/api/v1/baselines/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  compliance: () => request<BaselineCompliance>("/api/v1/baselines/compliance"),
  drift: () => request<{ drift: BaselineDrift[] }>("/api/v1/baselines/drift"),
  remediations: () =>
    request<{ remediations: Remediation[] }>("/api/v1/baselines/remediations"),
  approve: (r: {
    rule_id: string;
    action: "remediate" | "rollback";
    device_ids: string[];
    reason: string;
    value?: number;
  }) =>
    request<{ remediations: Remediation[] }>("/api/v1/baselines/remediations", {
      method: "POST",
      body: JSON.stringify(r),
    }),
};

export const OS_LABEL: Record<string, string> = {
  windows: "Windows",
  linux: "Linux",
  macos: "macOS",
};

export const STATUS_LABEL: Record<string, string> = {
  pass: "Pass",
  fail: "Fail",
  error: "Could not check",
  not_applicable: "Not applicable",
};

export const REMEDIATION_LABEL: Record<Remediation["state"], string> = {
  approved: "Approved, waiting for the device",
  applied: "Applied and checked",
  failed: "Failed",
  rolled_back: "Rolled back",
  not_possible: "Not possible on the device",
};

/** The devices failing one rule: those a remediation would be approved for. */
export function failingDevices(
  results: BaselineDeviceResult[],
  ruleId: string,
): string[] {
  return results
    .filter((r) => r.rule_id === ruleId && r.status === "fail")
    .map((r) => r.device_id);
}

/**
 * The applied remediations not yet rolled back (or waiting to be): what a
 * rollback can be approved for.
 */
export function rollbackable(rs: Remediation[]): Remediation[] {
  const undone = new Set(
    rs
      .filter(
        (r) =>
          r.action === "rollback" &&
          (r.state === "approved" || r.state === "rolled_back"),
      )
      .map((r) => r.rolls_back),
  );
  return rs.filter(
    (r) =>
      r.action === "remediate" && r.state === "applied" && !undone.has(r.id),
  );
}

/** Results grouped per device, failing devices first. */
export function byDevice(results: BaselineDeviceResult[]): {
  device_id: string;
  hostname: string;
  os: string;
  results: BaselineDeviceResult[];
  failing: number;
}[] {
  const m = new Map<
    string,
    {
      device_id: string;
      hostname: string;
      os: string;
      results: BaselineDeviceResult[];
      failing: number;
    }
  >();
  for (const r of results) {
    let d = m.get(r.device_id);
    if (!d) {
      d = {
        device_id: r.device_id,
        hostname: r.hostname,
        os: r.os,
        results: [],
        failing: 0,
      };
      m.set(r.device_id, d);
    }
    d.results.push(r);
    if (r.status === "fail" || r.status === "error") d.failing++;
  }
  return [...m.values()].sort(
    (a, b) => b.failing - a.failing || a.hostname.localeCompare(b.hostname),
  );
}
