import { ApiError, NETWORK_ERROR, request, type LegalHold } from "./api";

/*
 * gaps-p8, GC10: retention and privacy extras -- the deletion log, when the
 * sweep runs next, recording retention, the data-request log and ZIP
 * export, employee notice versions, and the scoped legal hold.
 */

export interface RetentionSweep {
  /** How often the sweep runs (it also runs once at every server start). */
  interval_hours: number;
  runs_at_start: boolean;
  /** Absent until the sweep has passed over this workspace once. */
  last_run_at?: string;
  next_run_at?: string;
}

export interface RetentionExtras {
  sweep: RetentionSweep;
  recordings: {
    /** False: nothing captures a session recording yet. */
    available: boolean;
    enabled: boolean;
    retention_days: number;
  };
  data_requests_90d: number;
  notice: { version: number; published_at: string; published_by_email: string } | null;
}

export interface RetentionRun {
  ran_at: string;
  events: number;
  evidence: number;
  incidents: number;
  archived_events: number;
  employee_reports: number;
  capped: string[] | null;
  /** "workspace", "scoped" or "" -- the hold in force during the pass. */
  held: string;
}

export type DsarKind = "export" | "export_zip" | "erase";
export type DsarOutcome = "exported" | "erased" | "withheld";

export interface DsarRequest {
  id: string;
  kind: DsarKind;
  /** Absent once the person was erased. */
  subject?: string;
  subject_erased: boolean;
  requested_at: string;
  requested_by_email: string;
  outcome: DsarOutcome;
  row_count: number;
}

export interface NoticeVersion {
  version: number;
  published_at: string;
  published_by_email: string;
  contact_email: string;
  extra_text: string;
}

export type LegalHoldScopeKind = "workspace" | "scoped";

export interface LegalHoldScopeInput {
  scope: LegalHoldScopeKind;
  people?: string[];
  device_ids?: string[];
}

export const retentionExtrasApi = {
  extras: () => request<RetentionExtras>("/api/v1/retention/extras"),

  /** Passes that deleted something, newest first (all=true: every pass). */
  deletionLog: (all = false) =>
    request<{ runs: RetentionRun[] | null; last_run_at?: string }>(
      `/api/v1/retention/deletion-log${all ? "?all=1" : ""}`,
    ).then((r) => ({ runs: r.runs ?? [], last_run_at: r.last_run_at })),

  dsarRequests: (days = 90) =>
    request<{ requests: DsarRequest[] | null; total: number; days: number }>(
      `/api/v1/dsar/requests?days=${days}`,
    ).then((r) => ({ requests: r.requests ?? [], total: r.total, days: r.days })),

  noticeVersions: () =>
    request<{ versions: NoticeVersion[] | null }>("/api/v1/notice/versions").then(
      (r) => r.versions ?? [],
    ),

  /** Places (or re-words) the hold with a scope. Owner only, stepped up. */
  setLegalHold: (reason: string, scope: LegalHoldScopeInput) =>
    request<{ legal_hold: LegalHold }>("/api/v1/retention/legal-hold", {
      method: "PUT",
      body: JSON.stringify({ reason, ...scope }),
    }).then((r) => r.legal_hold),

  /**
   * The person's export as a ZIP (the JSON, the readable summary and a
   * manifest with SHA-256s), saved by the browser. Admin only and audited.
   * A POST, so the address never lands in a URL.
   */
  downloadDsarZip: async (identifier: string): Promise<void> => {
    let res: Response;
    try {
      res = await fetch("/api/v1/dsar/export.zip", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", Accept: "application/zip" },
        body: JSON.stringify({ identifier }),
      });
    } catch {
      throw new ApiError(0, NETWORK_ERROR);
    }
    if (!res.ok) {
      let msg = `Could not build the ZIP (${res.status})`;
      try {
        const body = (await res.json()) as { error?: string };
        if (body.error) msg = body.error;
      } catch {
        /* not JSON */
      }
      throw new ApiError(res.status, msg);
    }
    const blob = await res.blob();
    const name =
      /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") ?? "")?.[1] ??
      "dsar.zip";
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.click();
    URL.revokeObjectURL(url);
  },
};
