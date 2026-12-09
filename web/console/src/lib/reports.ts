/*
 * Reports (PRD 19) console client: executive and operational reports, the
 * custom report builder, exports, saved reports, schedules and share links.
 * Mirrors internal/server/api/reports.go. Its own file, so the integrator's
 * merge never touches the same lines of api.ts.
 */

import { ApiError, NETWORK_ERROR, request } from "./api";

export type ColType = "string" | "number" | "time" | "date" | "bool";
export type ExportFormat = "csv" | "xlsx" | "pdf";
export type ChartKind = "table" | "bar" | "line" | "pie";
export type Visibility = "private" | "workspace" | "roles";

export interface ReportColumn {
  id: string;
  label: string;
  type: ColType;
  description?: string;
  values?: string[];
}

export interface ReportDataset {
  id: string;
  label: string;
  description: string;
  time_column?: string;
  requires_period?: boolean;
  columns: ReportColumn[];
  default_columns: string[];
}

export interface ReportFilter {
  column: string;
  op: string;
  value?: string | number | boolean | string[];
}

export interface ReportAggregate {
  fn: string;
  column?: string;
}

export interface ReportSort {
  key: string;
  desc?: boolean;
}

/** A custom report as the builder states it: ids and values, never SQL. */
export interface ReportSpec {
  dataset: string;
  columns?: string[];
  filters?: ReportFilter[];
  group_by?: string[];
  aggregates?: ReportAggregate[];
  sort?: ReportSort[];
  limit?: number;
  chart?: ChartKind | "";
  period_column?: string;
}

export interface BuiltinReport {
  id: string;
  kind: "executive" | "operational";
  title: string;
  description: string;
  metrics: { id: string; label: string; snapshot?: boolean }[];
  sections: { id: string; title: string; spec: ReportSpec }[];
}

export interface ReportsCatalog {
  builtins: BuiltinReport[];
  datasets: ReportDataset[];
  operators: Record<ColType, string[]>;
  aggregates: Record<string, ColType[] | null>;
  charts: ChartKind[];
  formats: ExportFormat[];
  cadences: string[];
  deliveries: string[];
  roles: string[];
  max_rows: number;
  max_period_days: number;
  mail_configured: boolean;
  link_ready: boolean;
  can_manage: boolean;
}

export interface ResultColumn {
  id: string;
  label: string;
  type: ColType;
}

export type Cell = string | number | boolean | null;

export interface ReportResult {
  columns: ResultColumn[];
  rows: Cell[][];
  truncated: boolean;
  limit: number;
}

export interface MetricValue {
  id: string;
  label: string;
  unit?: string;
  better?: "up" | "down" | "";
  snapshot?: boolean;
  value: number | null;
  previous?: number | null;
  delta?: number | null;
  delta_pct?: number | null;
}

export interface PeriodOut {
  from: string;
  to: string;
  days: number;
}

export interface ReportOutput {
  report_id: string;
  kind: string;
  title: string;
  description: string;
  period: PeriodOut;
  previous?: PeriodOut;
  metrics: MetricValue[];
  sections: {
    id: string;
    title: string;
    chart?: ChartKind | "";
    snapshot?: boolean;
    spec: ReportSpec;
    result: ReportResult;
  }[];
  generated_at: string;
}

export interface SavedReport {
  id: string;
  owner_id: string;
  owner_email: string;
  name: string;
  description: string;
  kind: "builtin" | "custom";
  builtin_id?: string;
  spec: ReportSpec | Record<string, never>;
  visibility: Visibility;
  roles: string[];
  created_at: string;
  updated_at: string;
}

export interface SavedReportInput {
  name: string;
  description?: string;
  builtin_id?: string;
  spec?: ReportSpec;
  visibility: Visibility;
  roles?: string[];
}

export interface SavedSchedule {
  id: string;
  report_id: string;
  report_name: string;
  cadence: string;
  delivery: string;
  format: ExportFormat;
  recipients: string[];
  compare: boolean;
  enabled: boolean;
  next_run_at: string;
  last_run_at?: string;
  last_error: string;
}

export interface SavedScheduleInput {
  report_id: string;
  cadence: string;
  delivery: string;
  format: ExportFormat;
  recipients: string[];
  compare: boolean;
  enabled?: boolean;
}

export interface ReportFile {
  id: string;
  report_id: string;
  report_name: string;
  format: ExportFormat;
  trigger: "on_demand" | "scheduled" | "share";
  period_from: string;
  period_to: string;
  rows: number;
  size_bytes: number;
  generated_at: string;
  generated_by_email?: string;
  emailed_to: string[];
  email_error?: string;
  sha256: string;
  signed: boolean;
}

export interface ReportLink {
  id: string;
  run_id: string;
  report_id: string;
  report_name: string;
  format: ExportFormat;
  recipient: string;
  created_at: string;
  expires_at: string;
  revoked_at?: string;
  downloads: number;
}

export interface SharedReportLink {
  link: ReportLink;
  path: string;
  url?: string;
}

/** A period and whether to compare it with the one before. */
export interface RunPeriod {
  from: string;
  to: string;
  compare: boolean;
}

const json = (body: unknown): RequestInit => ({
  method: "POST",
  body: JSON.stringify(body),
});

export const reportsApi = {
  catalog: () => request<ReportsCatalog>("/api/v1/reports/catalog"),
  runBuiltin: (id: string, p: RunPeriod) =>
    request<ReportOutput>(
      "/api/v1/reports/run",
      json({ builtin_id: id, ...p }),
    ),
  runSpec: (spec: ReportSpec, p: RunPeriod) =>
    request<ReportOutput>("/api/v1/reports/run", json({ spec, ...p })),
  runSaved: (id: string, p: RunPeriod) =>
    request<ReportOutput>(
      `/api/v1/reports/saved/${encodeURIComponent(id)}/run`,
      json(p),
    ),
  saved: () =>
    request<{ reports: SavedReport[] }>("/api/v1/reports/saved").then(
      (r) => r.reports ?? [],
    ),
  save: (input: SavedReportInput) =>
    request<SavedReport>("/api/v1/reports/saved", json(input)),
  update: (id: string, input: SavedReportInput) =>
    request<SavedReport>(`/api/v1/reports/saved/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(input),
    }),
  remove: (id: string) =>
    request<void>(`/api/v1/reports/saved/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  share: (
    id: string,
    body: RunPeriod & { format: ExportFormat; days: number; label?: string },
  ) =>
    request<SharedReportLink>(
      `/api/v1/reports/saved/${encodeURIComponent(id)}/share`,
      json(body),
    ),
  files: (reportId?: string) =>
    request<{ files: ReportFile[] }>(
      "/api/v1/reports/files" +
        (reportId ? `?report=${encodeURIComponent(reportId)}` : ""),
    ).then((r) => r.files ?? []),
  links: () =>
    request<{ links: ReportLink[] }>("/api/v1/reports/links").then(
      (r) => r.links ?? [],
    ),
  revokeLink: (id: string) =>
    request<ReportLink>(
      `/api/v1/reports/links/${encodeURIComponent(id)}/revoke`,
      { method: "POST" },
    ),
  schedules: () =>
    request<{ schedules: SavedSchedule[] }>("/api/v1/reports/schedules").then(
      (r) => r.schedules ?? [],
    ),
  createSchedule: (input: SavedScheduleInput) =>
    request<SavedSchedule>("/api/v1/reports/schedules", json(input)),
  updateSchedule: (id: string, input: SavedScheduleInput) =>
    request<SavedSchedule>(
      `/api/v1/reports/schedules/${encodeURIComponent(id)}`,
      { method: "PUT", body: JSON.stringify(input) },
    ),
  deleteSchedule: (id: string) =>
    request<void>(`/api/v1/reports/schedules/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  runSchedule: (id: string) =>
    request<{ file: ReportFile; delivery_error?: string }>(
      `/api/v1/reports/schedules/${encodeURIComponent(id)}/run`,
      { method: "POST" },
    ),
  /** Exports an unsaved custom report: the server answers with the file. */
  exportSpec: async (
    spec: ReportSpec,
    p: RunPeriod,
    format: ExportFormat,
  ): Promise<void> => {
    let res: Response;
    try {
      res = await fetch("/api/v1/reports/export", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ spec, ...p, format }),
      });
    } catch {
      throw new ApiError(0, NETWORK_ERROR);
    }
    if (!res.ok) {
      let msg = `Could not export the report (${res.status})`;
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
      /filename="([^"]+)"/.exec(
        res.headers.get("Content-Disposition") ?? "",
      )?.[1] ?? `report.${format}`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.click();
    URL.revokeObjectURL(url);
  },
};

/** The download link for a built-in or saved report's export. */
export function exportURL(
  target: { builtin: string } | { saved: string },
  p: RunPeriod,
  format: ExportFormat,
): string {
  const q = new URLSearchParams({
    format,
    from: p.from,
    to: p.to,
    compare: String(p.compare),
  });
  const base =
    "builtin" in target
      ? `/api/v1/reports/builtin/${encodeURIComponent(target.builtin)}/export`
      : `/api/v1/reports/saved/${encodeURIComponent(target.saved)}/export`;
  return `${base}?${q.toString()}`;
}

/** The download link for a kept file. */
export function reportFileURL(id: string): string {
  return `/api/v1/reports/files/${encodeURIComponent(id)}`;
}

/* --- Pure helpers (tested in reports.test.ts) ------------------------------ */

function iso(d: Date): string {
  return d.toISOString().slice(0, 10);
}

/** The last `days` days, today included: the period a report opens on. */
export function lastDays(days: number, now = new Date()): RunPeriod {
  const to = new Date(
    Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()),
  );
  const from = new Date(to.getTime() - (days - 1) * 86_400_000);
  return { from: iso(from), to: iso(to), compare: true };
}

/** What is wrong with a period, or undefined. Mirrors reports.ParsePeriod. */
export function periodProblem(
  p: { from: string; to: string },
  maxDays = 400,
  now = new Date(),
): string | undefined {
  const re = /^\d{4}-\d{2}-\d{2}$/;
  if (!re.test(p.from) || !re.test(p.to))
    return "Choose a start and an end date.";
  if (p.from > p.to) return "The period starts after it ends.";
  if (p.to > iso(now)) return "The period cannot end in the future.";
  const days =
    (Date.parse(p.to + "T00:00:00Z") - Date.parse(p.from + "T00:00:00Z")) /
    86_400_000;
  if (days > maxDays) return `A report covers at most ${maxDays} days.`;
  return undefined;
}

/** A figure as people read it: whole numbers plainly, others to two places. */
export function formatFigure(v: number | null | undefined, unit = ""): string {
  if (v === null || v === undefined) return "–";
  const s = Number.isInteger(v)
    ? v.toLocaleString("en-IN")
    : (Math.round(v * 100) / 100).toLocaleString("en-IN");
  if (unit === "%") return `${s}%`;
  return unit ? `${s} ${unit}` : s;
}

export type Trend = "better" | "worse" | "neutral";

/** Whether a change is good news, from the metric's own sense of better. */
export function trendOf(m: MetricValue): Trend {
  if (m.delta === null || m.delta === undefined || m.delta === 0)
    return "neutral";
  if (!m.better) return "neutral";
  const up = m.delta > 0;
  return (m.better === "up") === up ? "better" : "worse";
}

/** The change as a short label: "+4 (+50%)", "-2.5 pts". */
export function changeLabel(m: MetricValue): string {
  if (m.delta === null || m.delta === undefined) return "";
  const sign = m.delta > 0 ? "+" : "";
  if (m.unit === "%") return `${sign}${formatFigure(m.delta)} pts`;
  let s = `${sign}${formatFigure(m.delta)}`;
  if (m.delta_pct !== null && m.delta_pct !== undefined) {
    s += ` (${m.delta_pct > 0 ? "+" : ""}${formatFigure(m.delta_pct)}%)`;
  }
  return s;
}

/** A cell as text. */
export function cellText(v: Cell, type: ColType): string {
  if (v === null || v === undefined) return "";
  if (typeof v === "boolean") return v ? "Yes" : "No";
  if (typeof v === "number") return formatFigure(v);
  if (type === "time") {
    const d = new Date(v);
    return Number.isNaN(d.getTime())
      ? v
      : d.toISOString().slice(0, 16).replace("T", " ");
  }
  return v;
}

/** An aggregate's result id, as the server names it. */
export function aggregateId(a: ReportAggregate): string {
  return a.fn === "count" ? "count" : `${a.fn}_${a.column}`;
}

/** The summaries that apply to a column type. */
export function aggregatesFor(
  catalog: Pick<ReportsCatalog, "aggregates">,
  type: ColType,
): string[] {
  return Object.entries(catalog.aggregates)
    .filter(([fn, types]) => fn !== "count" && (types ?? []).includes(type))
    .map(([fn]) => fn)
    .sort();
}

export const OP_LABEL: Record<string, string> = {
  eq: "is",
  ne: "is not",
  contains: "contains",
  not_contains: "does not contain",
  starts_with: "starts with",
  in: "is one of",
  not_in: "is none of",
  is_empty: "is empty",
  not_empty: "is not empty",
  gt: ">",
  gte: "≥",
  lt: "<",
  lte: "≤",
  is_null: "is not set",
  not_null: "is set",
  before: "before",
  after: "on or after",
  within_days: "within the last (days)",
  older_than_days: "older than (days)",
  is_true: "is yes",
  is_false: "is no",
};

export const AGG_LABEL: Record<string, string> = {
  count: "Count",
  count_distinct: "Distinct count of",
  sum: "Total of",
  avg: "Average of",
  min: "Lowest",
  max: "Highest",
  pct_true: "% yes of",
};

/** Operators that take no value. */
export const NO_VALUE_OPS = new Set([
  "is_empty",
  "not_empty",
  "is_null",
  "not_null",
  "is_true",
  "is_false",
]);

/**
 * Turns the builder's text input into the typed value the server checks:
 * a list for in / not_in, a number for number columns and day counts,
 * nothing for operators that take no value, text otherwise.
 */
export function filterValue(
  type: ColType,
  op: string,
  raw: string,
): ReportFilter["value"] {
  if (NO_VALUE_OPS.has(op)) return undefined;
  if (op === "in" || op === "not_in") {
    return raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (type === "number" || op === "within_days" || op === "older_than_days") {
    const n = Number(raw);
    return Number.isFinite(n) && raw.trim() !== "" ? n : raw;
  }
  return raw;
}

/** What is wrong with a builder spec before it is sent, or undefined. The
 *  server checks everything again; this only saves a round trip. */
export function specProblem(
  spec: ReportSpec,
  ds: ReportDataset | undefined,
): string | undefined {
  if (!ds) return "Choose a dataset.";
  const grouped =
    (spec.group_by?.length ?? 0) > 0 || (spec.aggregates?.length ?? 0) > 0;
  if (!grouped && (spec.columns?.length ?? 0) === 0)
    return "Choose at least one column.";
  for (const f of spec.filters ?? []) {
    if (!f.column || !f.op) return "Finish or remove the incomplete filter.";
    if (!NO_VALUE_OPS.has(f.op)) {
      const v = f.value;
      if (v === undefined || v === "" || (Array.isArray(v) && v.length === 0))
        return "Every filter needs a value.";
    }
  }
  if (
    spec.chart &&
    spec.chart !== "table" &&
    (spec.group_by?.length ?? 0) === 0
  )
    return "A chart needs at least one group-by column.";
  return undefined;
}

/** Turns comma- or line-separated addresses into a clean list. */
export function parseRecipients(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/[,\n;]/)) {
    const a = raw.trim().toLowerCase();
    if (a && !out.includes(a)) out.push(a);
  }
  return out;
}
