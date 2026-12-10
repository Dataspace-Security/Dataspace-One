import { request } from "./api";
import type { StatusTone } from "@/components/ui/status-chip";

/**
 * Automation workflows (PRD Part D item 18): a schedule or an event,
 * conditions on the event's fields, and actions from a fixed catalogue,
 * each with a risk level R0-R4 the server enforces
 * (internal/server/api/workflows.go, internal/server/automation).
 *
 * The catalogue -- triggers, operators, actions, their risk levels and
 * parameter schemas -- comes from the server, so the builder can never
 * offer something the engine would not run. The plain functions below are
 * what the page shows, kept here so tests can hold them without rendering.
 */

export type Risk = "R0" | "R1" | "R2" | "R3" | "R4";
export type FieldType = "string" | "number" | "bool" | "list" | "uuid";
export type Gate =
  "run" | "preauthorised" | "approved" | "ask_approval" | "refuse";

export interface FieldSpec {
  name: string;
  type: FieldType;
  label: string;
}

export interface TriggerSpec {
  name: string;
  label: string;
  fields: FieldSpec[];
}

export interface ParamSpec {
  name: string;
  type: "string" | "text" | "int" | "uuid" | "uuid_list" | "enum";
  label: string;
  required: boolean;
  enum?: string[];
  min?: number;
  max?: number;
  help?: string;
}

export interface ActionSpec {
  type: string;
  label: string;
  /** Empty for run_script: the script's tier sets it when saved. */
  risk?: Risk;
  risk_note: string;
  target: string;
  permission?: string;
  default_max_targets: number;
  params: ParamSpec[];
}

export interface Catalogue {
  triggers: TriggerSpec[];
  operators: Record<FieldType, string[]>;
  actions: ActionSpec[];
  risk_levels: { level: Risk; label: string; hard_cap: number }[];
  script_tier_risk: Record<string, Risk>;
  approvals_enabled: boolean;
}

export interface Condition {
  field: string;
  op: string;
  value?: unknown;
}

export interface Action {
  type: string;
  params: Record<string, unknown>;
  max_targets?: number;
  recovery_plan?: string;
  /** Set by the server on save. */
  risk?: Risk;
  script_tier?: string;
}

export interface Definition {
  trigger: { type: string; cron?: string; timezone?: string };
  conditions: { match: "all" | "any"; rules: Condition[] };
  actions: Action[];
  stop: { max_failures: number; max_failure_ratio: number };
}

export interface WorkflowVersion {
  workflow_id: string;
  version: number;
  trigger: string;
  definition: Definition;
  author_email: string;
  note: string;
  created_at: string;
}

export interface Workflow {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  current_version: number;
  trigger: string;
  created_at: string;
  updated_at: string;
  current: WorkflowVersion;
}

export interface Preauthorisation {
  id: string;
  version: number;
  action_index: number;
  action: string;
  max_targets: number;
  granted_by_email: string;
  reason: string;
  created_at: string;
}

export interface StepPreview {
  index: number;
  action: string;
  label: string;
  risk: Risk;
  gate: Gate;
  gate_reason: string;
  target_count: number;
  max_targets: number;
  hard_cap: number;
  within_bound: boolean;
  would?: { id: string; label: string }[];
  error?: string;
}

export interface Preview {
  workflow_id: string;
  version: number;
  trigger: string;
  conditions_hold: boolean;
  next_run?: string;
  steps: StepPreview[];
}

export type RunStatus =
  | "queued"
  | "running"
  | "waiting_approval"
  | "succeeded"
  | "partial"
  | "failed"
  | "stopped"
  | "refused"
  | "rejected";

export interface Run {
  id: string;
  workflow_id: string;
  workflow_name: string;
  version: number;
  trigger: string;
  triggered_by_email: string;
  status: RunStatus;
  attempted: number;
  failures: number;
  stop_reason: string;
  created_at: string;
  finished_at?: string;
}

export interface StepState {
  index: number;
  action: string;
  risk: Risk;
  status: string;
  gate?: Gate;
  gate_reason?: string;
  targets: number;
  succeeded: number;
  failed: number;
  skipped: number;
  approval_request_id?: string;
  decision?: string;
  error?: string;
}

export interface RunTarget {
  step_index: number;
  target: string;
  target_label: string;
  status: "running" | "succeeded" | "failed";
  detail: string;
  verified: boolean;
}

export interface RunLog {
  step_index?: number;
  level: "info" | "warn" | "error";
  message: string;
  at: string;
}

export interface RunDetail {
  run: Run;
  steps: StepState[];
  targets: RunTarget[];
  logs: RunLog[];
}

export interface SaveBody {
  name?: string;
  description?: string;
  note?: string;
  base?: number;
  definition: Definition;
}

const json = (body: unknown): RequestInit => ({
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});

const wf = (id: string) => "/api/v1/workflows/" + encodeURIComponent(id);

export const workflowsApi = {
  catalogue: () => request<Catalogue>("/api/v1/workflows/catalogue"),
  list: () =>
    request<{ workflows: Workflow[] }>("/api/v1/workflows").then(
      (r) => r.workflows ?? [],
    ),
  get: (id: string) =>
    request<{
      workflow: Workflow;
      versions: WorkflowVersion[];
      preauthorisations: Preauthorisation[];
    }>(wf(id)),
  create: (body: SaveBody) =>
    request<{ workflow: Workflow }>("/api/v1/workflows", json(body)).then(
      (r) => r.workflow,
    ),
  newVersion: (id: string, body: SaveBody) =>
    request<{ workflow: Workflow }>(wf(id) + "/versions", json(body)).then(
      (r) => r.workflow,
    ),
  setEnabled: (id: string, on: boolean) =>
    request<{ workflow: Workflow }>(
      wf(id) + (on ? "/enable" : "/disable"),
      json({}),
    ).then((r) => r.workflow),
  remove: (id: string) => request<void>(wf(id), { method: "DELETE" }),
  dryRun: (id: string, fields: Record<string, unknown>, version = 0) =>
    request<Preview>(wf(id) + "/dry-run", json({ version, fields })),
  runNow: (id: string, fields: Record<string, unknown>) =>
    request<{ run: Run }>(wf(id) + "/run", json({ fields })).then((r) => r.run),
  preauthorise: (
    id: string,
    version: number,
    body: { action_index: number; max_targets: number; reason: string },
  ) =>
    request<{ preauthorisation: Preauthorisation }>(
      wf(id) + "/versions/" + version + "/preauthorise",
      json(body),
    ),
  runs: (workflowId?: string) =>
    request<{ runs: Run[] }>(
      "/api/v1/workflow-runs" +
        (workflowId ? "?workflow_id=" + encodeURIComponent(workflowId) : ""),
    ).then((r) => r.runs ?? []),
  run: (id: string) =>
    request<RunDetail>("/api/v1/workflow-runs/" + encodeURIComponent(id)),
};

/* --- What the page shows --------------------------------------------------- */

/** The badge colour of a risk level: the higher, the louder. */
export function riskTone(risk: Risk | undefined): StatusTone {
  switch (risk) {
    case "R0":
    case "R1":
      return "neutral";
    case "R2":
      return "info";
    case "R3":
      return "warning";
    case "R4":
      return "danger";
  }
  return "neutral";
}

/** What the engine requires before an action of a level runs. */
export function riskRule(risk: Risk | undefined): string {
  switch (risk) {
    case "R0":
    case "R1":
    case "R2":
      return "Runs without approval.";
    case "R3":
      return "Needs an approval, or a pre-authorisation on this version by someone other than its author.";
    case "R4":
      return "Always needs an approval from someone who neither wrote this version nor started the run, and a recovery plan.";
  }
  return "Set by the script's tier when the workflow is saved.";
}

/**
 * The risk an action will be saved with, as far as the browser can tell:
 * the catalogue's, or for a script the tier of the version it pins, which
 * only the server knows ("by tier" until saved).
 */
export function actionRisk(
  a: Action,
  spec: ActionSpec | undefined,
): Risk | undefined {
  return a.risk ?? spec?.risk;
}

export function gateLabel(g: Gate): string {
  switch (g) {
    case "run":
      return "Would run";
    case "preauthorised":
      return "Would run (pre-authorised)";
    case "approved":
      return "Approved";
    case "ask_approval":
      return "Would ask for approval";
    case "refuse":
      return "Would be refused";
  }
}

export function gateTone(g: Gate): StatusTone {
  return g === "refuse"
    ? "danger"
    : g === "ask_approval"
      ? "warning"
      : "success";
}

export function runTone(s: RunStatus): StatusTone {
  switch (s) {
    case "succeeded":
      return "success";
    case "queued":
    case "running":
      return "info";
    case "waiting_approval":
    case "partial":
      return "warning";
    case "failed":
    case "stopped":
    case "refused":
    case "rejected":
      return "danger";
  }
}

export function runLabel(s: RunStatus): string {
  return s === "waiting_approval" ? "waiting for approval" : s;
}

/** A new action of a type, with its enum params at their first value. */
export function blankAction(spec: ActionSpec): Action {
  const params: Record<string, unknown> = {};
  for (const p of spec.params) {
    if (p.type === "enum" && p.required && p.enum?.length)
      params[p.name] = p.enum[0];
  }
  return { type: spec.type, params };
}

export function emptyDefinition(trigger = "incident_created"): Definition {
  return {
    trigger: { type: trigger },
    conditions: { match: "all", rules: [] },
    actions: [],
    stop: { max_failures: 5, max_failure_ratio: 0 },
  };
}

/**
 * What is wrong with an action before it is sent, in the server's terms, or
 * "" when nothing the browser can see is. The server checks again.
 */
export function actionProblem(a: Action, spec: ActionSpec | undefined): string {
  if (!spec) return "Not in the action catalogue.";
  for (const p of spec.params) {
    const v = a.params[p.name];
    const empty =
      v === undefined || v === "" || (Array.isArray(v) && v.length === 0);
    if (p.required && empty) return `${p.label} is required.`;
  }
  if (actionRisk(a, spec) === "R4" && !(a.recovery_plan ?? "").trim()) {
    return "An R4 action needs a recovery plan: how it is undone, and who does it.";
  }
  return "";
}

/** A comma- or newline-separated list as the API's list of strings. */
export function splitList(s: string): string[] {
  return s
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean);
}

/** A condition value typed in a box, as the field's type wants it. */
export function conditionValue(
  type: FieldType,
  op: string,
  text: string,
): unknown {
  if (op === "exists") return undefined;
  if (op === "in") {
    const items = splitList(text);
    return type === "number" ? items.map(Number) : items;
  }
  if (type === "number") return Number(text);
  if (type === "bool") return text === "true";
  return text;
}

/** A condition value as the box shows it. */
export function conditionText(v: unknown): string {
  if (v === undefined || v === null) return "";
  if (Array.isArray(v)) return v.join(", ");
  return String(v);
}
