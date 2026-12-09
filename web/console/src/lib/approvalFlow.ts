import { request } from "./api";
import type { StatusTone } from "@/components/ui/status-chip";

/**
 * The approval workflow engine (PRD Part D item 17): per request type, a
 * policy of sequential stages, each with parallel approvers (any-of or
 * all-of; by role, group, department or person), an SLA with reminders and
 * an escalation approver, and an optional emergency override
 * (internal/server/approvalflow, internal/server/api/approvalflow.go).
 *
 * Two-person changes and the requests people file from their devices run
 * through the same engine; with no policy saved, a type's default is "one
 * approval by the usual approvers" -- the rule from before. The unified
 * inbox lists them all, with their stage progress, and links a change or a
 * device request to its own page to decide it there.
 */

export type ApproverKind = "role" | "group" | "department" | "user" | "source";
export type StageMode = "any" | "all";
export type FlowStatus =
  | "pending"
  | "approved"
  | "rejected"
  | "cancelled"
  | "expired"
  | "emergency_approved";

export interface Approver {
  kind: ApproverKind;
  value?: string;
}

export interface Stage {
  name: string;
  mode: StageMode;
  min_approvals?: number;
  approvers: Approver[];
  sla_hours?: number;
  reminder_hours?: number;
  escalate_to?: Approver | null;
}

export interface Policy {
  request_type: string;
  label: string;
  native: boolean;
  stages: Stage[];
  allow_emergency: boolean;
  expiry_hours?: number;
  default?: boolean;
  version?: number;
}

export interface StageProgress {
  name: string;
  mode: StageMode;
  need: number;
  have: number;
  state: "done" | "current" | "waiting" | "skipped";
  approvers: string[];
  by?: string[];
  sla_hours?: number;
  escalate_to?: string;
}

export interface FlowEvent {
  id: string;
  at: string;
  kind: string;
  stage: number;
  actor_email?: string;
  note?: string;
}

export interface FlowRequest {
  id: string;
  request_type: string;
  type_label: string;
  title: string;
  reason: string;
  detail?: Record<string, unknown>;
  requested_by?: string;
  requested_by_email?: string;
  requester_label?: string;
  requested_at: string;
  status: FlowStatus;
  current_stage: number;
  source_kind: "native" | "change_approval" | "endpoint_request" | "automation";
  source_id?: string;
  version: number;
  previous_id?: string;
  rejection_reason?: string;
  emergency_reason?: string;
  risk_level?: string;
  recovery_plan?: string;
  expires_at?: string;
  stages: StageProgress[];
  policy_view: { allow_emergency: boolean };
  waiting_for_you: boolean;
  why_not?: string;
  overdue: boolean;
  deadline?: string;
  decide_at: string;
  events?: FlowEvent[];
  versions?: {
    id: string;
    version: number;
    status: FlowStatus;
    requested_at: string;
  }[];
}

const json = (method: string, body: unknown): RequestInit => ({
  method,
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});

export const approvalFlowApi = {
  policies: () =>
    request<{ policies: Policy[] }>("/api/v1/approval-policies").then(
      (r) => r.policies ?? [],
    ),
  savePolicy: (
    type: string,
    body: Pick<Policy, "stages" | "allow_emergency" | "expiry_hours">,
  ) =>
    request<Policy>(
      "/api/v1/approval-policies/" + encodeURIComponent(type),
      json("PUT", body),
    ),
  resetPolicy: (type: string) =>
    request<Policy>("/api/v1/approval-policies/" + encodeURIComponent(type), {
      method: "DELETE",
    }),
  inbox: (status = "", type = "") => {
    const q = new URLSearchParams();
    if (status) q.set("status", status);
    if (type) q.set("type", type);
    const s = q.toString();
    return request<{ requests: FlowRequest[] }>(
      "/api/v1/approval-inbox" + (s ? "?" + s : ""),
    ).then((r) => r.requests ?? []);
  },
  get: (id: string) =>
    request<FlowRequest>("/api/v1/approval-inbox/" + encodeURIComponent(id)),
  submit: (body: {
    request_type: string;
    title: string;
    reason: string;
    detail?: Record<string, unknown>;
  }) => request<FlowRequest>("/api/v1/approval-requests", json("POST", body)),
  decide: (id: string, approve: boolean, note: string) =>
    request<{ final: boolean }>(
      "/api/v1/approval-requests/" + encodeURIComponent(id) + "/decide",
      json("POST", { approve, note }),
    ),
  cancel: (id: string) =>
    request<FlowRequest>(
      "/api/v1/approval-requests/" + encodeURIComponent(id) + "/cancel",
      json("POST", {}),
    ),
  resubmit: (id: string, reason: string) =>
    request<{ id: string }>(
      "/api/v1/approval-requests/" + encodeURIComponent(id) + "/resubmit",
      json("POST", { reason }),
    ),
  emergency: (id: string, reason: string) =>
    request<{ final: boolean; decide_at?: string; message?: string }>(
      "/api/v1/approval-requests/" + encodeURIComponent(id) + "/emergency",
      json("POST", { reason }),
    ),
};

/** How an approver entry reads in a sentence. */
export function approverText(a: Approver): string {
  switch (a.kind) {
    case "source":
      return "the usual approvers";
    case "role":
      return "any " + (a.value ?? "");
    case "group":
      return "group " + (a.value ?? "");
    case "department":
      return "department " + (a.value ?? "");
    case "user":
      return a.value ?? "";
  }
}

/** One stage in a sentence: "any 2 of: any admin, group cab". */
export function stageRule(s: Stage): string {
  const who = s.approvers.map(approverText).join(", ");
  if (s.mode === "all") return "every one of: " + who;
  const n = s.min_approvals && s.min_approvals > 1 ? s.min_approvals : 1;
  return (n === 1 ? "any one of: " : `any ${n} of: `) + who;
}

/** A policy's stages as one line for the policy list. */
export function policySummary(p: Policy): string {
  if (p.default) return "One approval by the usual approvers (default)";
  return p.stages
    .map((s, i) => `${i + 1}. ${s.name || "Stage " + (i + 1)}: ${stageRule(s)}`)
    .join(" then ");
}

/** What is wrong with a stage before it is saved, or undefined. */
export function stageProblem(s: Stage): string | undefined {
  if (s.approvers.length === 0) return "Add at least one approver.";
  for (const a of s.approvers) {
    if (a.kind !== "source" && !(a.value ?? "").trim())
      return "Every approver needs a name.";
  }
  if (s.escalate_to && !(s.sla_hours && s.sla_hours > 0))
    return "Escalation needs an SLA to lapse.";
  if (
    s.mode === "any" &&
    s.min_approvals !== undefined &&
    (s.min_approvals < 1 || s.min_approvals > 10)
  )
    return "An any-of stage needs 1 to 10 approvals.";
  return undefined;
}

export function blankStage(n: number): Stage {
  return {
    name: "Stage " + n,
    mode: "any",
    min_approvals: 1,
    approvers: [{ kind: "role", value: "admin" }],
  };
}

export function statusTone(s: FlowStatus): StatusTone {
  switch (s) {
    case "approved":
      return "success";
    case "emergency_approved":
      return "warning";
    case "rejected":
      return "danger";
    case "pending":
      return "info";
    default:
      return "neutral";
  }
}

export function statusLabel(s: FlowStatus): string {
  switch (s) {
    case "emergency_approved":
      return "Emergency approved";
    case "pending":
      return "Waiting";
    default:
      return s.charAt(0).toUpperCase() + s.slice(1);
  }
}

/** "Stage 2 of 3" for a pending request; the outcome otherwise. */
export function progressLabel(r: FlowRequest): string {
  if (r.status !== "pending") return statusLabel(r.status);
  const n = r.stages.length;
  const s = r.stages[r.current_stage];
  const of = n > 1 ? ` of ${n}` : "";
  return s
    ? `Stage ${r.current_stage + 1}${of}: ${s.have}/${s.need}`
    : "Waiting";
}

export const EVENT_LABEL: Record<string, string> = {
  submitted: "Submitted",
  resubmitted: "Resubmitted",
  stage_approved: "Approved a stage",
  stage_completed: "Stage complete",
  approved: "Approved",
  rejected: "Rejected",
  cancelled: "Cancelled",
  expired: "Expired",
  reminder: "Reminder sent",
  sla_breached: "SLA passed",
  escalated: "Escalated",
  emergency: "Emergency approval",
};

export const EMERGENCY_REASON_MIN = 20;
