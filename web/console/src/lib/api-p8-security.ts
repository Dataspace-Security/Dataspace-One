import { request } from "./api";
import type { PendingChange } from "./changeApprovals";

/**
 * gaps-p8 client: GC5 (agent security detail) and GC6 (approval policy
 * breadth). Mirrors internal/server/api/p8_agentsecurity.go and
 * p8_approvals.go.
 */

/* --- GC5 ------------------------------------------------------------------ */

export type AgentUpdateMode = "automatic" | "hold_at_pilot";

export interface AgentSecurityPolicy {
  auto_rotate: boolean;
  rotate_every_days: 30 | 90 | 180 | 365;
  auto_rotate_since?: string;
  update_mode: AgentUpdateMode;
  held_at?: string;
  held_by_email?: string;
  updated_at?: string;
}

export interface StaleCertDevice {
  device_id: string;
  hostname: string;
  expired_at: string;
  last_seen?: string;
}

export interface DeviceCertSummary {
  devices: number;
  with_cert: number;
  expired: number;
  expiring_7d: number;
  soonest_expiry?: string;
  soonest_expiry_device?: string;
  soonest_expiry_device_id?: string;
  next_renewal?: string;
  latest_expiry?: string;
  pending_renewal: number;
  stale: StaleCertDevice[];
  ca_expiry?: string;
}

export interface ServerCertificate {
  host?: string;
  subject: string;
  names: string[];
  issuer: string;
  not_before: string;
  not_after: string;
  self_signed: boolean;
  source: string;
  covers_host: boolean;
}

export interface RotationClocks {
  secrets_rotated_at?: string;
  certs_rotated_at?: string;
  codes_rotated_at?: string;
}

export interface AgentSecurityDetail {
  policy: AgentSecurityPolicy;
  rotation: RotationClocks;
  certificates: DeviceCertSummary;
  device_cert_validity_days: number;
  /** Null when this console process does not load the agent listener's
   *  certificate. */
  server_certificate: ServerCertificate | null;
  next_auto_rotation?: string;
  available: boolean;
}

export type RotateScope = "all" | "codes" | "certificates";

export interface AgentPolicyChange {
  auto_rotate?: boolean;
  rotate_every_days?: number;
  update_mode?: AgentUpdateMode;
  reason?: string;
}

export const agentSecurityDetailApi = {
  get: () => request<AgentSecurityDetail>("/api/v1/security/agent/detail"),
  /** 200 with the policy, or 202 when turning the schedule on waits for a
   *  second person. */
  setPolicy: (change: AgentPolicyChange) =>
    request<{ policy: AgentSecurityPolicy } | PendingChange>(
      "/api/v1/security/agent/policy",
      { method: "PUT", body: JSON.stringify(change) },
    ),
  /** One kind of agent secret, or all of them. */
  rotate: (scope: RotateScope, reason: string) =>
    request<unknown>("/api/v1/security/agent/rotate", {
      method: "POST",
      body: JSON.stringify({ scope, reason }),
    }),
};

/* --- GC6 ------------------------------------------------------------------ */

export type PublishScope = "all_rings" | "beyond_pilot";
export type NotifyRoles = "owners_admins" | "owners";

export interface ChangeApprovalPolicy {
  expiry_hours: 24 | 72 | 168;
  publish_scope: PublishScope;
  security_locked: boolean;
  notify_roles: NotifyRoles;
  updated_at?: string;
}

export interface ChangePolicyRoute {
  kind: "slack" | "teams" | "email" | "webhook" | "pagerduty" | string;
  enabled: boolean;
  failing: boolean;
}

export interface ChangePolicyRead {
  policy: ChangeApprovalPolicy;
  routes: ChangePolicyRoute[];
  approvers: number;
  kind: string;
}

export type ChangePolicyChange = Partial<
  Pick<ChangeApprovalPolicy, "expiry_hours" | "publish_scope" | "security_locked" | "notify_roles">
>;

export const changePolicyApi = {
  get: () => request<ChangePolicyRead>("/api/v1/change-approvals/policy"),
  set: (change: ChangePolicyChange) =>
    request<{ policy: ChangeApprovalPolicy }>("/api/v1/change-approvals/policy", {
      method: "PUT",
      body: JSON.stringify(change),
    }),
};

/* --- Wording -------------------------------------------------------------- */

/** "24 h", "72 h", "7 d". */
export function expiryLabel(hours: number): string {
  return hours >= 168 && hours % 24 === 0 ? `${hours / 24} d` : `${hours} h`;
}

/** Whole days from now until iso, never negative; undefined without one. */
export function daysUntil(iso: string | undefined, now = Date.now()): number | undefined {
  if (!iso) return undefined;
  return Math.max(0, Math.ceil((new Date(iso).getTime() - now) / 86_400_000));
}

const ROUTE_WORD: Record<string, string> = {
  slack: "Slack",
  teams: "Teams",
  email: "an email list",
  webhook: "a webhook",
  pagerduty: "PagerDuty",
};

/**
 * "Each approver's own email and bell, plus Slack" — who hears that a change
 * is waiting, from the policy's roles and the enabled routes that carry the
 * kind.
 */
export function approverChannels(read: ChangePolicyRead): string {
  const who = read.policy.notify_roles === "owners" ? "Owners" : "Owners and Admins";
  const kinds = Array.from(
    new Set(read.routes.filter((r) => r.enabled).map((r) => ROUTE_WORD[r.kind] ?? r.kind)),
  );
  const base = `${who}: their own bell and email`;
  return kinds.length === 0 ? base : `${base}, plus ${kinds.join(" and ")}`;
}

/** What the certificate stat's tooltip says, from real data only. */
export function certStatHint(d: AgentSecurityDetail): string {
  const c = d.certificates;
  const parts = [
    `Each device renews its own ${d.device_cert_validity_days}-day certificate half-way through, the next time it reports.`,
  ];
  if (c.next_renewal) parts.push(`The next renewal is due ${new Date(c.next_renewal).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })}.`);
  if (c.expired > 0)
    parts.push(`${c.expired} device${c.expired === 1 ? " has" : "s have"} an expired certificate and must re-enrol.`);
  return parts.join(" ");
}

/**
 * The sentence for a 202 "waits for a second person" answer (gaps-p8,
 * GC6), or undefined for any other response. Pages that save a role,
 * an invitation or an integration show it instead of "saved".
 */
export function waitingForApproval(result: unknown): string | undefined {
  if (result && typeof result === "object" && "approval_id" in result) {
    return "This change waits for a second Owner or Admin to approve it in Change approvals; nothing has changed yet.";
  }
  return undefined;
}
