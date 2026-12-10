import { request } from "./api";

/**
 * Infrastructure updates (server api/infrapatch.go, PRD 7.10, 7.11, 7.14,
 * 7.15, 7.16): database engines, web servers and middleware, CPU
 * microcode, hypervisors and network devices -- what runs, which vendor
 * security releases it misses, and the changes that patch it.
 *
 * Every change is approved by a second person, runs only inside its
 * maintenance window, carries a declared recovery (with what it cannot
 * undo), and goes one unit first, then the rest after an operator continues.
 */

export type InfraCategory =
  "database" | "web" | "microcode" | "hypervisor" | "network";

export const CATEGORIES: readonly {
  value: InfraCategory;
  label: string;
  blurb: string;
}[] = [
  {
    value: "database",
    label: "Databases",
    blurb:
      "PostgreSQL, MySQL and MariaDB, SQL Server, MongoDB and Redis on your servers. Clusters are patched replicas first and the primary last, after a declared failover.",
  },
  {
    value: "web",
    label: "Web and middleware",
    blurb:
      "Nginx, Apache httpd, IIS, Tomcat, HAProxy, Envoy, RabbitMQ and Kafka. A patch script must test the configuration before it restarts the service.",
  },
  {
    value: "microcode",
    label: "CPU microcode",
    blurb:
      "The revision each CPU has loaded now. An OS-delivered microcode update loads only after a restart; the change waits until the server reports the new revision.",
  },
  {
    value: "hypervisor",
    label: "Hypervisors",
    blurb:
      "ESXi through vCenter Lifecycle Manager, Hyper-V nodes drained one at a time, and Proxmox nodes emptied by live migration before their agent upgrades them.",
  },
  {
    value: "network",
    label: "Network devices",
    blurb:
      "Firewalls, switches and load balancers read through their vendor's API. Every upgrade backs up the configuration before and after and shows what changed.",
  },
];

export interface Finding {
  advisory_id: string;
  fixed_in: string;
  cves: string[];
  severity: string;
  title: string;
  url: string;
}

export interface InfraAsset {
  category: InfraCategory;
  product: string;
  device_id?: string;
  target_id?: string;
  host: string;
  instance?: string;
  platform?: string;
  version: string;
  source: "agent" | "package" | "vendor_api";
  package?: string;
  reboot_pending?: boolean;
  status: "current" | "vulnerable" | "unknown";
  fixed_in?: string;
  cves?: string[];
  severity?: string;
  findings?: Finding[];
}

export interface CategorySummary {
  category: InfraCategory;
  assets: number;
  current: number;
  vulnerable: number;
  unknown: number;
  critical: number;
  active_changes: number;
}

export interface Recovery {
  method: string;
  steps?: string[];
  limitations: string;
  automated: boolean;
}

export interface InfraTarget {
  id: string;
  kind: string;
  category: "network" | "hypervisor";
  role: string;
  name: string;
  address: string;
  version: string;
  model: string;
  serial: string;
  hostname: string;
  last_read_at?: string;
  last_error: string;
  recovery: Recovery;
  /** vCenter and Proxmox: the connected tool (Integrations > Connected
   * tools) whose address and credential this target uses. */
  tool_connection?: string;
}

export interface ChangeStep {
  index: number;
  kind: string;
  op?: string;
  title: string;
  stage: number;
  host?: string;
  state: "pending" | "running" | "waiting_operator" | "ok" | "failed";
  message?: string;
  instructions?: string[];
  diff?: string[];
  started_at?: string;
  finished_at?: string;
}

export type ChangeStatus =
  | "pending_approval"
  | "approved"
  | "running"
  | "waiting"
  | "succeeded"
  | "failed"
  | "halted"
  | "rejected"
  | "cancelled";

export interface InfraChange {
  id: string;
  category: InfraCategory;
  title: string;
  product: string;
  target_version: string;
  status: ChangeStatus;
  reason: string;
  requested_by: string;
  requested_by_id: string;
  approved_by: string;
  recovery: Recovery;
  plan: ChangeStep[];
  current_step: number;
  steps_done: number;
  steps_total: number;
  window_name?: string;
  error: string;
  created_at: string;
}

export const STATUS_LABEL: Record<ChangeStatus, string> = {
  pending_approval: "Awaiting approval",
  approved: "Approved, not started",
  running: "Running",
  waiting: "Waiting",
  succeeded: "Done",
  failed: "Failed",
  halted: "Halted",
  rejected: "Rejected",
  cancelled: "Cancelled",
};

/** The step a change is on, or undefined when it has none left. */
export function currentStep(c: InfraChange): ChangeStep | undefined {
  return c.plan[c.current_step];
}

/**
 * What a waiting change waits for, in words: the window, an operator, a
 * device. Empty for a change that is not waiting.
 */
export function waitingFor(c: InfraChange): string {
  if (c.status !== "waiting" && c.status !== "running") return "";
  const s = currentStep(c);
  if (!s) return "";
  if (s.state === "waiting_operator") {
    return s.kind === "stage_gate"
      ? "The first unit is done. Check it, then continue to the rest."
      : "A guided manual step: follow it, then confirm.";
  }
  return s.message ?? "";
}

/** Whether this person may decide the change (never their own). */
export function canDecide(
  c: InfraChange,
  userId: string,
  role: string,
): boolean {
  return (
    c.status === "pending_approval" &&
    c.requested_by_id !== userId &&
    (role === "owner" || role === "admin")
  );
}

/** Percent of steps done, for the progress bar. */
export function progress(c: InfraChange): number {
  if (c.steps_total === 0) return 0;
  return Math.round((100 * c.steps_done) / c.steps_total);
}

export const infraApi = {
  summary: () =>
    request<{ categories: CategorySummary[] }>("/api/v1/infra/summary"),
  inventory: (category: InfraCategory) =>
    request<{ assets: InfraAsset[] }>(
      `/api/v1/infra/inventory?category=${encodeURIComponent(category)}`,
    ),
  targets: () => request<{ targets: InfraTarget[] }>("/api/v1/infra/targets"),
  refreshTarget: (id: string) =>
    request<InfraTarget>(
      `/api/v1/infra/targets/${encodeURIComponent(id)}/refresh`,
      { method: "POST" },
    ),
  backupTarget: (id: string) =>
    request<unknown>(
      `/api/v1/infra/targets/${encodeURIComponent(id)}/backups`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason: "on demand from the console" }),
      },
    ),
  changes: (category: InfraCategory) =>
    request<{ changes: InfraChange[] }>(
      `/api/v1/infra/changes?category=${encodeURIComponent(category)}`,
    ),
  act: (
    id: string,
    action: "approve" | "reject" | "continue" | "halt" | "cancel",
    note = "",
  ) =>
    request<InfraChange>(
      `/api/v1/infra/changes/${encodeURIComponent(id)}/${action}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ note }),
      },
    ),
};
