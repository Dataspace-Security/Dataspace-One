import { request } from "./api";

// Servers (0572): inventory, clusters, dependencies, rolling patch runs.

export interface HealthCheck {
  type:
    | "service_running"
    | "tcp_listening"
    | "process_running"
    | "http_ok"
    | "db_connect";
  name: string;
}

export interface ServerInfo {
  device_id: string;
  hostname: string;
  os: string;
  os_version: string;
  criticality?: string;
  last_seen?: string;
  clusters: string[];
  listening: number[];
}

export interface ClusterMember {
  device_id: string;
  hostname: string;
  position: number;
  last_seen?: string;
}

export interface Cluster {
  id: string;
  name: string;
  min_healthy: number;
  health_checks: HealthCheck[];
  pre_hook_script_id?: string;
  post_hook_script_id?: string;
  hook_timeout_minutes: number;
  members: ClusterMember[];
}

export interface ClusterInput {
  name: string;
  min_healthy: number;
  health_checks: HealthCheck[];
  pre_hook_script_id?: string;
  post_hook_script_id?: string;
  hook_timeout_minutes?: number;
  members: string[];
}

export interface Dependency {
  id?: string;
  from_device: string;
  from_hostname: string;
  to_device: string;
  to_hostname: string;
  port?: number;
  service?: string;
  source: "declared" | "observed";
}

export interface RollingStep {
  position: number;
  device_id: string;
  hostname: string;
  state: "pending" | "draining" | "patching" | "undraining" | "done" | "failed";
  detail?: string;
  started_at?: string;
  finished_at?: string;
}

export interface RollingRun {
  id: string;
  cluster_id: string;
  cluster_name: string;
  package_id: string;
  deployment_id: string;
  state:
    | "pending_approval"
    | "running"
    | "waiting_healthy"
    | "paused"
    | "completed"
    | "cancelled";
  current_index: number;
  reason: string;
  detail?: string;
  created_by?: string;
  created_at: string;
  steps?: RollingStep[];
}

const enc = encodeURIComponent;

export const serversApi = {
  servers: () => request<{ servers: ServerInfo[] }>("/api/v1/servers"),
  clusters: () => request<{ clusters: Cluster[] }>("/api/v1/servers/clusters"),
  saveCluster: (c: ClusterInput, id?: string) =>
    request<Cluster>(
      id ? `/api/v1/servers/clusters/${enc(id)}` : "/api/v1/servers/clusters",
      {
        method: id ? "PUT" : "POST",
        body: JSON.stringify(c),
      },
    ),
  deleteCluster: (id: string) =>
    request<void>(`/api/v1/servers/clusters/${enc(id)}`, { method: "DELETE" }),
  dependencies: () =>
    request<{ dependencies: Dependency[] }>("/api/v1/servers/dependencies"),
  addDependency: (d: {
    from_device: string;
    to_device: string;
    port?: number;
    service?: string;
  }) =>
    request<Dependency>("/api/v1/servers/dependencies", {
      method: "POST",
      body: JSON.stringify(d),
    }),
  deleteDependency: (id: string) =>
    request<void>(`/api/v1/servers/dependencies/${enc(id)}`, {
      method: "DELETE",
    }),
  rollingRuns: () =>
    request<{ runs: RollingRun[] }>("/api/v1/servers/rolling-runs"),
  rollingRun: (id: string) =>
    request<RollingRun>(`/api/v1/servers/rolling-runs/${enc(id)}`),
  startRollingRun: (body: {
    cluster_id: string;
    package_id: string;
    reason: string;
  }) =>
    request<RollingRun>("/api/v1/servers/rolling-runs", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  cancelRollingRun: (id: string, reason: string) =>
    request<RollingRun>(`/api/v1/servers/rolling-runs/${enc(id)}/cancel`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  retryRollingRun: (id: string) =>
    request<RollingRun>(`/api/v1/servers/rolling-runs/${enc(id)}/retry`, {
      method: "POST",
      body: "{}",
    }),
};
