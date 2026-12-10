import { request } from "./api";

/**
 * Connected tools (PRD Part D 20): EDR, hypervisors and Zabbix — the
 * connections, what they read, containment requests, and the health of
 * every named integration (server tool_connections.go).
 */

export type ToolKind =
  | "mde"
  | "crowdstrike"
  | "sentinelone"
  | "vcenter"
  | "proxmox"
  | "hyperv"
  | "zabbix";

export interface ToolConnection {
  id: string;
  kind: ToolKind;
  name: string;
  url: string;
  config: Record<string, string>;
  has_secret: boolean;
  enabled: boolean;
  actions_enabled: boolean;
  interval_minutes: number;
  health: "pending" | "ok" | "failing";
  last_test_at?: string;
  last_sync_at?: string;
  last_success_at?: string;
  last_error?: string;
  items_seen: number;
  items_mapped: number;
}

export interface ToolConnectionInput {
  kind: ToolKind;
  name: string;
  url: string;
  config?: Record<string, string>;
  secret?: string;
  enabled?: boolean;
  actions_enabled?: boolean;
  interval_minutes?: number;
}

export interface ToolAlert {
  id: string;
  title: string;
  severity: string;
  status?: string;
}

export interface ToolAsset {
  connection_id: string;
  connection_name?: string;
  connection_kind?: ToolKind;
  external_id: string;
  asset_kind: "edr_host" | "vm" | "container" | "hypervisor_host";
  hostname: string;
  serial?: string;
  mac_address?: string;
  ip_address?: string;
  os?: string;
  state?: string;
  risk?: string;
  open_alerts: number;
  details: {
    alerts?: ToolAlert[];
    host?: string;
    tools_version?: string;
    tools_status?: string;
    [k: string]: unknown;
  };
  device_id?: string;
  matched_by?: "serial" | "mac" | "hostname" | "";
}

export interface EDRAction {
  id: string;
  external_id: string;
  hostname: string;
  action: "isolate" | "release";
  status: "pending" | "sent" | "failed" | "denied";
  reason: string;
  error?: string;
  created_at: string;
}

export interface IntegrationHealth {
  area: "siem" | "ticketing" | "tool";
  kind: string;
  name: string;
  enabled: boolean;
  health: "ok" | "failing" | "pending" | "off";
  last_ok?: string;
  last_error?: string;
  link: string;
}

const base = "/api/v1/integrations/tools";
const one = (name: string) => base + "/" + encodeURIComponent(name);

export const toolsApi = {
  list: () =>
    request<{ connections: ToolConnection[]; kinds: ToolKind[] }>(base),
  put: (input: ToolConnectionInput) =>
    request<ToolConnection | { approval_id: string }>(base, {
      method: "PUT",
      body: JSON.stringify(input),
    }),
  remove: (name: string) =>
    request<{ deleted: string }>(one(name), { method: "DELETE" }),
  test: (name: string) =>
    request<{ ok: boolean; message?: string; error?: string }>(
      one(name) + "/test",
      { method: "POST", body: "{}" },
    ),
  sync: (name: string) =>
    request<{
      ok: boolean;
      error?: string;
      result?: { seen: number; mapped: number; pushed?: number };
    }>(one(name) + "/sync", { method: "POST", body: "{}" }),
  assets: (name: string) =>
    request<{ assets: ToolAsset[] }>(one(name) + "/assets"),
  actions: (name: string) =>
    request<{ actions: EDRAction[] }>(one(name) + "/actions"),
  requestAction: (
    name: string,
    body: {
      external_id: string;
      action: "isolate" | "release";
      reason: string;
    },
  ) =>
    request<{ approval_id: string; message: string }>(one(name) + "/actions", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  health: () =>
    request<{ integrations: IntegrationHealth[] }>(
      "/api/v1/integrations/health",
    ),
  device: (id: string) =>
    request<{ assets: ToolAsset[] }>(
      "/api/v1/devices/" + encodeURIComponent(id) + "/integrations",
    ),
};

/** Each kind as a person reads it, with what its form asks for. */
export const TOOL_KINDS: {
  kind: ToolKind;
  label: string;
  group: "EDR" | "Virtualization" | "Monitoring";
  url: string;
  urlLabel: string;
  secret?: string;
  fields: { key: string; label: string; placeholder: string }[];
  note: string;
}[] = [
  {
    kind: "mde",
    label: "Microsoft Defender for Endpoint",
    group: "EDR",
    url: "https://api.security.microsoft.com",
    urlLabel: "API URL",
    secret: "Client secret",
    fields: [
      {
        key: "directory_id",
        label: "Directory (tenant) ID",
        placeholder: "00000000-…",
      },
      {
        key: "client_id",
        label: "Application (client) ID",
        placeholder: "00000000-…",
      },
    ],
    note: "An Entra app registration with Machine.Read.All and Alert.Read.All; Machine.Isolate only if containment is wanted.",
  },
  {
    kind: "crowdstrike",
    label: "CrowdStrike Falcon",
    group: "EDR",
    url: "https://api.crowdstrike.com",
    urlLabel: "API URL (your cloud)",
    secret: "Client secret",
    fields: [
      { key: "client_id", label: "API client ID", placeholder: "client id" },
    ],
    note: "An API client with Hosts read and Alerts read; Hosts write only if containment is wanted.",
  },
  {
    kind: "sentinelone",
    label: "SentinelOne",
    group: "EDR",
    url: "https://acme.sentinelone.net",
    urlLabel: "Console URL",
    secret: "API token",
    fields: [],
    note: "An API token from a service user. Viewer reads; disconnecting from the network needs a role with that action.",
  },
  {
    kind: "vcenter",
    label: "VMware vCenter",
    group: "Virtualization",
    url: "https://vcenter.example.com",
    urlLabel: "vCenter URL",
    secret: "Password",
    fields: [
      {
        key: "username",
        label: "User",
        placeholder: "svc-dssone@vsphere.local",
      },
      {
        key: "ca_pem",
        label: "CA certificate (PEM, optional)",
        placeholder: "-----BEGIN CERTIFICATE-----",
      },
    ],
    note: "A read-only vCenter user. Lists hosts and VMs, VMware Tools versions, and matches VMs to devices by BIOS serial.",
  },
  {
    kind: "proxmox",
    label: "Proxmox VE",
    group: "Virtualization",
    url: "https://pve.example.com:8006",
    urlLabel: "Proxmox URL",
    secret: "Token secret",
    fields: [
      {
        key: "token_id",
        label: "API token ID",
        placeholder: "audit@pve!dssone",
      },
      {
        key: "ca_pem",
        label: "CA certificate (PEM, optional)",
        placeholder: "-----BEGIN CERTIFICATE-----",
      },
    ],
    note: "An API token with the PVEAuditor role. Lists nodes, VMs and containers.",
  },
  {
    kind: "hyperv",
    label: "Hyper-V",
    group: "Virtualization",
    url: "",
    urlLabel: "",
    fields: [],
    note: "Read from the DSS One agent on each Hyper-V host (Get-VM). No address or credential: install the agent on the hosts.",
  },
  {
    kind: "zabbix",
    label: "Zabbix",
    group: "Monitoring",
    url: "zabbix.example.com:10051",
    urlLabel: "Zabbix server or proxy (trapper port)",
    fields: [
      { key: "zabbix_host", label: "Zabbix host name", placeholder: "DSS One" },
    ],
    note: "Pushes DSS One's health every few minutes with the Zabbix sender protocol. Import the template from deploy/monitoring/zabbix and link it to this host.",
  },
];

export function toolKind(kind: string) {
  return TOOL_KINDS.find((k) => k.kind === kind);
}

export const isEDR = (kind: string) =>
  kind === "mde" || kind === "crowdstrike" || kind === "sentinelone";

/** What containment is called in the vendor's own console. */
export function actionName(
  kind: string,
  action: "isolate" | "release",
): string {
  if (action === "release") {
    if (kind === "crowdstrike") return "Lift containment";
    if (kind === "sentinelone") return "Reconnect to network";
    return "Release from isolation";
  }
  if (kind === "crowdstrike") return "Network contain";
  if (kind === "sentinelone") return "Disconnect from network";
  return "Isolate";
}
