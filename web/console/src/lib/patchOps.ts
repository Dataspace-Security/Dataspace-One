import { request } from "./api";

/*
 * Patch operations (PRD 10.3, 10.4, 22, 35, 41, 42, 44): blackouts and
 * holidays, emergency stops, the dead-letter queue and diagnostics bundles,
 * Wake-on-LAN and the nearest download source, disk encryption, the
 * self-service catalogue and auto-approval holds. The server routes are in
 * internal/server/api/patch_ops.go.
 */

const enc = encodeURIComponent;
const post = <T>(path: string, body: unknown) =>
  request<T>(path, { method: "POST", body: JSON.stringify(body) });

export interface Blackout {
  id: string;
  group_id?: string | null;
  name: string;
  kind: "blackout" | "holiday";
  calendar: string;
  timezone: string;
  recurrence: "none" | "yearly" | "weekly";
  starts_local?: string;
  ends_local?: string;
  days: string[];
  day_start?: string;
  day_end?: string;
  allow_emergency: boolean;
  created_by: string;
  active_now: boolean;
}

export type BlackoutInput = Omit<Blackout, "id" | "created_by" | "active_now">;

export interface DeviceHalt {
  device_id: string;
  hostname?: string;
  halted_at: string;
  halted_by: string;
  reason: string;
}

export interface PatchStops {
  global: boolean;
  workspace: { halted: boolean; halted_by?: string; reason?: string };
  devices: DeviceHalt[];
}

export interface ScriptOutcome {
  phase: "pre" | "post";
  script_id: string;
  version: number;
  exit_code: number;
  timed_out?: boolean;
  output?: string;
  error?: string;
}

export interface DeadLetter {
  deployment_id: string;
  deployment_name: string;
  package_id: string;
  endpoint_id: string;
  hostname: string;
  attempts: number;
  failure_class: string;
  failure_label: string;
  retryable: boolean;
  detail: string;
  exit_code: number;
  dead_lettered_at: string;
  scripts: ScriptOutcome[];
}

export interface Diagnostics {
  id: string;
  device_id: string;
  deployment_id?: string;
  requested_by: string;
  reason: string;
  state: "requested" | "received" | "failed";
  size: number;
  error?: string;
  created_at: string;
  received_at?: string;
}

export interface WakeRequest {
  id: string;
  target_device: string;
  waker_device: string;
  macs: string[];
  broadcast: string;
  state: "sent" | "done" | "failed";
  error?: string;
  requested_by: string;
  created_at: string;
}

export interface SiteSource {
  site: string;
  source: string;
  source_ref?: string;
  latency_ms: number;
  kbps: number;
  measured_by: string;
  measured_at: string;
}

export interface EncryptionVolume {
  volume: string;
  method: string;
  encrypted: string;
  protectors?: string[];
  luks_version?: number;
  key_slots?: number[];
  has_personal_key?: boolean;
}

export interface EncryptionRequest {
  id: string;
  device_id: string;
  kind: "escrow" | "enable";
  step: string;
  state: "awaiting_approval" | "sent" | "done" | "failed" | "rejected";
  reason: string;
  requested_by: string;
  approved_by?: string;
  error?: string;
  created_at: string;
}

export interface DeviceEncryption {
  device_id: string;
  hostname: string;
  os: string;
  encrypted: "on" | "off" | "partial" | "unknown";
  volumes: EncryptionVolume[];
  reported_at?: string;
  escrowed: number;
  gap: boolean;
  pending?: EncryptionRequest;
}

export interface EncryptionPolicy {
  require_encryption: boolean;
  remediate_windows: boolean;
  updated_by?: string;
}

export interface EscrowedKey {
  id: string;
  kind: string;
  volume: string;
  protector_id: string;
  escrowed_at: string;
  last_read_at?: string;
  last_read_by?: string;
  secret?: string;
}

export interface AppAssignment {
  id: string;
  app_id: string;
  group_id?: string | null;
  group_name: string;
  intent: "required" | "available";
  deployment_id?: string;
}

export interface CatalogueApp {
  id: string;
  package_id: string;
  name: string;
  description: string;
  category: string;
  requires_approval: boolean;
  published_by: string;
  retired_at?: string;
  assignments: AppAssignment[];
}

export interface AppRequest {
  id: string;
  app_id: string;
  app_name?: string;
  device_id: string;
  hostname?: string;
  requested_by: string;
  note: string;
  state: "pending" | "approved" | "rejected" | "deploying" | "failed";
  deployment_id?: string;
  decided_by?: string;
  created_at: string;
}

export interface RuleHold {
  id: string;
  vendor: string;
  product: string;
  version: string;
  reason: string;
  until?: string;
  created_by: string;
  created_at: string;
}

export const patchOpsApi = {
  blackouts: () =>
    request<{ blackouts: Blackout[] }>("/api/v1/patch/blackouts"),
  createBlackout: (b: BlackoutInput) =>
    post<Blackout>("/api/v1/patch/blackouts", b),
  deleteBlackout: (id: string) =>
    request<void>(`/api/v1/patch/blackouts/${enc(id)}`, { method: "DELETE" }),

  stops: () => request<PatchStops>("/api/v1/patch/stops"),
  setDeviceHalt: (device: string, halt: boolean, reason: string) =>
    post<void>(`/api/v1/patch/devices/${enc(device)}/install-halt`, {
      halt,
      reason,
    }),

  deadLetters: () =>
    request<{ dead_letters: DeadLetter[] }>("/api/v1/patch/dead-letters"),
  deadLetterAction: (
    action: "retry" | "abandon",
    d: DeadLetter,
    reason: string,
  ) =>
    post<void>(`/api/v1/patch/dead-letters/${action}`, {
      deployment_id: d.deployment_id,
      endpoint_id: d.endpoint_id,
      reason,
    }),
  requestDiagnostics: (device: string, deploymentID: string, reason: string) =>
    post<Diagnostics>(`/api/v1/patch/devices/${enc(device)}/diagnostics`, {
      deployment_id: deploymentID,
      reason,
    }),
  diagnostics: () =>
    request<{ diagnostics: Diagnostics[] }>("/api/v1/patch/diagnostics"),

  wake: (device: string, reason: string) =>
    post<WakeRequest>(`/api/v1/patch/devices/${enc(device)}/wake`, { reason }),
  wakes: () => request<{ wakes: WakeRequest[] }>("/api/v1/patch/wake-requests"),
  siteSources: () =>
    request<{ sites: SiteSource[] }>("/api/v1/patch/site-sources"),

  encryption: () =>
    request<{ policy: EncryptionPolicy; devices: DeviceEncryption[] }>(
      "/api/v1/encryption/devices",
    ),
  setEncryptionPolicy: (p: EncryptionPolicy) =>
    request<EncryptionPolicy>("/api/v1/encryption/policy", {
      method: "PUT",
      body: JSON.stringify(p),
    }),
  encryptionRequests: () =>
    request<{ requests: EncryptionRequest[] }>("/api/v1/encryption/requests"),
  requestEscrow: (device: string, reason: string) =>
    post<EncryptionRequest>(
      `/api/v1/encryption/devices/${enc(device)}/escrow`,
      { reason },
    ),
  requestEnable: (device: string, reason: string) =>
    post<EncryptionRequest>(
      `/api/v1/encryption/devices/${enc(device)}/enable`,
      { reason },
    ),
  decideEnable: (id: string, approve: boolean, reason: string) =>
    post<EncryptionRequest>(`/api/v1/encryption/requests/${enc(id)}/decide`, {
      approve,
      reason,
    }),
  escrowedKeys: (device: string) =>
    request<{ keys: EscrowedKey[] }>(
      `/api/v1/encryption/devices/${enc(device)}/keys`,
    ),
  readKey: (device: string, key: string, reason: string) =>
    post<EscrowedKey>(
      `/api/v1/encryption/devices/${enc(device)}/keys/${enc(key)}/read`,
      { reason },
    ),

  apps: () => request<{ apps: CatalogueApp[] }>("/api/v1/patch/catalogue-apps"),
  publishApp: (a: {
    package_id: string;
    name: string;
    description: string;
    category: string;
    requires_approval: boolean;
  }) => post<CatalogueApp>("/api/v1/patch/catalogue-apps", a),
  retireApp: (id: string) =>
    post<void>(`/api/v1/patch/catalogue-apps/${enc(id)}/retire`, {}),
  assignApp: (
    id: string,
    groupID: string | null,
    intent: "required" | "available",
  ) =>
    post<AppAssignment>(`/api/v1/patch/catalogue-apps/${enc(id)}/assignments`, {
      group_id: groupID,
      intent,
    }),
  unassignApp: (id: string) =>
    request<void>(`/api/v1/patch/catalogue-assignments/${enc(id)}`, {
      method: "DELETE",
    }),
  appRequests: () =>
    request<{ requests: AppRequest[] }>("/api/v1/patch/app-requests"),
  decideAppRequest: (id: string, approve: boolean, note: string) =>
    post<AppRequest>(`/api/v1/patch/app-requests/${enc(id)}/decide`, {
      approve,
      note,
    }),

  ruleHolds: () => request<{ holds: RuleHold[] }>("/api/v1/patch/rule-holds"),
  createRuleHold: (h: {
    vendor: string;
    product: string;
    version: string;
    reason: string;
  }) => post<RuleHold>("/api/v1/patch/rule-holds", h),
  deleteRuleHold: (id: string) =>
    request<void>(`/api/v1/patch/rule-holds/${enc(id)}`, { method: "DELETE" }),
};

/**
 * Opens a diagnostics bundle: a POST (the reason goes in the body and the
 * audit row, not the address), saved as a .tar.gz download.
 */
export async function downloadDiagnostics(
  id: string,
  reason: string,
): Promise<void> {
  let res: Response;
  try {
    res = await fetch(`/api/v1/patch/diagnostics/${enc(id)}/open`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason }),
    });
  } catch {
    throw new Error(
      "Can't reach the server. Check your connection and try again.",
    );
  }
  if (!res.ok) {
    let message = `${res.status} ${res.statusText}`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) message = body.error;
    } catch {
      // not JSON
    }
    throw new Error(message);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `diagnostics-${id}.tar.gz`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/** The failure families, in plain words, for the queue's filter. */
export const FAILURE_CLASS_HINT: Record<string, string> = {
  network: "Retried with backoff until retries run out.",
  disk: "Free space on the device, then retry.",
  dependency:
    "Deploy the package it needs first; it is not retried on its own.",
  signature: "The bytes did not match what was signed; not retried.",
  exit_code: "The installer's own exit code; read the diagnostics.",
  installer_busy: "Another install was running; retried with backoff.",
  user_cancelled: "Someone cancelled the installer; retried with backoff.",
  reboot_blocked: "A restart is pending from an earlier change.",
  not_applicable: "The update does not apply to this machine.",
  pre_script: "The pre-install script refused; the install never started.",
  health_check: "Installed, but the health check after it failed.",
  policy: "Blocked or stopped by a policy or a stop.",
  interrupted:
    "The agent stopped mid-install; check the device before retrying.",
  unknown: "No known cause; read the diagnostics.",
};
