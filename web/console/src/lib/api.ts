/**
 * Typed client for the control plane.
 *
 * Credentials are the session cookie the server set at sign-in, so nothing here
 * stores or handles a token. `credentials: "same-origin"` is explicit rather
 * than relied upon, because a future change to the default would silently
 * unauthenticate every request.
 */

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }

  /** True when the caller should be sent back to the sign-in page. */
  get isUnauthenticated(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(path, {
    ...init,
    credentials: "same-origin",
    headers: {
      Accept: "application/json",
      ...(init.body ? { "Content-Type": "application/json" } : {}),
      ...init.headers,
    },
  });

  if (response.status === 204) {
    return undefined as T;
  }

  const text = await response.text();
  let body: unknown = undefined;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      // A non-JSON body from a proxy or a crash. Fall through to the status.
    }
  }

  if (!response.ok) {
    const message =
      (body as { error?: string } | undefined)?.error ??
      `${response.status} ${response.statusText}`;
    throw new ApiError(response.status, message);
  }

  return body as T;
}

/* --- Types: mirror the Go structs ---------------------------------------- */

export interface AuthMethods {
  oidc: boolean;
  dev_token: boolean;
  tenant?: string;
}

export interface SessionInfo {
  user_id: string;
  tenant_id: string;
  email: string;
  role: string;
  may_view_evidence: boolean;
  expires_at?: string;
}

export type RiskBand = "low" | "medium" | "high" | "critical";

export interface Summary {
  devices: number;
  devices_quarantined: number;
  devices_seen_today: number;
  incidents_open: number;
  incidents_investigating: number;
  incidents_resolved_week: number;
  risk_bands: Record<RiskBand, number>;
  events_day: number;
  events_block_day: number;
  policies_enabled: number;
  bundle_version: number;
}

export interface Incident {
  id: string;
  status: "new" | "investigating" | "resolved";
  resolution?: string;
  severity: string;
  risk_score: number;
  channel?: string;
  device_id?: string;
  user_ref?: string;
  policy_id?: string;
  policy_version?: number;
  first_seen: string;
  last_seen: string;
  event_count: number;
}

export interface EventRow {
  id: string;
  event_id: string;
  device_id: string;
  incident_id?: string;
  occurred_at: string;
  received_at: string;
  channel: string;
  operation: string;
  actor_user?: string;
  object_path?: string;
  label?: string;
  matches: Record<string, { count: number; confidence: number }>;
  verdict: string;
  enforced: boolean;
  risk_score: number;
}

export interface Device {
  ID: string;
  TenantID: string;
  MachineID: string;
  Hostname: string;
  OS: string;
  OSVersion: string;
  AgentVersion: string;
  Mode: string;
  BundleVersion: number;
  EnrolledAt: string;
  LastSeenAt: string | null;
}

export interface EnrollmentToken {
  id: string;
  label: string;
  max_uses: number;
  uses: number;
  expires_at: string;
  revoked_at?: string;
  usable: boolean;
}

export interface CreatedToken {
  id: string;
  token: string;
  label: string;
  max_uses: number;
  expires_at: string;
}

export interface BundleSummary {
  id: string;
  version: number;
  device_group_id?: string;
  policy_count: number;
  compiled_at: string;
}

export interface PublishResult {
  bundle_id: string;
  version: number;
  policy_count: number;
  compiled_at: string;
  size_bytes: number;
}

/* --- Endpoints ------------------------------------------------------------ */

export const api = {
  authMethods: () => request<AuthMethods>("/api/v1/auth/methods"),

  signIn: (token: string) =>
    request<SessionInfo>("/api/v1/session", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),

  session: () => request<SessionInfo>("/api/v1/session"),

  signOut: () => request<void>("/api/v1/session", { method: "DELETE" }),

  summary: () => request<Summary>("/api/v1/summary"),

  incidents: (status?: string) =>
    request<{ incidents: Incident[] | null }>(
      `/api/v1/incidents${status ? `?status=${encodeURIComponent(status)}` : ""}`,
    ).then((r) => r.incidents ?? []),

  policies: () =>
    request<{ policies: Policy[] | null }>("/api/v1/policies").then(
      (r) => r.policies ?? [],
    ),

  resolveIncident: (id: string, resolution: string) =>
    request<{ status: string }>(`/api/v1/incidents/${id}/resolve`, {
      method: "POST",
      body: JSON.stringify({ resolution }),
    }),

  events: (
    params: { incident_id?: string; device_id?: string; limit?: number } = {},
  ) => {
    const query = new URLSearchParams();
    if (params.incident_id) query.set("incident_id", params.incident_id);
    if (params.device_id) query.set("device_id", params.device_id);
    if (params.limit) query.set("limit", String(params.limit));
    const suffix = query.toString() ? `?${query}` : "";
    return request<{ events: EventRow[] | null }>(
      `/api/v1/events${suffix}`,
    ).then((r) => r.events ?? []);
  },

  devices: () =>
    request<{ devices: Device[] | null }>("/api/v1/devices").then(
      (r) => r.devices ?? [],
    ),

  quarantinedDevices: () =>
    request<{ devices: Device[] | null }>("/api/v1/devices/quarantined").then(
      (r) => r.devices ?? [],
    ),

  enrollmentTokens: () =>
    request<{ tokens: EnrollmentToken[] | null }>(
      "/api/v1/enrollment-tokens",
    ).then((r) => r.tokens ?? []),

  createEnrollmentToken: (body: {
    label: string;
    max_uses: number;
    expires_in_days: number;
  }) =>
    request<CreatedToken>("/api/v1/enrollment-tokens", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  revokeEnrollmentToken: (id: string) =>
    request<{ revoked: boolean }>(`/api/v1/enrollment-tokens/${id}`, {
      method: "DELETE",
    }),

  bundles: () =>
    request<{ bundles: BundleSummary[] | null }>("/api/v1/bundles").then(
      (r) => r.bundles ?? [],
    ),

  publishBundle: () =>
    request<PublishResult>("/api/v1/bundles/publish", {
      method: "POST",
      body: JSON.stringify({}),
    }),

  verifyAudit: () =>
    request<{ verified: boolean; rows_checked: number; detail?: string }>(
      "/api/v1/audit/verify",
    ),
};

/* --- Policy authoring and simulation -------------------------------------- */

export interface Policy {
  ID: string;
  TenantID: string;
  Name: string;
  Enabled: boolean;
  Severity: string;
  EvalOrder: number;
  CurrentVersion: number;
}

export interface DataCondition {
  detector?: string;
  label?: string;
  min_count?: number;
  min_confidence?: number;
}

export interface Condition {
  all?: Condition[];
  any?: Condition[];
  not?: Condition;
  channel?: string[];
  data?: DataCondition;
  destination?: { kinds?: string[]; domains?: string[] };
}

export interface PolicyAction {
  verdict: string;
  notify_user?: boolean;
  message?: string;
  create_incident?: boolean;
  capture_evidence?: string;
}

export interface PolicyDocument {
  match: Condition;
  action: PolicyAction;
}

export interface PolicyDetail extends Policy {
  document: PolicyDocument;
}

export interface PolicyVersion {
  version: number;
  document: PolicyDocument;
  created_at: string;
}

export interface SimulationSample {
  event_id: string;
  occurred_at: string;
  user?: string;
  channel: string;
  object_path?: string;
  label?: string;
  actual: string;
  simulated: string;
}

export interface SimulationResult {
  evaluated: number;
  available: number;
  since: string;
  matched: number;
  by_verdict: Record<string, number>;
  newly_blocked: number;
  affected_users: number;
  affected_devices: number;
  samples: SimulationSample[] | null;
}

export interface PolicyInput {
  name: string;
  severity: string;
  eval_order: number;
  enabled: boolean;
  document: PolicyDocument;
}

export const policyApi = {
  get: (id: string) => request<PolicyDetail>(`/api/v1/policies/${id}`),

  create: (body: PolicyInput) =>
    request<Policy>("/api/v1/policies", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  update: (id: string, body: PolicyInput) =>
    request<{ version: number }>(`/api/v1/policies/${id}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  remove: (id: string) =>
    request<{ deleted: boolean }>(`/api/v1/policies/${id}`, {
      method: "DELETE",
    }),

  versions: (id: string) =>
    request<{ versions: PolicyVersion[] | null }>(
      `/api/v1/policies/${id}/versions`,
    ).then((r) => r.versions ?? []),

  simulate: (body: {
    name: string;
    severity: string;
    document: PolicyDocument;
    window_days?: number;
  }) =>
    request<SimulationResult>("/api/v1/policies/simulate", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  simulateBundle: () =>
    request<SimulationResult>("/api/v1/bundles/simulate", { method: "POST" }),
};
