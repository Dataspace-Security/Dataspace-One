import { request, type SessionInfo } from "./api";

/**
 * The platform pieces closed together (PRD 15, 16, 20): directory (LDAP)
 * sign-in, the sign-in history, just-in-time access, the tenant structure
 * (business units, departments, locations), quotas and branding, OAuth
 * clients, event streams and integration health. The shapes mirror the Go
 * handlers in internal/server/api; the rules are the server's.
 */

declare module "./api" {
  interface AuthMethods {
    /** Directory (LDAP / Active Directory) sign-in is on for the workspace. */
    ldap?: boolean;
  }
}

/* --- Directory sign-in ------------------------------------------------- */

export type LoginAttribute = "upn" | "sam" | "mail";
export type MappableRole = "admin" | "analyst" | "auditor";

export interface LdapConfig {
  configured: boolean;
  enabled: boolean;
  url: string;
  start_tls: boolean;
  ca_pem: string;
  bind_dn: string;
  has_password: boolean;
  base_dn: string;
  login_attributes: LoginAttribute[];
  group_roles: Record<string, MappableRole>;
  default_role: MappableRole;
  provision_users: boolean;
  department_attribute: string;
  last_ok_at?: string;
  last_error?: string;
  last_error_at?: string;
}

export interface LdapConfigInput {
  enabled: boolean;
  url: string;
  start_tls: boolean;
  ca_pem: string;
  bind_dn: string;
  /** Empty keeps the stored password. */
  bind_password: string;
  base_dn: string;
  login_attributes: LoginAttribute[];
  group_roles: Record<string, MappableRole>;
  default_role: MappableRole;
  provision_users: boolean;
  department_attribute: string;
}

/** The server's own rule, checked here so the form can say so at once:
 *  ldaps://, or ldap:// only with StartTLS. */
export function ldapTransportProblem(url: string, startTLS: boolean): string {
  const u = url.trim().toLowerCase();
  if (!u) return "";
  if (u.startsWith("ldaps://")) return "";
  if (u.startsWith("ldap://"))
    return startTLS
      ? ""
      : "An ldap:// address needs StartTLS: people's passwords must not cross the network in clear.";
  return "The address must start ldaps:// or ldap://.";
}

/* --- Sign-in history --------------------------------------------------- */

export interface SignInEvent {
  id: string;
  user_id?: string;
  email: string;
  method: string;
  result: "success" | "failure" | "locked" | "refused";
  reason?: string;
  ip: string;
  user_agent: string;
  mfa_method?: "totp" | "passkey" | "idp";
  mfa_at?: string;
  occurred_at: string;
}

/* --- Just-in-time access ----------------------------------------------- */

export interface JitGrant {
  id: string;
  user_id: string;
  user_email: string;
  kind: "role" | "permission";
  target: string;
  reason: string;
  starts_at: string;
  expires_at: string;
  revoked_at?: string;
  end_reason?: string;
  live: boolean;
  remaining_seconds: number;
  permissions: string[];
}

export interface JitPending {
  id: string;
  params: { kind: string; target: string; minutes: number };
  reason: string;
  requested_by_email: string;
  requested_at: string;
  expires_at: string;
}

export interface JitList {
  grants: JitGrant[];
  pending: JitPending[];
  min_minutes: number;
  max_minutes: number;
  grantable: { permission: string; description: string }[];
}

/** "1 h 05 min", "12 min", "under a minute". */
export function remaining(seconds: number): string {
  if (seconds < 60) return "under a minute";
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return h > 0 ? `${h} h ${String(m).padStart(2, "0")} min` : `${m} min`;
}

/* --- Tenant structure -------------------------------------------------- */

export type OrgKind = "business_unit" | "department" | "location";

export interface OrgUnit {
  id: string;
  kind: OrgKind;
  name: string;
  code: string;
  parent_id?: string;
  source: "console" | "directory";
  devices: number;
  people: number;
}

export interface OrgAssignment {
  business_unit_id?: string | null;
  department_id?: string | null;
  location_id?: string | null;
}

export const ORG_KINDS: {
  kind: OrgKind;
  label: string;
  plural: string;
  param: keyof OrgAssignment;
}[] = [
  {
    kind: "business_unit",
    label: "Business unit",
    plural: "Business units",
    param: "business_unit_id",
  },
  {
    kind: "department",
    label: "Department",
    plural: "Departments",
    param: "department_id",
  },
  {
    kind: "location",
    label: "Location",
    plural: "Locations",
    param: "location_id",
  },
];

/** The list query for a filter: only the dimensions that are set. */
export function orgQuery(f: OrgAssignment): string {
  const q = new URLSearchParams();
  for (const k of ORG_KINDS) {
    const v = f[k.param];
    if (v) q.set(k.param, v);
  }
  return q.toString();
}

/* --- Quotas and branding ----------------------------------------------- */

export interface Quotas {
  quotas: {
    max_devices: number | null;
    max_api_calls_per_day: number | null;
    max_storage_bytes: number | null;
  };
  use: {
    devices: number;
    api_calls_today: number;
    storage_bytes: number;
    can_edit: boolean;
    set_by_platform: boolean;
  };
}

export interface Branding {
  product_name: string;
  primary_color: string;
  accent_color: string;
  has_logo: boolean;
}

export const HEX_COLOR = /^#[0-9a-fA-F]{6}$/;

/* --- OAuth clients, streams, integration health ------------------------ */

export interface OAuthClient {
  id: string;
  client_id: string;
  name: string;
  role: string;
  scopes: string[];
  token_ttl_seconds: number;
  created_at: string;
  rotated_at?: string;
  revoked_at?: string;
  last_token_at?: string;
  previous_secret_valid_until?: string;
  live_tokens: number;
}

export interface StreamConsumer {
  id: string;
  name: string;
  kinds: ("event" | "incident" | "audit")[];
  mode: "pull" | "push";
  push_url?: string;
  enabled: boolean;
  cursor: string;
  delivered: number;
  pending: number;
  last_ok_at?: string;
  last_error?: string;
  last_error_at?: string;
  failures: number;
}

export interface IntegrationHealth {
  category: string;
  name: string;
  enabled: boolean;
  last_ok_at?: string;
  last_error_at?: string;
  last_error?: string;
  state: "ok" | "failing" | "idle" | "disabled";
  link: string;
}

const json = (method: string, body?: unknown): RequestInit => ({
  method,
  ...(body === undefined ? {} : { body: JSON.stringify(body) }),
});

export const platformApi = {
  ldapConfig: () => request<LdapConfig>("/api/v1/identity/ldap"),
  saveLdapConfig: (c: LdapConfigInput) =>
    request<LdapConfig>("/api/v1/identity/ldap", json("PUT", c)),
  removeLdapConfig: () =>
    request<void>("/api/v1/identity/ldap", json("DELETE")),
  testLdap: (c?: LdapConfigInput) =>
    request<{ ok: boolean; error?: string }>(
      "/api/v1/identity/ldap/test",
      json("POST", c ?? {}),
    ),
  ldapLogin: (workspace: string, username: string, password: string) =>
    request<SessionInfo>(
      "/api/v1/auth/ldap/login",
      json("POST", { workspace, username, password }),
    ),

  signIns: (q: { user_id?: string; result?: string } = {}) => {
    const p = new URLSearchParams();
    if (q.user_id) p.set("user_id", q.user_id);
    if (q.result) p.set("result", q.result);
    const qs = p.toString();
    return request<{ signins: SignInEvent[] }>(
      "/api/v1/signins" + (qs ? "?" + qs : ""),
    );
  },
  mySignIns: () => request<{ signins: SignInEvent[] }>("/api/v1/me/signins"),

  jit: (all = false) =>
    request<JitList>("/api/v1/jit" + (all ? "?scope=all" : "")),
  requestJit: (r: {
    kind: "role" | "permission";
    target: string;
    minutes: number;
    reason: string;
  }) =>
    request<{ queued: boolean; message: string }>(
      "/api/v1/jit/requests",
      json("POST", r),
    ),
  revokeJit: (id: string, reason: string) =>
    request<JitGrant>(
      `/api/v1/jit/grants/${id}/revoke`,
      json("POST", { reason }),
    ),

  orgUnits: () =>
    request<{ units: OrgUnit[]; people?: Record<string, OrgAssignment> }>(
      "/api/v1/org-units",
    ),
  createOrgUnit: (u: {
    kind: OrgKind;
    name: string;
    code?: string;
    parent_id?: string;
  }) => request<OrgUnit>("/api/v1/org-units", json("POST", u)),
  updateOrgUnit: (
    id: string,
    u: { name: string; code?: string; parent_id?: string },
  ) => request<OrgUnit>(`/api/v1/org-units/${id}`, json("PUT", u)),
  deleteOrgUnit: (id: string) =>
    request<void>(`/api/v1/org-units/${id}`, json("DELETE")),
  assignDevices: (deviceIds: string[], a: OrgAssignment) =>
    request<{ updated: number }>(
      "/api/v1/org-units/assign-devices",
      json("POST", { device_ids: deviceIds, ...a }),
    ),
  assignUser: (userId: string, a: OrgAssignment) =>
    request<OrgAssignment>(`/api/v1/users/${userId}/org`, json("PUT", a)),

  quotas: () => request<Quotas>("/api/v1/quotas"),
  branding: () => request<Branding>("/api/v1/branding"),
  saveBranding: (b: {
    product_name: string;
    primary_color: string;
    accent_color: string;
  }) => request<Branding>("/api/v1/branding", json("PUT", b)),
  uploadLogo: (file: Blob) =>
    request<{ has_logo: boolean }>("/api/v1/branding/logo", {
      method: "PUT",
      body: file,
    }),
  removeLogo: () =>
    request<{ has_logo: boolean }>("/api/v1/branding/logo", json("DELETE")),

  oauthClients: () =>
    request<{ clients: OAuthClient[]; scopes: string[]; token_path: string }>(
      "/api/v1/oauth/clients",
    ),
  createOAuthClient: (c: {
    name: string;
    scopes: string[];
    token_ttl_seconds?: number;
  }) =>
    request<{ client: OAuthClient; client_secret: string }>(
      "/api/v1/oauth/clients",
      json("POST", c),
    ),
  rotateOAuthClient: (id: string, graceHours: number) =>
    request<{ client_secret: string }>(
      `/api/v1/oauth/clients/${id}/rotate`,
      json("POST", { grace_hours: graceHours }),
    ),
  revokeOAuthClient: (id: string) =>
    request<{ revoked: boolean; access_tokens_ended: number }>(
      `/api/v1/oauth/clients/${id}/revoke`,
      json("POST", {}),
    ),

  streams: () =>
    request<{ consumers: StreamConsumer[]; retention_days: number }>(
      "/api/v1/stream/consumers",
    ),
  createStream: (c: {
    name: string;
    kinds: string[];
    mode: "pull" | "push";
    push_url?: string;
  }) =>
    request<{ consumer: StreamConsumer; signing_secret?: string }>(
      "/api/v1/stream/consumers",
      json("POST", c),
    ),
  setStreamEnabled: (id: string, enabled: boolean) =>
    request<StreamConsumer>(
      `/api/v1/stream/consumers/${id}/enabled`,
      json("PUT", { enabled }),
    ),
  deleteStream: (id: string) =>
    request<void>(`/api/v1/stream/consumers/${id}`, json("DELETE")),

  integrationHealth: () =>
    request<{
      integrations: IntegrationHealth[];
      counts: Record<string, number>;
    }>("/api/v1/integrations/health"),
};
