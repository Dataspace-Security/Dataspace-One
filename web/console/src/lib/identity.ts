import { ApiError, request, type SessionInfo } from "./api";
import {
  createPasskey,
  getPasskey,
  type Ceremony,
  type CreationOptionsJSON,
  type CredentialJSON,
  type RequestOptionsJSON,
} from "./webauthn";
import { relativeTime } from "./format";

/**
 * Identity and console security: second factors, passkey and SAML sign-in,
 * the workspace's sign-in rules and everyone's sessions.
 *
 * The calls live here rather than in api.ts, and the pure rules (who must
 * see the second-factor gate, what an allow-list entry may look like) are
 * plain functions so the tests can hold them without rendering.
 */

/* --- Types: mirror the Go structs ---------------------------------------- */

export type MfaPolicy = "off" | "admins" | "all";

export interface SessionMfa {
  /** This session must pass a second factor before anything else works. */
  required: boolean;
  satisfied: boolean;
  method?: "totp" | "passkey" | "idp";
  totp: boolean;
  passkeys: number;
  policy: MfaPolicy;
}

// Declaration merging: the fields this work adds to two existing responses.
declare module "./api" {
  interface SessionInfo {
    auth_method?:
      | "oidc"
      | "saml"
      | "otp"
      | "passkey"
      | "token"
      | "recovery"
      | "google"
      | "ldap";
    mfa?: SessionMfa;
    /** 0 or absent: no idle timeout. */
    idle_timeout_seconds?: number;
    /** While a fresh second factor still counts for a high-risk action. */
    step_up_until?: string;
  }
  interface AuthMethods {
    passkey?: boolean;
    saml?: boolean;
  }
}

export interface Passkey {
  id: string;
  name: string;
  created_at: string;
  last_used_at?: string;
  /** Synced by the platform (iCloud Keychain, Google Password Manager). */
  backed_up: boolean;
  transports: string[];
}

export interface MyMfa {
  totp: { enrolled: boolean; confirmed_at?: string };
  passkeys: Passkey[];
  policy: MfaPolicy;
  required: boolean;
  satisfied: boolean;
  step_up_until?: string;
  /** False: this deployment cannot offer passkeys. */
  webauthn: boolean;
  /**
   * The person's own recovery codes: how many are unused, and whether their
   * last set was withdrawn (codes made before 2026-12-09 were predictable).
   */
  recovery_codes?: { unused: number; revoked: boolean };
}

export interface TotpEnrollment {
  secret: string;
  otpauth_url: string;
  qr_data_url?: string;
}

export interface Verified {
  verified: true;
  step_up_until: string;
}

export interface SamlConfig {
  configured: boolean;
  enabled: boolean;
  idp_entity_id?: string;
  idp_sso_url?: string;
  metadata_url?: string;
  idp_cert_expires_at?: string;
  email_attribute: string;
  groups_attribute: string;
  group_roles: Record<string, string>;
  allowed_domains: string[];
  provision_users: boolean;
  default_role: string;
  sp_entity_id: string;
  sp_acs_url: string;
  sp_metadata_url: string;
  /** Only in the response to a save: the owner recovery code, shown once. */
  recovery_code?: string;
  /** Only in the response to a save that held its Owner or Admin mappings
   *  for a second person (M1); see heldPartMessage. */
  pending_approval?: { approval_id?: string; message?: string; error?: string };
}

/** Whether the workspace holds an unspent owner recovery code; never the code. */
export interface RecoveryCodeStatus {
  set: boolean;
  created_at?: string;
}

export interface SamlConfigInput {
  metadata_xml?: string;
  metadata_url?: string;
  enabled: boolean;
  email_attribute: string;
  groups_attribute: string;
  group_roles: Record<string, string>;
  allowed_domains: string[];
  provision_users: boolean;
  default_role: string;
}

export interface IdentitySecurity {
  mfa_required: MfaPolicy;
  accept_idp_mfa: boolean;
  idle_timeout_minutes: number;
  ip_allowlist: string[];
  /**
   * When on, signing in with an emailed one-time code is refused for this
   * workspace's members: single sign-on is the only regular way in. The
   * owner recovery code and a break-glass fallback window stay open on
   * purpose, because those are the ways back in when SSO itself fails.
   */
  sso_required: boolean;
  /**
   * The two-person break-glass rule (0131): while on, a break-glass
   * request is queued in change approvals and nothing elevates until a
   * different, step-up-proven owner or admin approves it.
   */
  breakglass_two_person: boolean;
  /**
   * The longest a break-glass elevation may last in this workspace
   * (0131), 30 to 120 minutes. It only ever shortens the two-hour
   * ceiling, on both the direct and the queued path.
   */
  breakglass_max_minutes: number;
  your_ip: string;
  updated_at?: string;
  updated_by?: string;
  /**
   * The request carried X-Forwarded-For but its peer is not a configured
   * trusted proxy: `your_ip` is the proxy's address, not the end users'.
   */
  untrusted_forwarded_peer?: boolean;
}

export type IdentitySecurityInput = Omit<
  IdentitySecurity,
  "your_ip" | "updated_at" | "updated_by"
>;

export interface MfaCoverageRow {
  user_id: string;
  email: string;
  role: string;
  totp: boolean;
  passkeys: number;
}

export interface WorkspaceSession {
  id: string;
  user_id: string;
  email: string;
  created_at: string;
  expires_at: string;
  last_seen_at: string;
  user_agent?: string;
  ip?: string;
  current: boolean;
}

/* --- Calls ---------------------------------------------------------------- */

const post = (body?: unknown): RequestInit => ({
  method: "POST",
  ...(body === undefined ? {} : { body: JSON.stringify(body) }),
});
const del: RequestInit = { method: "DELETE" };

export const identityApi = {
  mfa: () => request<MyMfa>("/api/v1/me/mfa"),

  totpEnroll: () =>
    request<TotpEnrollment>("/api/v1/me/mfa/totp/enroll", post()),
  totpConfirm: (code: string) =>
    request<{
      enrolled: true;
      step_up_until: string;
      /** Shown once: the new recovery codes. */
      recovery_codes?: string[];
    }>("/api/v1/me/mfa/totp/confirm", post({ code })),
  /** A new set of recovery codes, replacing the unused ones. Step-up. */
  mintRecoveryCodes: () =>
    request<{ recovery_codes: string[] }>("/api/v1/me/recovery-codes", post()),
  totpRemove: () => request<{ removed: true }>("/api/v1/me/mfa/totp", del),

  verifyTotp: (code: string) =>
    request<Verified>("/api/v1/me/mfa/verify", post({ code })),

  /** The whole passkey second-factor ceremony: begin, the browser, finish. */
  verifyPasskey: async () => {
    const begin = await request<Ceremony<RequestOptionsJSON>>(
      "/api/v1/me/mfa/passkey/begin",
      post(),
    );
    const credential = await getPasskey(begin.options.publicKey);
    return request<Verified>(
      "/api/v1/me/mfa/passkey/finish",
      post({ ceremony: begin.ceremony, credential }),
    );
  },

  /** Registers a new passkey on this device under the given name. */
  registerPasskey: async (name: string) => {
    const begin = await request<Ceremony<CreationOptionsJSON>>(
      "/api/v1/me/passkeys/register/begin",
      post(),
    );
    const credential: CredentialJSON = await createPasskey(
      begin.options.publicKey,
    );
    return request<Passkey>(
      "/api/v1/me/passkeys/register/finish",
      post({ ceremony: begin.ceremony, name, credential }),
    );
  },

  removePasskey: (id: string) =>
    request<{ removed: true }>(
      `/api/v1/me/passkeys/${encodeURIComponent(id)}`,
      del,
    ),

  /** Signs in with a discoverable passkey; the cookie is set on success. */
  signInWithPasskey: async (tenant: string) => {
    const begin = await request<Ceremony<RequestOptionsJSON>>(
      "/api/v1/auth/passkey/begin",
      post({ tenant }),
    );
    const credential = await getPasskey(begin.options.publicKey);
    return request<SessionInfo>(
      "/api/v1/auth/passkey/finish",
      post({ tenant, ceremony: begin.ceremony, credential }),
    );
  },

  samlConfig: () => request<SamlConfig>("/api/v1/auth/saml/config"),
  putSamlConfig: (cfg: SamlConfigInput) =>
    request<SamlConfig>("/api/v1/auth/saml/config", {
      method: "PUT",
      body: JSON.stringify(cfg),
    }),
  deleteSamlConfig: () =>
    request<{ removed: true }>("/api/v1/auth/saml/config", del),

  securityIdentity: () =>
    request<IdentitySecurity>("/api/v1/security/identity"),
  putSecurityIdentity: (input: IdentitySecurityInput) =>
    request<IdentitySecurity>("/api/v1/security/identity", {
      method: "PUT",
      body: JSON.stringify(input),
    }),
  /** The owner recovery (break-glass) code, whichever SSO the workspace uses. */
  recoveryCodeStatus: () =>
    request<RecoveryCodeStatus>("/api/v1/security/recovery-code"),
  /** Owners only: replaces any earlier code and returns the new one once. */
  mintRecoveryCode: () =>
    request<RecoveryCodeStatus & { recovery_code: string }>(
      "/api/v1/security/recovery-code",
      post(),
    ),
  mfaCoverage: () =>
    request<{ users: MfaCoverageRow[] | null }>(
      "/api/v1/security/mfa-coverage",
    ).then((r) => r.users ?? []),
  resetUserMfa: (userId: string) =>
    request<{ reset: true; sessions_ended: number }>(
      `/api/v1/users/${encodeURIComponent(userId)}/mfa`,
      del,
    ),

  /** Every live session in the workspace (owners and admins). */
  allSessions: () =>
    request<{ sessions: WorkspaceSession[] | null }>(
      "/api/v1/sessions?all=1",
    ).then((r) => r.sessions ?? []),
};

/* --- Rules ---------------------------------------------------------------- */

/** True when this session must pass the second-factor gate first. */
export function needsMfaGate(session: SessionInfo): boolean {
  return !!session.mfa?.required && !session.mfa.satisfied;
}

/** True when the person already holds a factor to answer the gate with. */
export function hasFactor(mfa: SessionMfa | undefined): boolean {
  return !!mfa && (mfa.totp || mfa.passkeys > 0);
}

/** A request refused because the session still owes its second factor. */
export function isMfaRequired(err: unknown): boolean {
  return (
    err instanceof ApiError && err.status === 403 && err.code === "mfa_required"
  );
}

/** A six-digit authenticator code, whatever spaces were typed with it. */
export function cleanCode(raw: string): string {
  return raw.replace(/\D/g, "").slice(0, 6);
}

/** "JBSW Y3DP EHPK 3PXP": the secret in fours, for typing by hand. */
export function groupSecret(secret: string): string {
  return secret
    .replace(/\s+/g, "")
    .replace(/(.{4})(?=.)/g, "$1 ")
    .trim();
}

export const IDLE_MIN_MINUTES = 5;
export const IDLE_MAX_MINUTES = 1440;

export function idleTimeoutProblem(minutes: number): string | undefined {
  if (!Number.isInteger(minutes)) return "Enter a whole number of minutes.";
  if (minutes < IDLE_MIN_MINUTES || minutes > IDLE_MAX_MINUTES)
    return `Between ${IDLE_MIN_MINUTES} and ${IDLE_MAX_MINUTES} minutes.`;
  return undefined;
}

/** The break-glass session limit's bounds (0131, 30 to 120 minutes); the
 *  server refuses anything outside them. */
export const BREAKGLASS_MIN_MINUTES = 30;
export const BREAKGLASS_MAX_MINUTES = 120;

export function breakglassMaxMinutesProblem(
  minutes: number,
): string | undefined {
  if (!Number.isInteger(minutes)) return "Enter a whole number of minutes.";
  if (minutes < BREAKGLASS_MIN_MINUTES || minutes > BREAKGLASS_MAX_MINUTES)
    return `Between ${BREAKGLASS_MIN_MINUTES} and ${BREAKGLASS_MAX_MINUTES} minutes.`;
  return undefined;
}

/* --- IP allow-list -------------------------------------------------------- */

/** An address as a number and its width, or undefined when it is not one. */
function parseIp(text: string): { value: bigint; bits: 32 | 128 } | undefined {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(text)) {
    const parts = text.split(".").map(Number);
    if (parts.some((p) => p > 255)) return undefined;
    // Leading zeros are refused: Go's netip refuses them too.
    if (text.split(".").some((p) => p.length > 1 && p.startsWith("0")))
      return undefined;
    return {
      value: parts.reduce((acc, p) => (acc << 8n) | BigInt(p), 0n),
      bits: 32,
    };
  }
  if (!text.includes(":") || !/^[0-9a-fA-F:.]+$/.test(text)) return undefined;
  let head = text;
  let tail4: number[] = [];
  // An IPv4 tail (::ffff:10.0.0.1) is two groups.
  const v4 = /(\d{1,3}(?:\.\d{1,3}){3})$/.exec(text);
  if (v4) {
    const parsed = parseIp(v4[1]!);
    if (!parsed) return undefined;
    const n = Number(parsed.value);
    tail4 = [(n >>> 16) & 0xffff, n & 0xffff];
    head = text.slice(0, -v4[1]!.length);
    if (head.endsWith(":") && !head.endsWith("::")) head = head.slice(0, -1);
  }
  const halves = head.split("::");
  if (halves.length > 2) return undefined;
  const groups = (s: string) => (s === "" ? [] : s.split(":"));
  const left = groups(halves[0]!);
  const right = halves.length === 2 ? groups(halves[1]!) : [];
  const total = left.length + right.length + tail4.length;
  if (halves.length === 1 ? total !== 8 : total > 7) return undefined;
  const words = [...left, ...Array(8 - total).fill("0"), ...right];
  if (words.some((w) => !/^[0-9a-fA-F]{1,4}$/.test(w))) return undefined;
  const all = [...words.map((w) => parseInt(w, 16)), ...tail4];
  return {
    value: all.reduce((acc, w) => (acc << 16n) | BigInt(w), 0n),
    bits: 128,
  };
}

/** Why one allow-list entry is not a CIDR or a bare IP, or undefined. */
export function ipEntryProblem(entry: string): string | undefined {
  const text = entry.trim();
  const [addr, prefix, extra] = text.split("/");
  if (extra !== undefined || !addr) return `"${text}" is not an IP or CIDR.`;
  const ip = parseIp(addr);
  if (!ip) return `"${text}" is not an IP or CIDR.`;
  if (prefix !== undefined) {
    if (!/^\d{1,3}$/.test(prefix) || Number(prefix) > ip.bits)
      return `"${text}" has a prefix length outside 0-${ip.bits}.`;
  }
  return undefined;
}

/** The entries of a one-per-line (or comma separated) text, trimmed. */
export function parseAllowlist(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Whether `ip` falls inside one of `entries`. Unparseable entries never match. */
export function ipInAllowlist(ip: string, entries: string[]): boolean {
  // An IPv4-mapped IPv6 address is the IPv4 address for this purpose.
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  const addr = parseIp(mapped ? mapped[1]! : ip);
  if (!addr) return false;
  return entries.some((entry) => {
    const [base, prefix] = entry.trim().split("/");
    const net = base ? parseIp(base) : undefined;
    if (!net || net.bits !== addr.bits) return false;
    const len = prefix === undefined ? net.bits : Number(prefix);
    if (!Number.isInteger(len) || len < 0 || len > net.bits) return false;
    const shift = BigInt(net.bits - len);
    return addr.value >> shift === net.value >> shift;
  });
}

/* --- SAML group mapping --------------------------------------------------- */

export interface GroupRoleRow {
  group: string;
  role: string;
}

export function groupRoleRows(map: Record<string, string> | undefined) {
  return Object.entries(map ?? {}).map(([group, role]) => ({ group, role }));
}

/** Rows back to the map the server takes; blank groups dropped, last wins. */
export function groupRolesFromRows(
  rows: GroupRoleRow[],
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const r of rows) {
    const group = r.group.trim();
    if (group) out[group] = r.role;
  }
  return out;
}

export function domainList(text: string): string[] {
  return text
    .split(",")
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean);
}

/** One sentence on whether a recovery code is waiting to be used. */
export function recoveryCodeSummary(
  status: RecoveryCodeStatus | undefined,
): string {
  if (!status) return "";
  if (!status.set) return "There is no unused recovery code.";
  return status.created_at
    ? `A recovery code was created ${relativeTime(status.created_at)}.`
    : "A recovery code is set.";
}
