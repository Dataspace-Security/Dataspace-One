/**
 * Pure helpers for the Developers page's API-key column: what each scope is
 * for, how a key is shown without its secret, and when an expiry deserves
 * attention. No DOM, so the tests run in node.
 */

/** The secret's fixed prefix. Mirrors pki.ServiceAccountTokenPrefix. */
export const API_KEY_PREFIX = "dsdlp_sat_";

/**
 * The scope vocabulary in the order the server lists it, each with the
 * one-line note the create form shows beside it. The notes name what the
 * scope does *not* include where that is the surprising part.
 */
export const API_KEY_SCOPES: readonly { name: string; note: string }[] = [
  { name: "events:read", note: "pull events, no contents" },
  { name: "incidents:read", note: "" },
  { name: "incidents:write", note: "resolve, assign, note" },
  { name: "devices:read", note: "" },
  { name: "policies:read", note: "" },
  { name: "policies:write", note: "admins only" },
  {
    name: "scim",
    note: "user provisioning from Okta or Entra ID; admins only",
  },
  {
    name: "patch:intake",
    note: "upload signed patch bundles from an acquisition host; admins only",
  },
  {
    name: "siem:inbound",
    note: "a SIEM or SOAR posting back to its own address; admins only",
  },
];

/** The two scopes a fresh create form starts with. */
export const DEFAULT_SCOPES: readonly string[] = [
  "events:read",
  "incidents:read",
];

/** Expiry choices, in days. 0 is "never" and the server allows it to owners only. */
export const EXPIRY_OPTIONS: readonly { days: number; label: string }[] = [
  { days: 90, label: "90 days" },
  { days: 365, label: "1 year" },
  { days: 0, label: "Never (owners only)" },
];

export function scopeNote(scope: string): string {
  return API_KEY_SCOPES.find((s) => s.name === scope)?.note ?? "";
}

/** Adds or removes one scope, keeping vocabulary order. */
export function toggleScope(
  scopes: readonly string[],
  scope: string,
): string[] {
  const next = scopes.includes(scope)
    ? scopes.filter((s) => s !== scope)
    : [...scopes, scope];
  const order = API_KEY_SCOPES.map((s) => s.name);
  return next.slice().sort((a, b) => order.indexOf(a) - order.indexOf(b));
}

/**
 * The scopes cell. A key minted before scopes existed has none, and that
 * means everything its role allows -- said so, rather than shown blank.
 */
export function scopesLabel(scopes: readonly string[], role?: string): string {
  if (scopes.length === 0) return role ? `all (${role} role)` : "all";
  return scopes.join(" ");
}

/**
 * The key column: the fixed prefix plus the stored eight characters, with an
 * ellipsis standing for the rest. A key from before the prefix column
 * existed shows only the fixed part -- nothing is invented for it.
 */
export function keyPrefixDisplay(prefix: string): string {
  return `${API_KEY_PREFIX}${prefix}…`;
}

export type ExpiryTone = "good" | "warning" | "critical" | "neutral";

export interface ExpiryState {
  tone: ExpiryTone;
  label: string;
}

const DAY_MS = 24 * 60 * 60 * 1000;

/** Days until `expires_at` is before now plus 30 days. */
export const EXPIRY_WARN_DAYS = 30;

/**
 * How the Expires cell reads. Revoked wins over everything. "Never" is amber
 * for the same reason an expiry inside 30 days is: both deserve a look --
 * one because it is about to stop a script, the other because it never
 * will. A past date is the one critical case: the key is already dead and
 * the row says so.
 */
export function expiryState(
  key: { expires_at: string | null; revoked_at: string | null },
  now: Date = new Date(),
): ExpiryState {
  if (key.revoked_at) return { tone: "neutral", label: "Revoked" };
  if (!key.expires_at) return { tone: "warning", label: "Never" };
  const at = new Date(key.expires_at);
  if (Number.isNaN(at.getTime())) return { tone: "neutral", label: "Unknown" };
  const label = at.toISOString().slice(0, 10);
  if (at.getTime() <= now.getTime())
    return { tone: "critical", label: "Expired" };
  if (at.getTime() - now.getTime() < EXPIRY_WARN_DAYS * DAY_MS) {
    return { tone: "warning", label };
  }
  return { tone: "good", label };
}

/** Whether the form can submit: a name, at least one scope. */
export function canCreate(name: string, scopes: readonly string[]): boolean {
  return name.trim().length > 0 && scopes.length > 0;
}

/**
 * The SCIM base URL an identity provider is given (Okta: "SCIM connector
 * base URL"; Entra ID: "Tenant URL"). The console and the API share an
 * origin, so it is this page's origin.
 */
export function scimBaseUrl(origin: string): string {
  return `${origin.replace(/\/+$/, "")}/scim/v2`;
}

/**
 * The Members page's "Directory sync" line: the usable keys scoped "scim",
 * by name. Empty means no identity provider can create or suspend accounts,
 * and the page says removals there are the only removals.
 */
export function directorySync(
  keys: readonly { name: string; scopes: string[]; usable: boolean }[],
): string[] {
  return keys
    .filter((k) => k.usable && k.scopes.includes("scim"))
    .map((k) => k.name);
}
