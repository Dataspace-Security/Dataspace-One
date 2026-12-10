/**
 * The platform operator's client: the same /api/v1/platform/* API the shared
 * platform token reaches, driven by the operator's own session cookie. Nothing
 * here is a second API -- every call is one a script could make with the token.
 */

import { ApiError, request } from "./api";
import type { EditionsResponse } from "./editions";
import type {
  FeaturePrice,
  KillSwitch,
  PlatformAuditEntry,
  PlatformCost,
  PlatformPlan,
  PlatformTenant,
  PlatformTenantDetail,
  PricingBody,
} from "./platform";

const P = "/api/v1/platform";

/** Said when a workspace's owner has not granted support access (or the
 *  grant has expired or been revoked): the server refuses the entry with
 *  support_access_not_granted. */
export const SUPPORT_NOT_GRANTED =
  "This workspace hasn't granted support access.";

/** What the operator is told when entering a workspace fails. */
export function enterError(err: unknown): string {
  if (err instanceof ApiError && err.code === "support_access_not_granted") {
    return SUPPORT_NOT_GRANTED;
  }
  return err instanceof Error ? err.message : "Could not enter it";
}
const json = (body: unknown): RequestInit => ({ body: JSON.stringify(body) });

export interface PlatformProduct {
  product: string;
  defaults: string[] | null;
  paid: { feature: string; placeholder_paise: number }[] | null;
}

/** A flag in the code's catalogue (internal/server/flags). */
export interface FlagInfo {
  name: string;
  description: string;
  default: boolean;
  stage: "dark" | "rollout" | "on" | string;
}

/** An operator override: deployment-wide when tenant_slug is empty. */
export interface FlagOverride {
  flag: string;
  tenant_slug?: string;
  enabled: boolean;
  note: string;
  updated_by: string;
  updated_at: string;
}

export interface OperatorInfo {
  email: string;
  expires_at: string;
}

export interface Residency {
  id: string;
  slug: string;
  region: string;
  data_residency: string;
}

export const platformApi = {
  me: () => request<OperatorInfo>(`${P}/auth/me`),
  requestCode: (email: string) =>
    request<{ sent: boolean }>(`${P}/auth/request`, {
      method: "POST",
      ...json({ email }),
    }),
  verifyCode: (email: string, code: string) =>
    request<OperatorInfo>(`${P}/auth/verify`, {
      method: "POST",
      ...json({ email, code }),
    }),
  signOut: () => request<unknown>(`${P}/auth/logout`, { method: "POST" }),

  tenants: () =>
    request<{ tenants: PlatformTenant[]; plans: PlatformPlan[] }>(
      `${P}/tenants`,
    ),
  tenant: (slug: string) =>
    request<PlatformTenantDetail>(`${P}/tenants/${encodeURIComponent(slug)}`),
  createTenant: (slug: string, name: string) =>
    request<{ id: string; slug: string; name: string }>(`${P}/tenants`, {
      method: "POST",
      ...json({ slug, name }),
    }),
  setPlan: (
    slug: string,
    body: { plan: string; cycle: string; seat_limit: number; reason?: string },
  ) =>
    request<unknown>(`${P}/tenants/${encodeURIComponent(slug)}/plan`, {
      method: "PUT",
      ...json(body),
    }),
  setPricing: (slug: string, body: PricingBody) =>
    request<unknown>(`${P}/tenants/${encodeURIComponent(slug)}/pricing`, {
      method: "PUT",
      ...json(body),
    }),
  clearPricing: (slug: string) =>
    request<unknown>(`${P}/tenants/${encodeURIComponent(slug)}/pricing`, {
      method: "DELETE",
    }),
  enter: (slug: string, reason: string) =>
    request<{ tenant: string; expires_at: string }>(
      `${P}/tenants/${encodeURIComponent(slug)}/enter`,
      { method: "POST", ...json({ reason }) },
    ),

  grant: (tenant: string, product: string, feature: string) =>
    request<unknown>(`${P}/entitlements/grant`, {
      method: "POST",
      ...json({ tenant, product, feature }),
    }),
  revoke: (tenant: string, product: string, feature: string) =>
    request<unknown>(`${P}/entitlements/revoke`, {
      method: "POST",
      ...json({ tenant, product, feature }),
    }),
  setSeats: (tenant: string, product: string, seats: number) =>
    request<unknown>(`${P}/entitlements/seats`, {
      method: "PUT",
      ...json({ tenant, product, seats }),
    }),
  setResidency: (tenant: string, region: string) =>
    request<unknown>(`${P}/residency`, {
      method: "PUT",
      ...json({ tenant, region }),
    }),

  // The operator cookie is scoped to /api/v1/platform, so these are the
  // platform-path spellings of the /api/v1/account suspension operations.
  suspend: (slug: string, reason: string) =>
    request<unknown>(`${P}/tenants/${encodeURIComponent(slug)}/suspend`, {
      method: "POST",
      ...json({ reason }),
    }),
  /** More trial time for a workspace on a trial, ended or cancelled. */
  extendTrial: (slug: string, days: number, reason: string) =>
    request<{ trial_ends_at: string }>(
      `${P}/tenants/${encodeURIComponent(slug)}/trial`,
      {
        method: "POST",
        ...json({ days, reason }),
      },
    ),
  unsuspend: (slug: string) =>
    request<unknown>(`${P}/tenants/${encodeURIComponent(slug)}/unsuspend`, {
      method: "POST",
      ...json({}),
    }),

  catalogue: () =>
    request<{ features: FeaturePrice[]; source: string }>(`${P}/features`),
  setCataloguePrice: (product: string, feature: string, paise: number) =>
    request<unknown>(`${P}/features/${product}/${feature}`, {
      method: "PUT",
      ...json({ price_paise: paise, is_default: false }),
    }),
  killSwitches: () =>
    request<{ kill_switches: KillSwitch[] | null }>(`${P}/kill-switch`).then(
      (r) => r.kill_switches ?? [],
    ),
  setKillSwitch: (product: string, feature: string, reason: string) =>
    request<unknown>(`${P}/kill-switch`, {
      method: "POST",
      ...json({ product, feature, reason }),
    }),
  clearKillSwitch: (product: string, feature: string) =>
    request<unknown>(`${P}/kill-switch`, {
      method: "DELETE",
      ...json({ product, feature }),
    }),
  cost: () => request<PlatformCost>(`${P}/cost`),

  // Editions (PRD 47) and operator feature flags (PRD 23).
  editions: () =>
    request<EditionsResponse & { products: PlatformProduct[] }>(
      `${P}/editions`,
    ),
  flags: () =>
    request<{ catalogue: FlagInfo[]; overrides: FlagOverride[] | null }>(
      `${P}/flags`,
    ),
  setFlag: (flag: string, enabled: boolean, tenant: string, note: string) =>
    request<unknown>(`${P}/flags/${encodeURIComponent(flag)}`, {
      method: "PUT",
      ...json({ enabled, tenant, note }),
    }),
  clearFlag: (flag: string, tenant: string) =>
    request<unknown>(
      `${P}/flags/${encodeURIComponent(flag)}${tenant ? `?tenant=${encodeURIComponent(tenant)}` : ""}`,
      { method: "DELETE" },
    ),
  audit: () =>
    request<{ entries: PlatformAuditEntry[] | null }>(`${P}/audit`).then(
      (r) => r.entries ?? [],
    ),
};
