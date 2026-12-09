/**
 * The platform operator's client: the same /api/v1/platform/* API the shared
 * platform token reaches, driven by the operator's own session cookie. Nothing
 * here is a second API -- every call is one a script could make with the token.
 */

import { ApiError, request } from "./api";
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
    request<{ trial_ends_at: string }>(`${P}/tenants/${encodeURIComponent(slug)}/trial`, {
      method: "POST",
      ...json({ days, reason }),
    }),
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
  audit: () =>
    request<{ entries: PlatformAuditEntry[] | null }>(`${P}/audit`).then(
      (r) => r.entries ?? [],
    ),
};
