/**
 * Editions (PRD 47): the DLP, Patch & Vulnerability and Unified SKUs, priced
 * per endpoint per month. The billing page reads GET /api/v1/billing/editions
 * (Unified only when the operator has turned it on for the workspace); the
 * platform pricing tab reads GET /api/v1/platform/editions (all of them).
 */

export interface Edition {
  sku: "dlp" | "patch_vulnerability" | "unified" | string;
  name: string;
  description: string;
  products: string[];
  cross_module_features: string[] | null;
  features: string[] | null;
  price_paise: number;
  sum_of_parts_paise: number;
}

export interface EditionsResponse {
  editions: Edition[];
  unified_available?: boolean;
  currency: string;
  unit: string;
}

const productNames: Record<string, string> = {
  dlp: "DLP",
  patcher: "Patch",
  vulnerability: "Vulnerability",
};

/** "DLP + Patch + Vulnerability" for an edition's products. */
export function editionProducts(e: Edition): string {
  return e.products.map((p) => productNames[p] ?? p).join(" + ");
}

/** The saving against buying the same features one by one, in whole
 *  percent, or 0 when there is none. */
export function editionSaving(e: Edition): number {
  if (e.sum_of_parts_paise <= 0 || e.price_paise >= e.sum_of_parts_paise)
    return 0;
  return Math.round((1 - e.price_paise / e.sum_of_parts_paise) * 100);
}

const crossModuleLabels: Record<string, string> = {
  unified_risk:
    "One risk score from sensitive data and exploitable vulnerabilities",
  sensitive_first_patching: "Patch first where the sensitive data is",
  exposure_aware_incidents:
    "Raise incident severity on devices with known-exploited vulnerabilities",
};

export function crossModuleLabel(f: string): string {
  return crossModuleLabels[f] ?? f.replace(/_/g, " ");
}
