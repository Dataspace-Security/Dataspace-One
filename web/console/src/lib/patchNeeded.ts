import type { PatchNeeded, PatchNeededEndpoint } from "./api";
import type { PatchTone } from "./patch";

export const SEVERITIES = ["critical", "important", "moderate", "low"] as const;
export type Severity = (typeof SEVERITIES)[number];

const TONES: Record<string, PatchTone> = {
  critical: "critical",
  important: "serious",
  moderate: "warning",
  low: "info",
};

export function severityTone(severity: string): PatchTone {
  return TONES[severity.toLowerCase()] ?? "info";
}

export function severityLabel(severity: string): string {
  const s = severity.toLowerCase();
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** Gaps per severity: each missing patch on each endpoint counts once. */
export function severityCounts(
  endpoints: readonly PatchNeededEndpoint[],
): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const ep of endpoints) {
    for (const pkg of ep.packages) {
      const s = pkg.severity.toLowerCase();
      counts[s] = (counts[s] ?? 0) + 1;
    }
  }
  return counts;
}

/** Endpoints matching a search over hostname, OS, site and group, and, when a
 *  severity is chosen, missing at least one patch of it. */
export function filterEndpoints(
  endpoints: readonly PatchNeededEndpoint[],
  query: string,
  severity: string,
): PatchNeededEndpoint[] {
  const q = query.trim().toLowerCase();
  return endpoints.filter((ep) => {
    if (
      severity &&
      !ep.packages.some((p) => p.severity.toLowerCase() === severity)
    ) {
      return false;
    }
    if (!q) return true;
    return (
      ep.hostname.toLowerCase().includes(q) ||
      ep.os.toLowerCase().includes(q) ||
      ep.os_version.toLowerCase().includes(q) ||
      ep.site.toLowerCase().includes(q) ||
      ep.groups.some((g) => g.toLowerCase().includes(q))
    );
  });
}

/**
 * What to say when no endpoint has a gap. "The fleet is compliant" is only true
 * when something is approved and every endpoint has said what it has; with an
 * empty catalogue there is nothing to be compliant with, and with endpoints
 * that never reported an inventory nothing can be confirmed.
 */
export function noGapsMessage(data: PatchNeeded): string {
  if (data.total_approved === 0) {
    return "No packages are approved yet, so no patch is required of anyone. Approve packages from the catalog to start measuring the fleet against them.";
  }
  if (data.total_endpoints === 0) {
    return "No endpoint is enrolled for patching yet.";
  }
  if (data.inventory_unreported > 0) {
    return `No endpoint is known to be missing an approved patch, but ${data.inventory_unreported} of ${data.total_endpoints} ${data.inventory_unreported === 1 ? "has" : "have"} not reported an inventory yet.`;
  }
  return "No endpoint is missing an approved patch. The fleet is compliant.";
}

/** The heading line when there are gaps. */
export function gapSummary(data: PatchNeeded): string {
  const n = data.total_needed;
  const of = data.total_endpoints;
  const base = `${n} of ${of} ${of === 1 ? "endpoint is" : "endpoints are"} missing at least one approved patch.`;
  return data.inventory_unreported > 0
    ? `${base} ${data.inventory_unreported} ${data.inventory_unreported === 1 ? "has" : "have"} not reported an inventory, so ${data.inventory_unreported === 1 ? "its gaps are" : "their gaps are"} unconfirmed.`
    : base;
}
