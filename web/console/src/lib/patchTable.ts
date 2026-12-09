import type { PatchNeeded } from "./api";
import type { PatchUpdate } from "./patchLive";

/**
 * The Needed table's sorting, Vendor filter, device names and bulk-action
 * eligibility (patches.html), from what the page already loads.
 */

export type PatchSortKey = "package" | "severity" | "released" | "priority";
export type PatchSortDir = "asc" | "desc";

const SEVERITY_RANK: Record<string, number> = {
  critical: 4,
  important: 3,
  high: 3,
  moderate: 2,
  medium: 2,
  low: 1,
};

/** Known exploited first, then by severity. */
function severityWeight(r: PatchUpdate): number {
  return (r.kev.length > 0 ? 10 : 0) + (SEVERITY_RANK[r.severity] ?? 0);
}

export function sortUpdates(
  rows: PatchUpdate[],
  key: PatchSortKey | undefined,
  dir: PatchSortDir,
): PatchUpdate[] {
  if (!key) return rows;
  const sign = dir === "asc" ? 1 : -1;
  const value = (r: PatchUpdate): number | string => {
    switch (key) {
      case "package":
        return r.title.toLowerCase();
      case "severity":
        return severityWeight(r);
      case "released":
        return r.release_date ? Date.parse(r.release_date) : 0;
      case "priority":
        return r.priority ?? 0;
    }
  };
  return [...rows].sort((a, b) => {
    const va = value(a);
    const vb = value(b);
    const c =
      typeof va === "string" && typeof vb === "string"
        ? va.localeCompare(vb)
        : (va as number) - (vb as number);
    return c !== 0 ? sign * c : a.title.localeCompare(b.title);
  });
}

/** The vendors in the loaded rows, with how many patches each. */
export function vendorCounts(rows: PatchUpdate[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const r of rows) if (r.vendor) out[r.vendor] = (out[r.vendor] ?? 0) + 1;
  return Object.fromEntries(
    Object.entries(out).sort(([a], [b]) => a.localeCompare(b)),
  );
}

/** Which live devices miss each approved package, by name, from GET /patch/needed. */
export function devicesByPackage(
  needed: PatchNeeded | undefined,
): Map<string, { id: string; hostname: string }[]> {
  const out = new Map<string, { id: string; hostname: string }[]>();
  for (const e of needed?.needed ?? []) {
    for (const p of e.packages) {
      const list = out.get(p.package_id) ?? [];
      list.push({ id: e.endpoint_id, hostname: e.hostname || e.endpoint_id });
      out.set(p.package_id, list);
    }
  }
  return out;
}

/** "Missing OS and app updates across 14 devices, with known-exploited ones first." */
export function patchesDescription(total: number): string {
  return total > 0
    ? `Missing OS and app updates across ${total} device${total === 1 ? "" : "s"}, with known-exploited ones first.`
    : "Missing OS and app updates across the fleet, with known-exploited ones first.";
}
