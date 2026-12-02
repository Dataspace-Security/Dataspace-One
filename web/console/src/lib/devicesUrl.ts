import type { OsFamily, SortDir, SortKey, StatusKey } from "./devicesTable";

/**
 * The Devices list's view -- search, facets, sort, page and page size -- as
 * it lives in the address, so a reload, Back from a device's page and a
 * shared link all open the same view (FUNCTIONAL: useSearchParams, the
 * Incidents and Events pattern).
 *
 * Defaults are left out, so the plain list stays /devices. The older links
 * keep working: ?q= is the search, and ?coverage=gaps (Home's "Needs you"
 * row, a coverage-gap notification) is the Protection facet's "Coverage
 * gap"; writing the view back replaces it with ?protection=gap so clearing
 * the facet does not bring it back.
 */

export type ProtectionFilter = "full" | "gap" | "attention";

export interface DevicesView {
  q: string;
  status: StatusKey[];
  os: OsFamily[];
  protection: ProtectionFilter[];
  /** Device group ids, or NO_GROUP for devices in none. */
  group: string[];
  sort?: { key: SortKey; dir: SortDir };
  /** Zero-based; the address carries it one-based. */
  page: number;
  pageSize: number;
}

const STATUSES: readonly StatusKey[] = [
  "online",
  "offline",
  "not_seen",
  "uninstalled",
  "retired",
];
const OSES: readonly OsFamily[] = ["windows", "macos", "linux", "other"];
const PROTECTIONS: readonly ProtectionFilter[] = ["full", "gap", "attention"];
const SORT_KEYS: readonly SortKey[] = [
  "device",
  "person",
  "status",
  "patches",
  "last_seen",
];
export const PAGE_SIZES: readonly number[] = [10, 25, 50, 100];
export const DEFAULT_PAGE_SIZE = 10;

function list<T extends string>(
  raw: string | null,
  allowed?: readonly T[],
): T[] {
  if (!raw) return [];
  const out: T[] = [];
  for (const part of raw.split(",")) {
    const v = part.trim() as T;
    if (!v || out.includes(v)) continue;
    if (allowed && !allowed.includes(v)) continue;
    out.push(v);
  }
  return out;
}

export function readDevicesUrl(params: URLSearchParams): DevicesView {
  const protection = params.has("protection")
    ? list(params.get("protection"), PROTECTIONS)
    : params.get("coverage") === "gaps"
      ? (["gap"] as ProtectionFilter[])
      : [];
  const key = params.get("sort") as SortKey | null;
  const dir: SortDir = params.get("dir") === "desc" ? "desc" : "asc";
  const page = Number.parseInt(params.get("page") ?? "", 10);
  const size = Number.parseInt(params.get("size") ?? "", 10);
  return {
    q: params.get("q") ?? "",
    status: list(params.get("status"), STATUSES),
    os: list(params.get("os"), OSES),
    protection,
    group: list(params.get("group")),
    sort: key && SORT_KEYS.includes(key) ? { key, dir } : undefined,
    page: Number.isFinite(page) && page > 1 ? page - 1 : 0,
    pageSize: PAGE_SIZES.includes(size) ? size : DEFAULT_PAGE_SIZE,
  };
}

/** The address for a view, keeping every other parameter. */
export function writeDevicesUrl(
  params: URLSearchParams,
  v: DevicesView,
): URLSearchParams {
  const next = new URLSearchParams(params);
  const set = (k: string, val: string) =>
    val ? next.set(k, val) : next.delete(k);
  set("q", v.q);
  set("status", v.status.join(","));
  set("os", v.os.join(","));
  set("protection", v.protection.join(","));
  next.delete("coverage");
  set("group", v.group.join(","));
  set("sort", v.sort?.key ?? "");
  set("dir", v.sort ? v.sort.dir : "");
  set("page", v.page > 0 ? String(v.page + 1) : "");
  set("size", v.pageSize === DEFAULT_PAGE_SIZE ? "" : String(v.pageSize));
  return next;
}
