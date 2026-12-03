import type { Device, PatchNeeded } from "./api";
import { isUninstalled } from "./deviceActions";

/**
 * The Devices table's sorting, facets, Patches column and Last seen words
 * (devices.html), worked out from what the page already loads.
 */

/** Checked in within a day: the window the Overview counts as reporting. */
export const ONLINE_WINDOW_MS = 24 * 60 * 60 * 1000;

export function isOnline(device: Device, now: number = Date.now()): boolean {
  if (!device.LastSeenAt) return false;
  return now - Date.parse(device.LastSeenAt) < ONLINE_WINDOW_MS;
}

export type StatusKey =
  "online" | "offline" | "not_seen" | "uninstalled" | "retired";

/** The Status column's state, in the order it decides it. */
export function statusKey(
  d: Device,
  quarantined: boolean,
  now: number = Date.now(),
): StatusKey {
  if (d.RetiredAt) return "retired";
  if (isUninstalled(d)) return "uninstalled";
  if (quarantined) return "not_seen";
  return isOnline(d, now) ? "online" : "offline";
}

export const STATUS_LABELS: Record<StatusKey, string> = {
  online: "Online",
  offline: "No heartbeat",
  not_seen: "Not seen in 60 d",
  uninstalled: "Uninstalled",
  retired: "Retired",
};

export type OsFamily = "windows" | "macos" | "linux" | "other";

export function osFamily(os: string): OsFamily {
  const o = os.toLowerCase();
  if (o.startsWith("win")) return "windows";
  if (o === "darwin" || o.startsWith("mac")) return "macos";
  if (o === "linux") return "linux";
  return "other";
}

export const OS_LABELS: Record<OsFamily, string> = {
  windows: "Windows",
  macos: "macOS",
  linux: "Linux",
  other: "Other",
};

/** The Group facet's value for a device with no group. */
export const NO_GROUP = "__none__";

/* --- Patches column ------------------------------------------------------- */

export type PatchCellKind =
  "loading" | "out" | "no-catalogue" | "unconfirmed" | "missing" | "up-to-date";

export interface PatchCell {
  kind: PatchCellKind;
  label: string;
  missing: number;
  /** One truthful sentence for the cell's tooltip. */
  hint: string;
}

/**
 * One device's Patches cell from GET /patch/needed: its missing approved
 * patches, "Unconfirmed" when it has never sent an inventory (the server
 * then lists every applicable patch as one it cannot confirm), "Up to date"
 * when it is not on the needed list, and the Patches page's "No catalogue
 * yet" before any patch is approved.
 */
export function patchCell(
  d: Device,
  needed: PatchNeeded | undefined,
): PatchCell {
  if (d.RetiredAt || isUninstalled(d))
    return {
      kind: "out",
      label: "—",
      missing: 0,
      hint: "Out of the fleet, so not in patch scope.",
    };
  if (!needed)
    return {
      kind: "loading",
      label: "—",
      missing: 0,
      hint: "Reading the needed list…",
    };
  if (needed.total_approved === 0)
    return {
      kind: "no-catalogue",
      label: "No catalogue yet",
      missing: 0,
      hint: "No patch is approved yet, so there is nothing to be missing; the Patches page says the same.",
    };
  const e = needed.needed.find((x) => x.endpoint_id === d.ID);
  if (!e)
    return {
      kind: "up-to-date",
      label: "Up to date",
      missing: 0,
      hint: "Not missing any approved patch, by its last software inventory.",
    };
  const n = e.packages.length;
  if (!e.inventory_at)
    return {
      kind: "unconfirmed",
      label: "Unconfirmed",
      missing: n,
      hint: `It has not reported a software inventory yet, so ${n} applicable approved patch${n === 1 ? "" : "es"} cannot be confirmed either way.`,
    };
  return {
    kind: "missing",
    label: `${n} missing`,
    missing: n,
    hint: `Missing ${n} approved patch${n === 1 ? "" : "es"}: ${e.packages
      .slice(0, 3)
      .map((p) => p.title)
      .join(", ")}${n > 3 ? ", …" : ""}.`,
  };
}

/** Sort weight: most missing first when descending. */
function patchRank(c: PatchCell): number {
  switch (c.kind) {
    case "missing":
      return 1000 + c.missing;
    case "unconfirmed":
      return 500 + c.missing;
    case "up-to-date":
      return 1;
    default:
      return 0;
  }
}

/* --- Sorting -------------------------------------------------------------- */

export type SortKey = "device" | "person" | "status" | "patches" | "last_seen";
export type SortDir = "asc" | "desc";

const STATUS_ORDER: Record<StatusKey, number> = {
  online: 4,
  offline: 3,
  not_seen: 2,
  uninstalled: 1,
  retired: 0,
};

export function sortDevices(
  rows: Device[],
  key: SortKey | undefined,
  dir: SortDir,
  ctx: {
    quarantined: Set<string>;
    needed?: PatchNeeded;
    now?: number;
    /** The Person column's value per device id (gaps-p7). */
    person?: Map<string, string>;
  },
): Device[] {
  if (!key) return rows;
  const now = ctx.now ?? Date.now();
  const value = (d: Device): number | string => {
    switch (key) {
      case "device":
        return d.Hostname.toLowerCase();
      case "person":
        // A device nobody is known to use sorts after every named one.
        return (ctx.person?.get(d.ID) ?? "\uffff").toLowerCase();
      case "status":
        return STATUS_ORDER[statusKey(d, ctx.quarantined.has(d.ID), now)];
      case "patches":
        return patchRank(patchCell(d, ctx.needed));
      case "last_seen":
        return d.LastSeenAt ? Date.parse(d.LastSeenAt) : 0;
    }
  };
  const sign = dir === "asc" ? 1 : -1;
  // A stable sort, hostname breaking ties so the order never jumps.
  return [...rows].sort((a, b) => {
    const va = value(a);
    const vb = value(b);
    const c =
      typeof va === "string" && typeof vb === "string"
        ? va.localeCompare(vb)
        : (va as number) - (vb as number);
    return c !== 0 ? sign * c : a.Hostname.localeCompare(b.Hostname);
  });
}

/* --- Last seen ------------------------------------------------------------ */

/** "just now", "2 min ago", "31 h ago", "63 d ago" (devices.html). */
export function lastSeenWords(
  iso: string | null | undefined,
  now: number = Date.now(),
): string {
  if (!iso) return "never";
  const then = Date.parse(iso);
  if (Number.isNaN(then)) return "unknown";
  const secs = Math.max(0, Math.round((now - then) / 1000));
  if (secs < 60) return "just now";
  const mins = Math.round(secs / 60);
  if (mins < 60) return `${mins} min ago`;
  const hours = Math.round(mins / 60);
  if (hours < 48) return `${hours} h ago`;
  return `${Math.round(hours / 24)} d ago`;
}

/* --- Paging --------------------------------------------------------------- */

export function pageCount(total: number, size: number): number {
  return Math.max(1, Math.ceil(total / size));
}

export function pageSlice<T>(rows: T[], page: number, size: number): T[] {
  const last = pageCount(rows.length, size) - 1;
  const p = Math.min(Math.max(0, page), last);
  return rows.slice(p * size, p * size + size);
}
