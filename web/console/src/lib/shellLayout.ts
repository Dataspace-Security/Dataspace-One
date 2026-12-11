import { useEffect, useState } from "react";
import { useMediaQuery } from "./useMediaQuery";
import { itemFor, pageTitle, sectionOf } from "./nav";

/**
 * The inset shell's responsive decisions (S1), in one place so the sidebar,
 * the top bar's toggle and the CSS cannot disagree about which column a
 * given viewport shows (RESPONSIVE.md §1).
 *
 *   band    range         persistent column            top-bar toggle
 *   phone   < 768        none (full-bleed panel)      opens the Sheet
 *   tablet  768 – 1023   none (6 px inset panel)      opens the Sheet
 *   laptop  1024 – 1279  the 72 px rail, FORCED       opens the Sheet
 *   wide    ≥ 1280       the user's choice             flips expanded/rail
 *
 * Below 1024 the navigation is an off-canvas Sheet with the full expanded
 * list; on a phone the bottom tab bar of the six sections stays. At
 * 1024–1279 the rail is forced on no matter what the user picked, but the
 * pick is kept in storage so it applies again at ≥1280.
 */

/** Strictly below this is a phone (full-bleed panel + bottom tabs + Sheet). */
export const PHONE_MAX = 768;
/** The Sheet band ends here; at 1024 the rail takes over (forced to 1279). */
export const SHEET_MAX = 1024;
/** Below this the rail is forced; at 1280 the user's choice applies. */
export const RAIL_MAX = 1280;

/** The 72 px icon rail's user preference, persisted by store/shellRail.ts. */
export const RAIL_STORAGE_KEY = "dlp-shell-rail";

export type ShellBand = "phone" | "tablet" | "laptop" | "wide";

/**
 * Which band the viewport is in. The queries mirror the CSS media blocks in
 * styles.css; without a window (a test) no query matches, which is "wide",
 * the same default the CSS falls back to.
 */
export function useShellBand(): ShellBand {
  const phone = useMediaQuery(`(max-width: ${PHONE_MAX - 0.02}px)`);
  const tablet = useMediaQuery(
    `(min-width: ${PHONE_MAX}px) and (max-width: ${SHEET_MAX - 0.02}px)`,
  );
  const laptop = useMediaQuery(
    `(min-width: ${SHEET_MAX}px) and (max-width: ${RAIL_MAX - 0.02}px)`,
  );
  if (phone) return "phone";
  if (tablet) return "tablet";
  if (laptop) return "laptop";
  return "wide";
}

/**
 * Which kind of persistent column the band shows: "expanded" (248 px,
 * labels), "rail" (72 px, icons), or null (no column -- the navigation is
 * the off-canvas Sheet in this band). laptop forces the rail; wide defers to
 * the user's stored pick; phone and tablet use the Sheet.
 */
export function columnMode(
  band: ShellBand,
  userRail: boolean,
): "expanded" | "rail" | null {
  if (band === "laptop") return "rail";
  if (band === "wide") return userRail ? "rail" : "expanded";
  return null;
}

/** A band whose navigation is the off-canvas Sheet (phone and tablet). */
export function isSheetBand(band: ShellBand): boolean {
  return band === "phone" || band === "tablet";
}

/** A band where the content panel is full-bleed (no inset, no radius). */
export function isFullBleed(band: ShellBand): boolean {
  return band === "phone";
}

/** The page's own name, as the top bar's last crumb: "Incidents", never the
 *  brand's " · DSS ONE" suffix. */
function pageTitleName(pathname: string): string {
  const t = pageTitle(pathname);
  const suffix = " · DSS ONE";
  return t.endsWith(suffix) ? t.slice(0, -suffix.length) : t;
}

/**
 * The top bar's crumb strip (RESPONSIVE.md §1, DESIGN-SYSTEM §7): the tenant
 * (when it is known), the section, and the page -- the last one bold. The
 * section is the middle crumb only when it adds information: on a section's
 * own landing page the page name stands alone, the way "Acme India ›
 * Overview" reads rather than "Acme India › Home › Overview".
 */
export function crumbsFor(
  pathname: string,
  tenantName?: string,
  /** A detail page's own name (a device's hostname, an incident's title),
   *  once it is known; it becomes the last crumb on a detail path. */
  detailName?: string,
): string[] {
  return crumbTrailFor(pathname, tenantName, detailName).map((c) => c.label);
}

/** One crumb: its label, and the page it opens when it is an ancestor. */
export interface Crumb {
  label: string;
  /** The ancestor's own page; undefined on the last crumb (the page you
   *  are on), which stays plain text. */
  to?: string;
}

/**
 * crumbsFor with each ancestor's route, so the top bar can make it a link:
 * the tenant opens Workspaces (the page that lists it, as the sidebar's
 * workspace card does), a section or a parent page opens that page. The
 * last crumb never carries a route.
 */
export function crumbTrailFor(
  pathname: string,
  tenantName?: string,
  detailName?: string,
): Crumb[] {
  const out = baseCrumbs(pathname, tenantName);
  const name = detailName?.trim();
  if (name && isDetailPath(pathname) && out.length > 0) {
    out[out.length - 1] = { label: name };
  }
  return out.map((c, i) =>
    i === out.length - 1 || c.to === pathname ? { label: c.label } : c,
  );
}

/** The last crumb of a record page until the record's name is known
 *  (loading, or not found): the kind of record, so the trail never reads
 *  "Remote sessions › Remote sessions". */
function detailPlaceholder(pathname: string, fallback: string): string {
  if (/^\/remote\//.test(pathname)) return "Session";
  return fallback;
}

/** The record pages whose last crumb names the record: one device
 *  (/devices/:id, not the static /devices/add), one incident and one
 *  remote session (its device). */
export function isDetailPath(pathname: string): boolean {
  const m = /^\/(devices|incidents|remote)\/([^/]+)\/?$/.exec(pathname);
  if (!m) return false;
  return !(m[1] === "devices" && m[2] === "add");
}

/**
 * The record's name on a detail page, read from the page's own heading
 * once the record has loaded: the page renders the hostname (Device 360)
 * or the incident's title as its h1 only when it has the record, so this
 * makes no request of its own and says nothing the page does not. Until
 * then -- loading, not found, or a different page -- it is undefined and
 * the crumb keeps its usual label.
 */
/** An element's text as a sighted reader sees it: words kept for screen
 *  readers only (.sr-only, "Remote session · " before a hostname) are left
 *  out, so they never reach a crumb. */
export function visibleText(el: Element): string {
  const copy = el.cloneNode(true) as Element;
  copy.querySelectorAll(".sr-only").forEach((n) => n.remove());
  return copy.textContent?.replace(/\s+/g, " ").trim() ?? "";
}

export function useDetailName(pathname: string): string | undefined {
  const [name, setName] = useState<string | undefined>();
  const detail = isDetailPath(pathname);
  useEffect(() => {
    setName(undefined);
    if (!detail || typeof document === "undefined") return;
    const root = document.getElementById("main") ?? document.body;
    const read = () => {
      const h1 = root.querySelector("h1");
      // A page may name its record for the crumb separately from its
      // heading (an incident's crumb is INC-1043, its heading a sentence).
      const text =
        h1?.getAttribute("data-crumb") ||
        (h1 ? visibleText(h1) : "") ||
        undefined;
      setName((prev) => (prev === text ? prev : text));
    };
    read();
    if (typeof MutationObserver === "undefined") return;
    const observer = new MutationObserver(read);
    observer.observe(root, {
      childList: true,
      subtree: true,
      characterData: true,
    });
    return () => observer.disconnect();
  }, [pathname, detail]);
  return detail ? name : undefined;
}

/**
 * A page that opens a record on its own address (the policy editor on
 * /policies) names it with a `data-crumb-child` attribute; this reads it,
 * the same way useDetailName reads a detail page's h1, so the top bar can
 * append it as the last crumb ("Acme India › Policies › Customer records").
 * Undefined while no such element is on the page.
 */
export function useChildCrumb(pathname: string): string | undefined {
  const [name, setName] = useState<string | undefined>();
  useEffect(() => {
    setName(undefined);
    if (typeof document === "undefined") return;
    const root = document.getElementById("main") ?? document.body;
    const read = () => {
      const el = root.querySelector("[data-crumb-child]");
      const text = el?.getAttribute("data-crumb-child")?.trim() || undefined;
      setName((prev) => (prev === text ? prev : text));
    };
    read();
    if (typeof MutationObserver === "undefined") return;
    const observer = new MutationObserver(read);
    observer.observe(root, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["data-crumb-child"],
    });
    return () => observer.disconnect();
  }, [pathname]);
  return name;
}

/** The trail with a child crumb appended: the page's own crumb becomes a
 *  link back to it -- the page itself, not the record's own address, so on
 *  /policies/:id "Policies" opens the list. */
export function withChildCrumb(
  trail: Crumb[],
  pathname: string,
  child: string | undefined,
): Crumb[] {
  if (!child || trail.length === 0) return trail;
  const page = /^\/[^/]+/.exec(pathname)?.[0] ?? pathname;
  const out = trail.map((c, i) =>
    i === trail.length - 1 ? { label: c.label, to: page } : c,
  );
  out.push({ label: child });
  return out;
}

/**
 * The sidebar's rows that read differently from their page's nav name (the
 * mockup's shorter labels): Home is "Overview", All events "Events" and
 * Exception requests "Requests". The sidebar and the crumbs share it.
 */
export const SIDEBAR_LABELS: Readonly<Record<string, string>> = {
  "/": "Overview",
  "/events": "Events",
  "/requests": "Requests",
  "/approval-inbox": "Requests",
};

/** The pages the sidebar lists (Sidebar.tsx's four groups), plus the bell's
 *  Notifications page: each stands alone after the tenant, as in the
 *  mockup ("Acme India › Events"), and is the parent crumb of the pages
 *  under it ("Acme India › Devices › Add devices"). */
export const STANDALONE_ROWS: readonly string[] = [
  "/incidents",
  "/events",
  "/requests",
  "/approval-inbox",
  "/policies",
  "/device-control",
  "/data-types",
  "/devices",
  "/patches/needed",
  "/remote",
  "/compliance",
  "/audit",
  "/notifications",
];

/**
 * The bell's Notifications page and the pages under it. The nav model files
 * them under Settings (Notification settings is reachable from there), but
 * the page stands alone -- the bell opens it and its crumb is
 * "Notifications" -- so no sidebar row lights for it.
 */
export function isBellPage(pathname: string): boolean {
  return (
    pathname === "/notifications" || pathname.startsWith("/notifications/")
  );
}

/**
 * Pages outside the nav model's sections that the mockup files under
 * Settings: the crumb reads "Acme India › Settings › Workspaces" and the
 * sidebar's Settings row lights for them (MOCK-AUDIT-E V-W1).
 */
const UNDER_SETTINGS: Readonly<Record<string, string>> = {
  "/workspaces": "Workspaces",
};

export function isUnderSettings(pathname: string): boolean {
  return pathname in UNDER_SETTINGS;
}

/** Pages under a listed page that the nav model does not name itself. */
const CHILD_TITLES: Readonly<Record<string, string>> = {
  "/notifications/settings": "Notification settings",
  "/patches/deployments": "Deployments",
  "/patches/catalogue": "Catalogue & intake",
  "/patches/automation": "Automation & rules",
  "/patches/reports": "Trend",
};

type Item = NonNullable<ReturnType<typeof itemFor>>;

/** The mockup's page names where the nav model's short label differs. */
const PAGE_TITLES: Readonly<Record<string, string>> = {
  "/software": "Software inventory",
  "/rollout": "Rollout",
};

function itemName(item: Item): string {
  return (
    SIDEBAR_LABELS[item.to] ?? PAGE_TITLES[item.to] ?? item.title ?? item.label
  );
}

/** Whether `pathname` is the item's own page (its address or one of its
 *  aliases), rather than a deeper page under it. */
function ownsPath(item: Item, pathname: string): boolean {
  return pathname === item.to || (item.also ?? []).includes(pathname);
}

/**
 * The tenant, then the page -- with its parent between them when the page
 * sits under another one. A page the sidebar lists stands alone; another
 * page of a section is shown under the section's landing page (Templates
 * under Policies, Data flow under Compliance, Members under Settings); a
 * page deeper under a listed one (Add devices, a device, Notification
 * settings) is shown under that page with its own most specific name, so
 * "/devices/add" reads "Devices › Add devices", never "Devices › Devices".
 */
function baseCrumbs(pathname: string, tenantName?: string): Crumb[] {
  const out: Crumb[] = [];
  if (tenantName) out.push({ label: tenantName, to: "/workspaces" });
  if (pathname === "/") {
    out.push({ label: "Overview" });
    return out;
  }
  const settingsChild = UNDER_SETTINGS[pathname];
  if (settingsChild) {
    out.push({ label: "Settings", to: "/settings" }, { label: settingsChild });
    return out;
  }
  const section = sectionOf(pathname);
  // Outside the sections, and the guided first run under Home: the page's
  // own name alone ("Get started", "My activity").
  if (!section || section.id === "home") {
    out.push({ label: pageTitleName(pathname) });
    return out;
  }
  const landing = section.items.find((i) => i.to === section.to);
  const parent: Crumb = {
    label: landing ? itemName(landing) : section.label,
    to: section.to,
  };
  if (pathname === section.to) {
    out.push({ label: parent.label });
    return out;
  }
  const item = itemFor(section.items, pathname);
  if (!item) {
    out.push(parent, { label: pageTitleName(pathname) });
    return out;
  }
  const standalone = STANDALONE_ROWS.includes(item.to);
  const own: Crumb = { label: itemName(item), to: item.to };
  const head = standalone ? [own] : [parent, own];
  const child = item.children ? itemFor(item.children, pathname) : undefined;
  if (child && child.to !== item.to) {
    // A tab page (Data types' "Your documents"): its page, then the tab.
    out.push(...head, { label: child.label });
  } else if (ownsPath(item, pathname)) {
    const named = CHILD_TITLES[pathname];
    if (named && named !== itemName(item)) out.push(...head, { label: named });
    else out.push(...head);
  } else {
    // Deeper under the item: the page's own name when one is known. A
    // record page keeps a slot that crumbsFor fills with the record's name
    // once it loads; a tab of the same page (Patches' "Deployments") adds
    // nothing.
    const exact = pageTitleName(pathname);
    const ownName =
      CHILD_TITLES[pathname] ??
      (exact !== pageTitleName(item.to) ? exact : undefined);
    if (ownName) out.push(...head, { label: ownName });
    else if (isDetailPath(pathname))
      out.push(...head, { label: detailPlaceholder(pathname, itemName(item)) });
    else out.push(...head);
  }
  return out;
}

/**
 * The one row that lights for `path`: the row for the page's own nav item
 * (most specific match, so a detail page under Devices lights Devices). A
 * page the sidebar does not list (Templates, Scripts, Data flow…) lights
 * its section's landing row instead, so the sidebar still says where you
 * are, as the section links did before the redesign. Never more than one.
 */
export function activeRowFor(
  path: string,
  rows: readonly { to: string }[],
): string | undefined {
  const section = sectionOf(path);
  if (!section) return undefined;
  const has = (to: string) => rows.some((r) => r.to === to);
  const own = itemFor(section.items, path);
  if (own && has(own.to)) return own.to;
  return has(section.to) ? section.to : undefined;
}
