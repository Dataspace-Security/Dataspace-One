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
  const out = baseCrumbs(pathname, tenantName);
  const name = detailName?.trim();
  if (name && isDetailPath(pathname) && out.length > 0) {
    out[out.length - 1] = name;
  }
  return out;
}

/** The record pages whose last crumb names the record: one device
 *  (/devices/:id, not the static /devices/add) and one incident. */
export function isDetailPath(pathname: string): boolean {
  const m = /^\/(devices|incidents)\/([^/]+)\/?$/.exec(pathname);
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
export function useDetailName(pathname: string): string | undefined {
  const [name, setName] = useState<string | undefined>();
  const detail = isDetailPath(pathname);
  useEffect(() => {
    setName(undefined);
    if (!detail || typeof document === "undefined") return;
    const root = document.getElementById("main") ?? document.body;
    const read = () => {
      const h1 = root.querySelector("h1");
      const text = h1?.textContent?.trim() || undefined;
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

function baseCrumbs(pathname: string, tenantName?: string): string[] {
  const out: string[] = [];
  if (tenantName) out.push(tenantName);
  const section = sectionOf(pathname);
  if (!section) {
    out.push(pageTitleName(pathname));
    return out;
  }
  // Home: the section's label would be noise next to its one page.
  if (pathname === "/") {
    out.push("Overview");
    return out;
  }
  const item = itemFor(section.items, pathname);
  const child = item?.children ? itemFor(item.children, pathname) : undefined;
  if (child && child.to !== item?.to) {
    // A tab page (Data types' "Your documents"): tenant / section / page.
    out.push(section.label, child.label);
  } else if (pathname !== section.to) {
    // A page that is not the section's landing: tenant / section / page.
    out.push(section.label, item ? item.title ?? item.label : pageTitleName(pathname));
  } else {
    // The section's own landing page: its page name stands alone.
    out.push(item ? item.title ?? item.label : pageTitleName(pathname));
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
