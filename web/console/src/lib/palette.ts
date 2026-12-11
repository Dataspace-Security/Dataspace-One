import type { SearchResults } from "./api";
import { bandLabel, bandOf, toneOf } from "./format";
import {
  allItems,
  groupsFor,
  NOTIFICATION_SETTINGS,
  type NavItem,
} from "./nav";
import { SIDEBAR_LABELS } from "./shellLayout";
import { Building2, UserCircle, type LucideIcon } from "lucide-react";

/**
 * Two pages the palette lists but no section tab does: both stand alone
 * (the Settings tiles, the Topbar's bell and the workspace switcher open
 * them) and are open to every console role -- the Settings tiles exist for
 * every role, and both routes sit in the same Shell (docs/screens/
 * my-activity.md: the employee shell is My activity itself). Same pattern
 * as NOTIFICATION_SETTINGS: a local entry the palette adds on its own.
 * /welcome, /devices/add, /signup and /status stay URL-only: transient
 * flows nobody names in the palette.
 */
const EXTRA_PAGES: readonly {
  to: string;
  label: string;
  icon: LucideIcon;
}[] = [
  { to: "/my-activity", label: "My activity", icon: UserCircle },
  { to: "/workspaces", label: "Workspaces", icon: Building2 },
];

/**
 * The command palette's rules, as plain functions.
 *
 * What the palette shows for a query is decided here and rendered by
 * components/CommandPalette.tsx: which pages match, how server results turn
 * into rows, where Enter goes, how the arrow keys wrap, which scope Tab lands
 * on. None of it needs a DOM, so all of it is tested without one.
 */

export type PaletteGroupId =
  | "pages"
  | "devices"
  | "users"
  | "incidents"
  | "policies"
  | "datasets"
  | "actions";

/** A chip above the results. "all" is every group at once. */
export type Scope = "all" | PaletteGroupId;

export type Tone =
  | "good"
  | "warning"
  | "serious"
  | "critical"
  | "neutral"
  | "info"
  | "low"
  | "medium"
  | "high";

export type PaletteAction = "goto" | "theme" | "signout";

export interface PaletteItem {
  /** Unique within one render; the DOM id of the row derives from it. */
  key: string;
  group: PaletteGroupId;
  title: string;
  sub: string;
  badge?: { label: string; tone: Tone };
  /** Where Enter navigates. Exactly one of `to` and `action` is set. */
  to?: string;
  action?: PaletteAction;
}

export interface PaletteGroup {
  id: PaletteGroupId;
  label: string;
  items: PaletteItem[];
}

export const GROUP_LABELS: Record<PaletteGroupId, string> = {
  pages: "Pages",
  devices: "Devices",
  users: "Users",
  incidents: "Incidents",
  policies: "Policies",
  datasets: "Datasets",
  actions: "Actions",
};

/** Group order on screen. Pages first: they are instant, the rest arrive
 *  150 ms later and must not push a row the person is about to press
 *  Enter on. */
export const GROUP_ORDER: readonly PaletteGroupId[] = [
  "pages",
  "devices",
  "users",
  "incidents",
  "policies",
  "datasets",
  "actions",
];

export const SCOPES: readonly { id: Scope; label: string }[] = [
  { id: "all", label: "All" },
  { id: "pages", label: "Pages" },
  { id: "devices", label: "Devices" },
  { id: "users", label: "Users" },
  { id: "incidents", label: "Incidents" },
  { id: "policies", label: "Policies" },
  { id: "actions", label: "Actions" },
];

/** The server refuses longer queries; the client never sends one. */
export const MAX_QUERY = 200;

/** Trim, fold runs of whitespace, cap the length. Case is left alone so the
 *  echo in "Nothing matches “…”" reads back what was typed. */
export function normaliseQuery(raw: string): string {
  return raw.trim().replace(/\s+/g, " ").slice(0, MAX_QUERY);
}

/**
 * How well `label` answers `q`: 3 exact, 2 prefix, 1 somewhere inside, 0 no.
 * Word starts count as prefixes, so "log" finds "Audit log".
 */
export function matchScore(label: string, q: string): number {
  const needle = q.trim().toLowerCase();
  if (!needle) return 1;
  const hay = label.toLowerCase();
  if (hay === needle) return 3;
  if (hay.startsWith(needle)) return 2;
  const at = hay.indexOf(needle);
  if (at < 0) return 0;
  return hay[at - 1] === " " ? 2 : 1;
}

/** Keep the items that match, best first, ties in their given order. */
function rank<T>(items: readonly T[], q: string, label: (t: T) => string): T[] {
  return items
    .map((item, order) => ({ item, order, score: matchScore(label(item), q) }))
    .filter((r) => r.score > 0)
    .sort((a, b) => b.score - a.score || a.order - b.order)
    .map((r) => r.item);
}

/** Every page this role may see, in sidebar order, tabs included. A page
 *  that is also its own first tab (Data types and its Library) is listed
 *  once, under the page's name. The Settings page itself is listed too. */
export function pagesFor(role: string): NavItem[] {
  const seen = new Set<string>();
  const out: NavItem[] = [];
  for (const it of allItems(groupsFor(role))) {
    if (seen.has(it.to)) continue;
    seen.add(it.to);
    out.push(it);
    // The inbox and its preferences are two pages with distinct names.
    if (it.to === "/notifications" && !seen.has(NOTIFICATION_SETTINGS.to)) {
      seen.add(NOTIFICATION_SETTINGS.to);
      out.push({ ...it, ...NOTIFICATION_SETTINGS });
    }
  }
  const settings = groupsFor(role).find((s) => s.id === "settings");
  if (settings && !seen.has(settings.to)) {
    out.push({ to: settings.to, label: settings.label, icon: settings.icon });
  }
  // The two stand-alone pages (EXTRA_PAGES): open to every role the
  // palette serves, so they are listed for every one of them.
  for (const p of EXTRA_PAGES) {
    if (!seen.has(p.to)) out.push(p);
  }
  return out;
}

/**
 * The names a page answers to, the name people see first: the sidebar's
 * label (SIDEBAR_LABELS: "Overview", "Events", "Requests"), the page's own
 * title ("Incidents", "Exception requests"), its nav label and the names
 * the pages had before (Cases, All events) as synonyms.
 */
const PAGE_SYNONYMS: Readonly<Record<string, readonly string[]>> = {
  "/": ["Home"],
  "/incidents": ["Cases"],
  "/events": ["All events"],
  "/requests": [
    "Exception requests",
    "Exceptions",
    "Change approvals",
    "Patch approvals",
  ],
  "/approval-inbox": [
    "Exception requests",
    "Exceptions",
    "Change approvals",
    "Patch approvals",
    "Approvals",
    "My requests",
  ],
};

export function pageNames(
  p: Pick<NavItem, "to" | "label" | "title">,
): string[] {
  const names = [
    SIDEBAR_LABELS[p.to],
    p.title,
    p.label,
    ...(PAGE_SYNONYMS[p.to] ?? []),
  ].filter((n): n is string => !!n);
  return [...new Set(names)];
}

/** The best score over every name a page answers to. */
function pageScore(p: NavItem, q: string): number {
  return Math.max(...pageNames(p).map((n) => matchScore(n, q)));
}

/** The Pages group: console pages any of whose names match, as rows titled
 *  with the name the sidebar shows. */
export function pageItems(role: string, q: string): PaletteItem[] {
  return pagesFor(role)
    .map((item, order) => ({ item, order, score: pageScore(item, q) }))
    .filter((r) => r.score > 0)
    .sort((a, b) => b.score - a.score || a.order - b.order)
    .map(({ item: p }) => ({
      key: `page:${p.to}`,
      group: "pages",
      title: pageNames(p)[0]!,
      sub: p.to === "/" ? "Home" : p.to,
      to: p.to,
    }));
}

const ACTIONS: readonly {
  action: PaletteAction;
  title: string;
  sub: string;
}[] = [
  { action: "goto", title: "Go to…", sub: "Jump to a page by name" },
  { action: "theme", title: "Toggle theme", sub: "" },
  { action: "signout", title: "Sign out", sub: "End this session" },
];

/** The Actions group. `themeLabel` is what the theme toggle would say. */
export function actionItems(q: string, themeLabel: string): PaletteItem[] {
  return rank(ACTIONS, q, (a) => a.title).map((a) => ({
    key: `action:${a.action}`,
    group: "actions",
    title: a.title,
    sub: a.action === "theme" ? themeLabel : a.sub,
    action: a.action,
  }));
}

/** Where a server result opens. Pages take a filter or a selection in the
 *  URL so the row lands on the thing, not on the list it is in. */
export function deviceHref(hostname: string): string {
  return `/devices?q=${encodeURIComponent(hostname)}`;
}
export function incidentHref(id: string): string {
  return `/incidents?id=${encodeURIComponent(id)}`;
}

function deviceTone(status: string): Tone {
  if (status === "retired") return "neutral";
  if (status === "enforce") return "good";
  return "warning";
}

function cap(s: string): string {
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : s;
}

/** Server results as groups, in GROUP_ORDER, empty groups dropped. */
export function resultGroups(res: SearchResults): PaletteGroup[] {
  const groups: PaletteGroup[] = [
    {
      id: "devices",
      label: GROUP_LABELS.devices,
      items: res.devices.map((d) => ({
        key: `device:${d.id}`,
        group: "devices",
        title: d.hostname,
        sub: d.user ? d.user : "No one seen on it yet",
        badge: { label: cap(d.status), tone: deviceTone(d.status) },
        to: deviceHref(d.hostname),
      })),
    },
    {
      id: "users",
      label: GROUP_LABELS.users,
      items: res.users.map((u) => ({
        key: `user:${u.id}`,
        group: "users",
        title: u.email,
        sub: u.display_name ? `${u.display_name} · ${u.role}` : u.role,
        to: "/members",
      })),
    },
    {
      id: "incidents",
      label: GROUP_LABELS.incidents,
      items: res.incidents.map((i) => {
        const band = bandOf(i.risk_score);
        return {
          key: `incident:${i.id}`,
          group: "incidents",
          // INC-0006, as every other page names it; ids share their first
          // characters (UUIDv7), so a prefix told incidents apart badly.
          title: `${i.number ? `INC-${String(i.number).padStart(4, "0")}` : i.id.slice(0, 8)} · ${i.user || "unknown actor"}`,
          sub: `${i.summary} · ${cap(i.status)}`,
          badge: {
            label: `${bandLabel(band)} ${i.risk_score}`,
            tone: toneOf(band),
          },
          to: incidentHref(i.id),
        };
      }),
    },
    {
      id: "policies",
      label: GROUP_LABELS.policies,
      items: res.policies.map((p) => ({
        key: `policy:${p.id}`,
        group: "policies",
        title: p.name,
        sub: cap(p.severity),
        badge: p.enabled
          ? { label: "Enabled", tone: "good" }
          : { label: "Disabled", tone: "neutral" },
        to: "/policies",
      })),
    },
    {
      id: "datasets",
      label: GROUP_LABELS.datasets,
      items: res.datasets.map((d) => ({
        key: `dataset:${d.id}`,
        group: "datasets",
        title: d.name,
        sub: `${d.records.toLocaleString()} record${d.records === 1 ? "" : "s"}`,
        to: "/data-types/datasets",
      })),
    },
  ];
  return groups.filter((g) => g.items.length > 0);
}

/**
 * Everything the palette lists for one state: pages and actions computed
 * here, server results passed in (or null while there are none), narrowed
 * to the scope. An exact server hit is the whole answer and hides the rest.
 */
export function buildGroups(opts: {
  role: string;
  query: string;
  results: SearchResults | null;
  scope: Scope;
  themeLabel: string;
}): PaletteGroup[] {
  const q = normaliseQuery(opts.query);
  const remote = opts.results ? resultGroups(opts.results) : [];
  if (opts.results?.exact && remote.length > 0) return remote;

  const local: PaletteGroup[] = [
    { id: "pages", label: GROUP_LABELS.pages, items: pageItems(opts.role, q) },
    {
      id: "actions",
      label: GROUP_LABELS.actions,
      items: actionItems(q, opts.themeLabel),
    },
  ];
  const all = [...local, ...remote]
    .filter((g) => g.items.length > 0)
    .sort((a, b) => GROUP_ORDER.indexOf(a.id) - GROUP_ORDER.indexOf(b.id));
  return opts.scope === "all" ? all : all.filter((g) => g.id === opts.scope);
}

export function flatten(groups: readonly PaletteGroup[]): PaletteItem[] {
  return groups.flatMap((g) => g.items);
}

/** The next selected index after moving `delta` rows, wrapping at both ends.
 *  -1 when there is nothing to select. */
export function moveIndex(
  current: number,
  delta: number,
  length: number,
): number {
  if (length <= 0) return -1;
  const from =
    current < 0 || current >= length ? (delta > 0 ? -1 : 0) : current;
  return (((from + delta) % length) + length) % length;
}

/** The scope Tab (delta 1) or Shift+Tab (delta -1) lands on. */
export function nextScope(current: Scope, delta: 1 | -1): Scope {
  const at = SCOPES.findIndex((s) => s.id === current);
  const n = SCOPES.length;
  return SCOPES[((((at < 0 ? 0 : at) + delta) % n) + n) % n]!.id;
}

/** ⌘K on a Mac, Ctrl+K elsewhere. Both are accepted on either platform;
 *  this only decides which the hint shows. */
export function shortcutHint(platform: string): string {
  return /mac|iphone|ipad/i.test(platform) ? "⌘K" : "Ctrl K";
}

/** Whether a keydown is the open-the-palette chord. Alt is excluded so
 *  Ctrl+Alt+K (AltGr on some layouts) still types a character. */
export function isPaletteShortcut(e: {
  key: string;
  metaKey: boolean;
  ctrlKey: boolean;
  altKey: boolean;
}): boolean {
  return (
    (e.key === "k" || e.key === "K") && (e.metaKey || e.ctrlKey) && !e.altKey
  );
}

/**
 * A page's query string with the record link (`?id=`) taken out, other
 * parameters kept: what the address becomes when the record a palette result
 * opened is closed again.
 *
 * Left in, the link outlived the panel it opened: a reload reopened a record
 * the person had closed, and choosing the same result again changed nothing
 * in the address, so nothing opened.
 */
export function withoutRecordLink(search: string): string {
  const params = new URLSearchParams(search);
  params.delete("id");
  return params.toString();
}
