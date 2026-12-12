import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { Link, useLocation } from "react-router-dom";
import {
  Activity,
  BookOpen,
  Check,
  ChevronRight,
  ChevronsUpDown,
  CircleHelp,
  ExternalLink,
  Rocket,
  Fingerprint,
  LayoutDashboard,
  Package,
  LogOut,
  Megaphone,
  Plus,
  Settings as SettingsIcon,
  ShieldCheck,
  type LucideIcon,
} from "lucide-react";
import {
  api,
  type Home,
  type LicenseState,
  type OnboardingState,
  type SessionInfo,
  type WorkspaceRow,
} from "../lib/api";
import {
  groupsFor,
  itemState,
  sectionOf,
  showsGroup,
  type NavContext,
} from "../lib/nav";
import { workspaceSummary } from "../lib/workspace";
import { capitalize, filterByQuery, switcherMeta } from "../lib/workspaces";
import { regionLabel } from "../lib/billing";
import { p1Api, type Posture } from "../lib/api-p1";
import { postureCaption } from "../lib/postureView";
import { DOCS_URL } from "../lib/docs";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import "./shell-p1.css";
import { WorkspaceMark } from "../pages/Workspaces";
import { phoneTabsFor } from "../lib/responsive";
import {
  activeRowFor,
  isBellPage,
  isUnderSettings,
  SIDEBAR_LABELS,
  columnMode,
  isSheetBand,
  useShellBand,
} from "../lib/shellLayout";
import { useShellRail } from "../store/shellRail";
import { useAsync } from "../lib/useAsync";
import { unreadCount } from "../lib/status";
import { fleetFigures } from "../lib/home";
import { openCount } from "../lib/overview";
import { onNavCountsChanged } from "../lib/navCounts";
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { Badge } from "@/components/ui/badge";
import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { ReportAnalytics, UsbVertical, UserQuestion } from "./icons/navMarks";
import { ReleaseNotes } from "./ReleaseNotes";
import { brandColor, productName, useBranding } from "../lib/branding";
import type { Branding } from "../lib/platformGaps";
import { v2Enabled } from "../lib/v2flag";
import { fleetReleases, needsAttention } from "../lib/fleetReleases";

/** The shield, or the workspace's logo and colour when it set them (PRD 15). */
function BrandMark({ brand }: { brand?: Branding }) {
  const color = brandColor(brand);
  return (
    <span
      className="brand-mark"
      aria-hidden="true"
      style={color ? { background: color } : undefined}
    >
      {brand?.has_logo ? (
        <img src="/api/v1/branding/logo" alt="" width={20} height={20} />
      ) : (
        <ShieldCheck size={20} strokeWidth={2.25} />
      )}
    </span>
  );
}

/**
 * The sidebar: brand, the workspace card, the four nav groups, the live
 * counts, and the footer (Posture, What changed, Status, Settings).
 *
 * The person's profile row left the sidebar in S1 -- the avatar, and with it
 * sign-out, now sits in the top bar; on the phone and tablet the sign-out
 * action keeps its home in the Sheet's footer.
 *
 * The navigation is rendered three ways, decided by the viewport band
 * (lib/shellLayout.ts) rather than by CSS hiding copies of each other:
 *
 *   wide (>=1280)      the expanded 248px list, or the 72px icon rail when
 *                      the user collapsed it (the choice persists, and the
 *                      top bar's toggle flips it);
 *   laptop (1024–1279) the same navigation forced to the 72px rail -- the
 *                      user's pick is kept in storage and comes back at
 *                      >=1280;
 *   phone/tablet       no persistent column at all: the full expanded list
 *                      lives in an off-canvas Sheet opened by the top bar's
 *                      toggle. It closes on navigation and on Esc, with the
 *                      scrim. On a phone the bottom tab bar of the six
 *                      sections stays (PhoneTabs below).
 */
export function Sidebar({
  session,
  tenantName,
  onboarding,
  products,
  license,
  onSignOut,
}: {
  session: SessionInfo;
  tenantName?: string;
  /** The first-run checklist, from the Shell's one call. */
  onboarding?: OnboardingState;
  /** The tenant's per-product entitlement set (account.products), for the
   *  product/feature gate (lib/nav.ts's itemState). */
  products?: Record<string, Record<string, boolean>>;
  /** The deployment's licence, from the Shell's one call; feeds the
   *  workspace card's meta line. */
  license?: LicenseState | null;
  /** Sign out. Carried into the Sheet footer, where a phone's top bar has
   *  no room for the avatar menu. */
  onSignOut: () => void;
}) {
  const band = useShellBand();
  const { rail: userRail, sheetOpen, setSheetOpen } = useShellRail();
  const mode = columnMode(band, userRail);
  const ctx: NavContext = { onboarding, products };

  // The Sheet closes on navigation: its links are inside it, and a band
  // change (resizing across 1024) unmounts it anyway.
  const location = useLocation();
  useEffect(() => {
    setSheetOpen(false);
  }, [location.pathname, location.search, setSheetOpen]);

  if (band === "phone" || isSheetBand(band)) {
    return (
      <>
        {band === "phone" ? <PhoneTabs session={session} nav={ctx} /> : null}
        <NavSheet
          open={sheetOpen}
          onOpenChange={setSheetOpen}
          session={session}
          tenantName={tenantName}
          ctx={ctx}
          license={license}
          onSignOut={onSignOut}
        />
      </>
    );
  }
  return (
    <NavBody
      session={session}
      tenantName={tenantName}
      ctx={ctx}
      license={license}
      rail={mode === "rail"}
    />
  );
}

/** The sidebar's column body: expanded (248px) or the 72px rail. */
function NavBody({
  session,
  tenantName,
  ctx,
  license,
  rail,
}: {
  session: SessionInfo;
  tenantName?: string;
  ctx: NavContext;
  license?: LicenseState | null;
  rail: boolean;
}) {
  const current = useLocation().pathname;
  const counts = useNavCounts(session, ctx);
  const posture = usePosture();
  // The licence's edition and seats when there is one; an unlicensed
  // deployment (the multi-tenant service, none by design) gets no line,
  // as LicenseBanner says nothing there.
  const ws = workspaceSummary(session, license ?? null, tenantName);
  const brand = useBranding();

  return (
    <nav
      className={rail ? "sidebar rail" : "sidebar"}
      aria-label="Sections"
      data-band="persistent"
    >
      <div
        className="brand"
        title={rail ? `${productName(brand)} · ${ws.name}` : undefined}
      >
        <BrandMark brand={brand} />
        <span className="brand-text">
          <strong>{productName(brand)}</strong>
          <span>Data security</span>
        </span>
      </div>

      <WorkspaceSwitcher ws={ws} rail={rail} />

      <NavGroups
        session={session}
        ctx={ctx}
        current={current}
        counts={counts}
        rail={rail}
      />

      <div className="sidebar-footer">
        <PostureCard posture={posture} rail={rail} />
        <SettingsRow current={current} rail={rail} />
        <HelpRow rail={rail} isAdmin={isAdminRole(session.role)} />
      </div>
    </nav>
  );
}

/*
 * The four visual groups over the live nav data model (lib/nav.ts). The data
 * model is untouched -- sections, roles, entitlement gates, itemState and
 * showsGroup all behave exactly as before -- this only decides which live
 * section each entry is read from, in which order, and which get a live
 * count (FUNCTIONAL.md §Shell):
 *
 *   Investigate  the incidents section: its landing page (Cases ->
 *                "Incidents"), All events, Exception requests ("Requests").
 *                Counts: Incidents -> summary().incidents_open (danger),
 *                Requests -> api.approvals() pending, deciders only (warn).
 *   Protect      the protect section: Policies, Device control, Data types.
 *   Fleet        the devices section: Devices (the devices that need
 *                attention -- not checked in within the last day, or no
 *                live policy reaching them -- from the home counts the
 *                shell already reads, warn), Patches
 *                (patchNeeded().total_needed, warn, only with the Patcher
 *                entitlement the item itself is gated on), Remote sessions.
 *   Govern       the reports section: Compliance, Audit log.
 *
 * Every other live section item (Templates, Publish & rollout, Software,
 * Scripts, Data at rest, File integrity, Adaptive, Data flow, Report packs,
 * and the whole Settings section) stays reachable exactly where it always
 * was -- the section's SectionTabs strip across the top of its pages -- and
 * Settings keeps its own /settings listing page. The sidebar names only the
 * entries a person actually triages from here; nothing is lost.
 */
const GROUP_OF: Record<string, string> = {
  "/activity": "Investigate",
  "/incidents": "Investigate",
  "/events": "Investigate",
  "/requests": "Investigate",
  "/approval-inbox": "Investigate",
  "/policies": "Protect",
  // v2: only present in the nav model while the v2 flag is on (lib/nav.ts).
  "/releases": "Protect",
  "/device-control": "Protect",
  "/data-types": "Protect",
  "/devices": "Fleet",
  "/patches/needed": "Fleet",
  "/remote": "Fleet",
  "/compliance": "Govern",
  "/audit": "Govern",
};

const GROUP_LABELS = ["Investigate", "Protect", "Fleet", "Govern"] as const;

/** The row order inside each group, as the mockup lists them (Device
 *  control before Data types). */
const ROW_ORDER = Object.keys(GROUP_OF);

/** The mockup's icon for each row, where the nav model's icon differs
 *  (the model's icons stay for the section tabs and the palette). */
const ROW_ICONS: Record<string, LucideIcon> = {
  "/": LayoutDashboard,
  "/requests": UserQuestion,
  "/approval-inbox": UserQuestion,
  "/policies": ShieldCheck,
  "/device-control": UsbVertical,
  "/data-types": Fingerprint,
  "/patches/needed": Package,
  "/compliance": ReportAnalytics,
};

/** Which live section a group's items are read from (the rows'
 *  data-section, which the section colours key on). */
const SECTION_BY_GROUP: Record<(typeof GROUP_LABELS)[number], string> = {
  Investigate: "incidents",
  Protect: "protect",
  Fleet: "devices",
  Govern: "reports",
};

/** Which rows carry a live count, and the tone that count reads with. */
const COUNT_KEYS: Record<
  string,
  {
    key: "incidents" | "requests" | "devices" | "patches" | "releases";
    tone: "danger" | "warn" | "neutral";
  }
> = {
  "/incidents": { key: "incidents", tone: "danger" },
  "/requests": { key: "requests", tone: "warn" },
  "/approval-inbox": { key: "requests", tone: "warn" },
  "/releases": { key: "releases", tone: "warn" },
  "/devices": { key: "devices", tone: "warn" },
  "/patches/needed": { key: "patches", tone: "warn" },
};

/** What a row's count counts, in one sentence: the pill's tooltip, and the
 *  words a screen reader hears after the row's name. */
export function countHint(
  key: "incidents" | "requests" | "devices" | "patches" | "releases",
  n: number,
): string {
  const one = n === 1;
  switch (key) {
    case "incidents":
      return `${n} open ${one ? "incident" : "incidents"}: every incident not yet resolved.`;
    case "requests":
      return `${n} exception ${one ? "request is" : "requests are"} waiting for a decision.`;
    case "devices":
      return `${n} ${one ? "device needs" : "devices need"} attention: not checked in within the last day, or no live policy reaches ${one ? "it" : "them"}.`;
    case "patches":
      return `${n} ${one ? "endpoint is" : "endpoints are"} missing at least one approved patch.`;
    case "releases":
      return `${n} ${one ? "release needs" : "releases need"} a person: held by a check, or paused.`;
  }
}

/** The devices that need attention, from GET /home's counts: offline (not
 *  checked in within the last day, the long-unseen ones included) plus
 *  those checking in that no live policy reaches. Monitor mode, an OS that
 *  cannot block yet and the emergency stop are left out: each is a choice
 *  or a known limit, not something wrong with the device. */
export function devicesNeedingAttention(c: Home["counts"]): number {
  return Math.max(0, c.offline) + Math.max(0, c.no_policies);
}

interface GroupItem {
  to: string;
  label: string;
  icon: LucideIcon;
  /** The row shows greyed, not hidden, when the gate fails. */
  locked?: string;
  countKey?: "incidents" | "requests" | "devices" | "patches" | "releases";
  countTone?: "danger" | "warn" | "neutral";
}

/** Home ("/"), the row above the four groups, as the sidebar had before the
 *  redesign. Read from the live model so its role and gate rules hold. */
function homeItemFor(role: string, ctx: NavContext): GroupItem | undefined {
  const home = groupsFor(role)
    .filter((s) => showsGroup(s, ctx))
    .find((s) => s.id === "home");
  const it = home?.items.find((i) => i.to === "/");
  if (!it || itemState(it, ctx) === "hidden") return undefined;
  return {
    to: it.to,
    label: SIDEBAR_LABELS[it.to] ?? it.title ?? it.label,
    icon: ROW_ICONS[it.to] ?? it.icon,
  };
}

function navGroupsFor(role: string, ctx: NavContext): GroupItem[][] {
  const sections = groupsFor(role).filter((s) => showsGroup(s, ctx));
  const byKey = new Map<string, GroupItem>();
  for (const s of sections) {
    for (const it of s.items) {
      if (!GROUP_OF[it.to]) continue;
      const state = itemState(it, ctx);
      if (state === "hidden") continue;
      const count = COUNT_KEYS[it.to];
      byKey.set(it.to, {
        to: it.to,
        label: SIDEBAR_LABELS[it.to] ?? it.title ?? it.label,
        icon: ROW_ICONS[it.to] ?? it.icon,
        locked: state === "locked" ? it.locked : undefined,
        countKey: count?.key,
        countTone: count?.tone,
      });
    }
  }
  return GROUP_LABELS.map((label) => {
    const items: GroupItem[] = [];
    for (const [to, item] of byKey) {
      if (GROUP_OF[to] === label) items.push(item);
    }
    return items.sort(
      (a, b) => ROW_ORDER.indexOf(a.to) - ROW_ORDER.indexOf(b.to),
    );
  }).filter((g) => g.length > 0);
}

/**
 * The live counts, fetched in one effect from the endpoints the spec names:
 * summary (open incidents), home (live devices), the pending approvals queue
 * (deciders only -- an auditor is refused it, so never asked) and
 * patchNeeded (only when the Patcher entitlement is actually open).
 * Best effort: a fetch that fails just hides its count, and never errors the
 * sidebar or signs anyone out.
 */
function useNavCounts(
  session: SessionInfo,
  ctx: NavContext,
): Record<NonNullable<GroupItem["countKey"]>, number | undefined> {
  const [counts, setCounts] = useState<
    Record<NonNullable<GroupItem["countKey"]>, number | undefined>
  >({
    incidents: undefined,
    requests: undefined,
    devices: undefined,
    patches: undefined,
    releases: undefined,
  });
  const canDecide = session.role !== "auditor";
  // The Patches row is the one gated on the product, so the fetch joins the
  // same gate: without Patcher there is no patch control plane to ask.
  const patcher =
    ctx.products !== undefined && ctx.products.patcher?.core === true;

  // Fetched on mount, again on every page change, and at once whenever an
  // incident or an exception request changes (lib/navCounts.ts), so the
  // badges follow a decision or a triage without a reload.
  const location = useLocation();
  const [tick, setTick] = useState(0);
  useEffect(() => onNavCountsChanged(() => setTick((t) => t + 1)), []);

  const apply = useCallback(
    (
      patch: Partial<
        Record<NonNullable<GroupItem["countKey"]>, number | undefined>
      >,
    ) => setCounts((c) => ({ ...c, ...patch })),
    [],
  );

  // The counts a decision or a triage moves: on every page change and on
  // every announcement.
  useEffect(() => {
    let cancelled = false;
    const set = (patch: Parameters<typeof apply>[0]) => {
      if (!cancelled) apply(patch);
    };
    api
      .summary()
      // "Open" as Overview and the Incidents band count it: new plus
      // investigating (lib/overview openCount), not new alone.
      .then((s) => set({ incidents: openCount(s) }))
      .catch(() => {});
    if (canDecide) {
      api
        .approvals()
        .then((rows) =>
          set({ requests: rows.filter((r) => r.status === "pending").length }),
        )
        .catch(() => {});
    }
    return () => {
      cancelled = true;
    };
  }, [apply, canDecide, location.pathname, tick]);

  // v2: releases held or paused, for the Releases row. Not fetched with the
  // flag off.
  useEffect(() => {
    if (!v2Enabled()) return;
    let cancelled = false;
    fleetReleases({ limit: 100 })
      .then((r) => {
        if (!cancelled) apply({ releases: needsAttention(r.releases) });
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [apply, location.pathname, tick]);

  // The fleet counts, once per page.
  useEffect(() => {
    let cancelled = false;
    const set = (patch: Parameters<typeof apply>[0]) => {
      if (!cancelled) apply(patch);
    };
    api
      .home()
      .then((h) => set({ devices: devicesNeedingAttention(h.counts) }))
      .catch(() => {});
    if (patcher) {
      api
        .patchNeeded()
        .then((p) => set({ patches: p.total_needed }))
        .catch(() => {});
    }
    return () => {
      cancelled = true;
    };
    // products changes as the entitlement set loads; the gate is the dep.
  }, [apply, patcher, location.pathname]);

  return counts;
}

/** The footer's Posture mini card: protected ÷ the whole enrolled fleet
 *  from the home counts -- the Overview hero's own numerator and
 *  denominator (lib/home fleetFigures) -- or "no data yet" when nothing is
 *  enrolled. */
function usePosture(): PostureState {
  const [home, setHome] = useState<Home | undefined>();
  const [score, setScore] = useState<Posture | undefined>();
  const [scoreFailed, setScoreFailed] = useState(false);
  useEffect(() => {
    let cancelled = false;
    // G2: the posture score, the Overview gauge's own figure.
    p1Api
      .posture()
      .then((p) => {
        if (!cancelled) setScore(p);
      })
      .catch(() => {
        if (!cancelled) setScoreFailed(true);
      });
    return () => {
      cancelled = true;
    };
  }, []);
  useEffect(() => {
    // The fallback, only when the score cannot be read: protected of the
    // fleet, from the home counts.
    if (!scoreFailed) return;
    let cancelled = false;
    api
      .home()
      .then((h) => {
        if (!cancelled) setHome(h);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [scoreFailed]);
  if (score) return { score };
  if (!home) return undefined;
  // Live plus offline, uninstalled left out: a fleet whose devices have all
  // stopped reporting is "0 of 14 protected", not "no data yet".
  const { fleet, protected: protectedCount } = fleetFigures(home.counts);
  if (fleet === 0) return undefined;
  return {
    percent: Math.round((protectedCount / fleet) * 100),
    protectedCount,
    fleet,
  };
}

type PostureState =
  | { score: Posture }
  | { percent: number; protectedCount: number; fleet: number }
  | undefined;

const isAdminRole = (role: string) => role === "owner" || role === "admin";

/** The rail tooltip's look (GLOBAL-LOOK M2): 14 px / 600 on the mockup's
 *  navy, its shadow, 6 × 10 padding and no arrow. */
const RAIL_TIP =
  "rail-tip !rounded-lg !bg-[#0b1424] !px-2.5 !py-1.5 !text-sm !font-semibold !text-[#f2f6fc] shadow-[0_6px_20px_rgba(2,6,23,.25)] [&>span:last-child]:!hidden";

/**
 * Which ends of a scrolling box have more content past them: "top",
 * "bottom", "both" or undefined when everything fits. The nav list carries it
 * as data-fade, and the CSS fades that edge so a short window shows there is
 * more to scroll to (the collapsed rail has no visible scrollbar).
 */
export function scrollFadeOf(
  scrollTop: number,
  clientHeight: number,
  scrollHeight: number,
): "top" | "bottom" | "both" | undefined {
  const above = scrollTop > 1;
  const below = scrollTop + clientHeight < scrollHeight - 1;
  if (above && below) return "both";
  if (above) return "top";
  if (below) return "bottom";
  return undefined;
}

function useScrollFade<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [fade, setFade] = useState<ReturnType<typeof scrollFadeOf>>();
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () =>
      setFade(scrollFadeOf(el.scrollTop, el.clientHeight, el.scrollHeight));
    measure();
    el.addEventListener("scroll", measure, { passive: true });
    window.addEventListener("resize", measure);
    // The box itself changes height with the window and the footer.
    const ro =
      typeof ResizeObserver === "undefined"
        ? undefined
        : new ResizeObserver(measure);
    ro?.observe(el);
    return () => {
      el.removeEventListener("scroll", measure);
      window.removeEventListener("resize", measure);
      ro?.disconnect();
    };
  }, []);
  // The rows come and go as the role, gates and counts load: measure again
  // after every render (an unchanged value does not re-render).
  useEffect(() => {
    const el = ref.current;
    if (el)
      setFade(scrollFadeOf(el.scrollTop, el.clientHeight, el.scrollHeight));
  });
  return { ref, fade };
}

function NavGroups({
  session,
  ctx,
  current,
  counts,
  rail,
}: {
  session: SessionInfo;
  ctx: NavContext;
  current: string;
  counts: Record<NonNullable<GroupItem["countKey"]>, number | undefined>;
  rail: boolean;
}) {
  const groups = navGroupsFor(session.role, ctx);
  const home = homeItemFor(session.role, ctx);
  const active = activeRowFor(current, [
    ...(home ? [home] : []),
    ...groups.flat(),
  ]);
  const { ref, fade } = useScrollFade<HTMLDivElement>();
  return (
    <div className="nav-groups" ref={ref} data-fade={fade}>
      {home ? (
        <ul className="nav-group-items nav-home" aria-label="Home">
          <NavRow
            item={home}
            section="home"
            active={active === home.to}
            count={undefined}
            rail={rail}
          />
        </ul>
      ) : null}
      {groups.map((items, i) => {
        const label = GROUP_LABELS[i]!;
        const section = SECTION_BY_GROUP[label];
        return (
          <div key={label}>
            <div className="nav-group-label">{label}</div>
            <ul className="nav-group-items" aria-label={label}>
              {items.map((item) => (
                <NavRow
                  key={item.to}
                  item={item}
                  section={section}
                  active={active === item.to}
                  count={
                    item.countKey !== undefined
                      ? counts[item.countKey]
                      : undefined
                  }
                  rail={rail}
                />
              ))}
            </ul>
          </div>
        );
      })}
    </div>
  );
}

function NavRow({
  item,
  section,
  active,
  count,
  rail,
}: {
  item: GroupItem;
  section: string;
  active: boolean;
  count: number | undefined;
  rail: boolean;
}) {
  const label = rail ? undefined : item.label;
  const hint =
    count !== undefined && count > 0 && item.countKey
      ? countHint(item.countKey, count)
      : undefined;
  const countEl =
    count !== undefined && count > 0 ? (
      <>
        <span
          className="nav-count"
          data-tone={item.countTone ?? "neutral"}
          data-count={count}
          title={hint}
          aria-hidden={hint ? true : undefined}
        >
          {count}
        </span>
        {hint ? <span className="sr-only">{` · ${hint}`}</span> : null}
      </>
    ) : null;
  // The rail tooltip (DESIGN-SYSTEM §5): the label at 14 px / 600 and the
  // count as its red or amber pill, as the mockup draws it.
  const tooltipBody = (
    <span className="rail-tip-line">
      {item.label}
      {count !== undefined && count > 0 ? (
        <span
          className="rail-tip-count"
          data-tone={item.countTone ?? "neutral"}
        >
          {count}
        </span>
      ) : null}
      {item.locked ? ` · ${item.locked}` : ""}
    </span>
  );
  const row = item.locked ? (
    <span
      className={cn("nav-item", "nav-locked")}
      aria-disabled="true"
      data-section={section}
      title={rail ? item.label : item.locked}
    >
      <item.icon size={20} strokeWidth={2} aria-hidden="true" />
      {label ? <span className="nav-label">{label}</span> : null}
      {rail ? (
        // The rail hides the label and the plan note; this keeps the
        // row's name for a screen reader.
        <span className="sr-only">{`${item.label} · ${item.locked}`}</span>
      ) : null}
      {item.locked ? (
        <span className="nav-locked-note">{item.locked}</span>
      ) : null}
      {countEl}
    </span>
  ) : (
    <Link
      className={cn("nav-item", active && "active")}
      to={item.to}
      data-section={section}
      aria-current={active ? "page" : undefined}
      title={rail ? item.label : undefined}
      aria-label={
        rail ? (hint ? `${item.label} · ${hint}` : item.label) : undefined
      }
    >
      <item.icon size={20} strokeWidth={2} aria-hidden="true" />
      {label ? <span className="nav-label">{label}</span> : null}
      {countEl}
    </Link>
  );
  if (!rail) return <li>{row}</li>;
  // The rail: every item carries a dark tooltip, side right, naming the
  // entry and its count; the count pill renders as the 8px dot above the
  // icon through the rail CSS.
  return (
    <li>
      <Tooltip>
        <TooltipTrigger asChild>{row}</TooltipTrigger>
        <TooltipContent side="right" sideOffset={10} className={RAIL_TIP}>
          {tooltipBody}
        </TooltipContent>
      </Tooltip>
    </li>
  );
}

/** The workspace mark's two letters: the first letters of the first two
 *  words ("Acme India" → "AI"), or the first two letters of one word. */
export function initials(name: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean);
  if (words.length >= 2) return (words[0]![0]! + words[1]![0]!).toUpperCase();
  return (words[0] ?? "").slice(0, 2).toUpperCase();
}

/**
 * The workspace card: the tenant's name and licence line. One workspace, it
 * is a plain link to the page that lists it; more than one, it opens the
 * switcher menu. In the rail the card reduces to its 40px mark.
 */
function WorkspaceSwitcher({
  ws,
  rail,
}: {
  ws: ReturnType<typeof workspaceSummary>;
  rail: boolean;
}) {
  const [workspaces, setWorkspaces] = useState<WorkspaceRow[]>([]);
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [switching, setSwitching] = useState<string | null>(null);
  const [error, setError] = useState<string | undefined>();
  const root = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let cancelled = false;
    api
      .workspaces()
      .then((w) => {
        if (!cancelled) setWorkspaces(w.workspaces);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (root.current && !root.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const pick = async (w: WorkspaceRow) => {
    if (w.current) {
      setOpen(false);
      return;
    }
    setSwitching(w.slug);
    setError(undefined);
    try {
      await api.switchWorkspace(w.slug);
      // A switch is a new session; the one this page runs under has ended.
      window.location.assign(import.meta.env.BASE_URL);
    } catch (err) {
      setSwitching(null);
      setError(err instanceof Error ? err.message : "Could not switch");
    }
  };

  const rows = filterByQuery(workspaces, q);
  const many = workspaces.length > 1;
  // The card's second line, as the mockup draws it: the plan and the
  // region of this workspace ("Enterprise · India"), from the workspace
  // list; the licence line where there is no such row.
  const here =
    workspaces.find((w) => w.current) ??
    (workspaces.length === 1 ? workspaces[0] : undefined);
  const meta = here
    ? [capitalize(here.plan), here.region ? regionLabel(here.region).name : ""]
        .filter(Boolean)
        .join(" · ")
    : ws.meta;
  const currentMark = many
    ? (workspaces.find((w) => w.current) ?? workspaces[0])
    : undefined;

  const body = (
    <>
      {currentMark ? (
        <WorkspaceMark
          name={currentMark.name}
          slug={currentMark.slug}
          size="small"
        />
      ) : (
        <span className="ws-avatar" data-hue={1} aria-hidden="true">
          {initials(ws.name)}
        </span>
      )}
      {!rail ? (
        <>
          <span className="ws-switcher-text">
            <span className="ws-switcher-name">{ws.name}</span>
            {meta ? <span className="ws-switcher-meta">{meta}</span> : null}
          </span>
          {/* Up/down only where it opens a list to pick from; with one
              workspace the card is a link to Workspaces, so it points on. */}
          <span className="ws-switcher-chevron" aria-hidden="true">
            {many ? (
              <ChevronsUpDown size={14} strokeWidth={2.25} />
            ) : (
              <ChevronRight size={14} strokeWidth={2.25} />
            )}
          </span>
        </>
      ) : null}
    </>
  );

  // The title carries the seat count and, near the cap, the warning
  // (lib/workspace.ts), on hover and as the accessible name -- the rail
  // shows only the mark, so the name is all a screen reader gets there.
  const interactive: ReactNode = many ? (
    <button
      type="button"
      className="ws-switcher"
      data-tone={ws.tone}
      title={ws.title}
      aria-expanded={open}
      aria-haspopup="dialog"
      aria-label={`${ws.title}. Switch workspace`}
      onClick={() => setOpen((v) => !v)}
    >
      {body}
    </button>
  ) : (
    <Link
      className="ws-switcher"
      data-tone={ws.tone}
      title={ws.title}
      aria-label={ws.title}
      to="/workspaces"
    >
      {body}
    </Link>
  );

  return (
    <div className="workspace-switcher" ref={root}>
      {interactive}
      {open && many ? (
        // A dialog, not a menu: it holds a text field, and a menu's
        // arrow-key contract would fight the caret in it. Rows are plain
        // buttons and links, reached with Tab like any other.
        <div
          className="ws-menu ws-menu-sidebar"
          role="dialog"
          aria-label="Workspaces"
        >
          <label className="ws-menu-search">
            <input
              type="search"
              placeholder="Find a workspace"
              aria-label="Find a workspace"
              value={q}
              autoFocus
              onChange={(e) => setQ(e.target.value)}
            />
          </label>
          {error ? <div className="ws-menu-empty">{error}</div> : null}
          {rows.length === 0 ? (
            <div className="ws-menu-empty">No workspace matches.</div>
          ) : (
            rows.map((w) => (
              <button
                key={w.id}
                type="button"
                className="ws-menu-row"
                aria-current={w.current ? "true" : undefined}
                disabled={switching !== null}
                onClick={() => void pick(w)}
              >
                <WorkspaceMark name={w.name} slug={w.slug} size="small" />
                <span className="ws-menu-row-text">
                  <span className="ws-menu-row-name">{w.name}</span>
                  <span className="ws-menu-row-meta">{switcherMeta(w)}</span>
                </span>
                <span className="ws-menu-row-end">
                  {w.open_incidents > 0 ? (
                    <span
                      className="ws-menu-open"
                      title={`${w.open_incidents} open incidents`}
                    >
                      {w.open_incidents}
                    </span>
                  ) : null}
                  {w.current ? (
                    <Check size={14} strokeWidth={2.25} aria-label="Current" />
                  ) : null}
                </span>
              </button>
            ))
          )}
          <hr />
          <Link
            className="ws-menu-link"
            to="/signup"
            onClick={() => setOpen(false)}
          >
            <Plus size={14} strokeWidth={2.25} aria-hidden="true" /> Create a
            workspace
          </Link>
          <Link
            className="ws-menu-link"
            to="/workspaces"
            onClick={() => setOpen(false)}
          >
            Manage all workspaces
          </Link>
        </div>
      ) : null}
    </div>
  );
}

/**
 * Settings, at the foot of the sidebar as a full nav row (the mockup's
 * footer rows: 34 px, 20 px icon). It lights while a Settings page is open
 * -- no group row lights there, so it is still the only lit row.
 */
function SettingsRow({ current, rail }: { current: string; rail: boolean }) {
  const active =
    (sectionOf(current)?.id === "settings" && !isBellPage(current)) ||
    isUnderSettings(current);
  return (
    <ul className="nav-group-items">
      <NavRow
        item={{ to: "/settings", label: "Settings", icon: SettingsIcon }}
        section="settings"
        active={active}
        count={undefined}
        rail={rail}
      />
    </ul>
  );
}

/**
 * "Help & docs", the footer's last row as in the mockup: a menu with the
 * product documentation on the website (DOCS_URL), the first-run checklist
 * for owners and admins (the Skip tooltip on Get started promises it is
 * here), the release notes with this build's version, and the public status
 * page. The version and Status links lived in their own footer rows before;
 * they moved in here, so the rail fits a 900 px window.
 */
function HelpRow({ rail, isAdmin }: { rail: boolean; isAdmin: boolean }) {
  const releases = useAsync(() => api.releases(), []);
  const seen = useAsync(() => api.releasesSeen(), []);
  // The server's marker, overridden locally once "Mark all read" succeeds
  // so the dot goes out without a second round trip.
  const [lastSeen, setLastSeen] = useState<string | undefined>();
  useEffect(() => {
    if (seen.data) setLastSeen(seen.data.last_seen_release);
  }, [seen.data]);
  const [open, setOpen] = useState(false);
  const close = useCallback(() => setOpen(false), []);

  const entries = releases.data?.releases ?? [];
  const current = releases.data?.current ?? "";
  const unread = lastSeen === undefined ? 0 : unreadCount(entries, lastSeen);

  const markRead = async () => {
    if (!current) return;
    await api.markReleasesSeen(current);
    setLastSeen(current);
  };

  const trigger = (
    <button
      type="button"
      className={cn("nav-item", "sidebar-help", rail && "sidebar-rail-item")}
      data-section="settings"
      aria-label={rail ? "Help & docs" : undefined}
    >
      <CircleHelp size={20} strokeWidth={2} aria-hidden="true" />
      {!rail ? <span className="nav-label">Help &amp; docs</span> : null}
      {unread > 0 ? (
        <span
          className={rail ? "nav-count" : "sidebar-unread"}
          data-tone="neutral"
          data-unread="true"
          role="img"
          aria-label={`${unread} unread release notes`}
        />
      ) : null}
    </button>
  );

  return (
    <ul className="nav-group-items">
      <li>
        <DropdownMenu>
          {rail ? (
            <Tooltip>
              <TooltipTrigger asChild>
                <DropdownMenuTrigger asChild>{trigger}</DropdownMenuTrigger>
              </TooltipTrigger>
              <TooltipContent side="right" sideOffset={10} className={RAIL_TIP}>
                <span className="rail-tip-line">Help &amp; docs</span>
              </TooltipContent>
            </Tooltip>
          ) : (
            <DropdownMenuTrigger asChild>{trigger}</DropdownMenuTrigger>
          )}
          <DropdownMenuContent
            side={rail ? "right" : "top"}
            align="start"
            className="w-72 [&_a]:text-foreground [&_a]:no-underline [&_[role=menuitem]]:whitespace-nowrap"
          >
            <DropdownMenuItem asChild>
              <a href={DOCS_URL} target="_blank" rel="noopener noreferrer">
                <BookOpen aria-hidden="true" /> Documentation
                <ExternalLink
                  aria-hidden="true"
                  className="ml-auto !size-3.5 opacity-60"
                />
                <span className="sr-only">
                  {" "}
                  (opens the website in a new tab)
                </span>
              </a>
            </DropdownMenuItem>
            {isAdmin ? (
              <DropdownMenuItem asChild>
                <Link
                  to="/welcome"
                  title="The first-run checklist, even after you skipped it"
                >
                  <Rocket aria-hidden="true" /> Get started
                </Link>
              </DropdownMenuItem>
            ) : null}
            <DropdownMenuSeparator />
            <DropdownMenuItem
              onSelect={() => setOpen(true)}
              disabled={!releases.data}
              aria-label={
                unread > 0
                  ? `What changed, ${unread} unread`
                  : "What changed in this release"
              }
            >
              <Megaphone aria-hidden="true" /> What changed
              <Badge variant="neutral" className="ml-auto font-mono">
                {current || "—"}
              </Badge>
              {unread > 0 ? (
                <span className="avatar-menu-unread" aria-hidden="true">
                  {unread}
                </span>
              ) : null}
            </DropdownMenuItem>
            <DropdownMenuItem asChild>
              <Link
                to="/status"
                title="Platform status — public, no sign-in needed"
              >
                <Activity aria-hidden="true" /> Platform status
              </Link>
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
        {open && releases.data ? (
          <ReleaseNotes
            releases={entries}
            lastSeen={lastSeen ?? ""}
            onMarkRead={markRead}
            onClose={close}
          />
        ) : null}
      </li>
    </ul>
  );
}

/**
 * The Posture card (index.html's footer card): the posture score out of 100
 * in a 40 px ring, "Posture 72" and "+6 this week · 2 quick wins" (G2), the
 * formula as its title. Without the score it falls back to protected of the
 * enrolled fleet, as before.
 */
function PostureCard({
  posture,
  rail,
}: {
  posture: PostureState;
  rail: boolean;
}) {
  const r = 16;
  const c = 2 * Math.PI * r;
  const score = posture && "score" in posture ? posture.score : undefined;
  const fb = posture && !("score" in posture) ? posture : undefined;
  const percent = score
    ? score.max > 0
      ? (score.score / score.max) * 100
      : 0
    : fb
      ? fb.percent
      : 0;
  const filled = c * (Math.min(100, Math.max(0, percent)) / 100);
  const big = score ? `${score.score}` : fb ? `${fb.percent}` : "–";
  const line = score
    ? postureCaption(score)
    : fb
      ? `${fb.protectedCount} of ${fb.fleet} devices protected`
      : "no data yet";
  const head = score ? `Posture ${score.score}` : "Posture";
  const postureText = score
    ? `Posture score ${score.score} out of ${score.max}: ${line}. ${score.formula}`
    : fb
      ? `Posture: ${fb.protectedCount} of ${fb.fleet} devices protected`
      : "Posture: no data yet";
  return (
    <Link
      className="sidebar-posture"
      to="/"
      title={postureText}
      aria-label={rail ? postureText : undefined}
    >
      <span className="posture-ring" aria-hidden="true">
        <svg width="40" height="40" viewBox="0 0 40 40">
          <defs>
            <linearGradient id="sidebar-posture-gradient" x1="0" x2="1">
              <stop offset="0" stopColor="var(--hero-a)" />
              <stop offset="1" stopColor="var(--hero-b)" />
            </linearGradient>
          </defs>
          <circle className="posture-ring-bg" cx="20" cy="20" r={r} />
          <circle
            className="posture-ring-fg"
            cx="20"
            cy="20"
            r={r}
            strokeDasharray={c}
            strokeDashoffset={c - filled}
          />
        </svg>
        <b>{big}</b>
      </span>
      {!rail ? (
        <span className="posture-text">
          <b>{head}</b>
          <span>{line}</span>
        </span>
      ) : null}
    </Link>
  );
}

/**
 * The Sheet's content: the full expanded sidebar in an off-canvas panel,
 * with a close control and, at the foot, sign-out -- the phone's top bar has
 * no room for it, and the spec keeps sign-out reachable on phones through
 * the avatar menu as well.
 */
function NavSheet({
  open,
  onOpenChange,
  session,
  tenantName,
  ctx,
  license,
  onSignOut,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  session: SessionInfo;
  tenantName?: string;
  ctx: NavContext;
  license?: LicenseState | null;
  onSignOut: () => void;
}) {
  const current = useLocation().pathname;
  const counts = useNavCounts(session, ctx);
  const posture = usePosture();
  // The licence's edition and seats when there is one; an unlicensed
  // deployment (the multi-tenant service, none by design) gets no line,
  // as LicenseBanner says nothing there.
  const ws = workspaceSummary(session, license ?? null, tenantName);
  const brand = useBranding();

  const signOut = () => {
    onOpenChange(false);
    onSignOut();
  };

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        side="left"
        className="sidebar-sheet w-[284px] bg-sidebar shadow-[0_20px_60px_rgba(0,0,0,0.25)] sm:max-w-[284px]"
      >
        <SheetTitle className="sr-only">Navigation</SheetTitle>
        <nav className="sidebar sidebar-sheet-body" aria-label="Sections">
          <div className="brand">
            <BrandMark brand={brand} />
            <span className="brand-text">
              <strong>{productName(brand)}</strong>
              <span>Data security</span>
            </span>
          </div>
          <WorkspaceSwitcher ws={ws} rail={false} />
          <NavGroups
            session={session}
            ctx={ctx}
            current={current}
            counts={counts}
            rail={false}
          />
          <div className="sidebar-footer">
            <PostureCard posture={posture} rail={false} />
            <SettingsRow current={current} rail={false} />
            <HelpRow rail={false} isAdmin={isAdminRole(session.role)} />
            <button
              type="button"
              className={cn(
                "sidebar-sheet-signout",
                buttonVariants({ variant: "ghost", size: "sm" }),
              )}
              onClick={signOut}
            >
              <LogOut size={14} strokeWidth={2} aria-hidden="true" /> Sign out
            </button>
          </div>
        </nav>
      </SheetContent>
    </Sheet>
  );
}

/**
 * The phone's bottom tab bar: the six sections. The full navigation is the
 * Sheet on a phone; the tab bar is the quick hop across sections, and a
 * section's own SectionTabs strip across the page keeps every page two
 * clicks away.
 */
function PhoneTabs({
  session,
  nav,
}: {
  session: SessionInfo;
  nav: NavContext;
}) {
  const pathname = useLocation().pathname;
  // The bell's page lights no tab, as it lights no sidebar row.
  const current = isBellPage(pathname)
    ? undefined
    : isUnderSettings(pathname)
      ? "settings"
      : sectionOf(pathname)?.id;
  return (
    <nav className="phone-tabs" aria-label="Sections">
      {phoneTabsFor(session.role, nav).map((tab) => (
        <Link
          key={tab.id}
          className="phone-tab"
          to={tab.to}
          data-section={tab.id}
          aria-current={current === tab.id ? "page" : undefined}
        >
          <tab.icon size={20} strokeWidth={1.75} aria-hidden="true" />
          {tab.label}
        </Link>
      ))}
    </nav>
  );
}
