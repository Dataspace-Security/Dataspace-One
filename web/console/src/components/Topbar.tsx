import { useCallback, useEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import {
  Bell,
  ChevronRight,
  History,
  LogOut,
  PanelLeftClose,
  PanelLeftOpen,
  Moon,
  ScrollText,
  Search,
  Sun,
  SunMoon,
} from "lucide-react";
import { useThemeStore } from "../store/theme";
import { cn } from "@/lib/utils";
import {
  api,
  type DeploymentEnvironment,
  type LicenseState,
  type SessionInfo,
} from "../lib/api";
import { onUnreadChanged } from "../lib/notifications";
import { shortcutHint } from "../lib/palette";
import {
  crumbTrailFor,
  useChildCrumb,
  useDetailName,
  useShellBand,
  withChildCrumb,
} from "../lib/shellLayout";
import { useShellRail } from "../store/shellRail";
import { useAsync } from "../lib/useAsync";
import { unreadCount } from "../lib/status";
import { useMediaQuery } from "../lib/useMediaQuery";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Button } from "@/components/ui/button";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { Avatar, ThemeToggle } from "./ui";
import { ReleaseNotes } from "./ReleaseNotes";

/** The bar's quiet icon buttons (bell, theme): 34 px, a light teal fill,
 *  a teal hairline and a teal icon, as the mockups draw them
 *  (DESIGN-SYSTEM §7); the toggle matches through .topbar-toggle. */
// 34 px squares; 40 px under 1024, where they are touch targets.
const ICON_BUTTON =
  "size-[34px] max-lg:size-10 rounded-md border border-(--iconbtn-border) bg-(--iconbtn) text-(--iconbtn-foreground) hover:bg-[color-mix(in_srgb,var(--primary)_16%,transparent)] hover:text-(--iconbtn-foreground)";

/** Below 1024 the search box becomes an icon button that opens ⌘K
 *  (RESPONSIVE §1: tablet and phone). */
export const SEARCH_ICON_QUERY = "(max-width: 1023.98px)";

/** Below 768 the theme toggle leaves the bar for the avatar menu
 *  (RESPONSIVE §1: the phone bar is menu, title, search, bell, avatar). */
export const THEME_IN_MENU_QUERY = "(max-width: 767.98px)";

/**
 * The strip above every page, sticky inside the content panel (S1).
 *
 * Far left: the sidebar toggle, then the crumb strip (tenant / section /
 * page, the last one the bold page title). After the spacer: the search
 * doorway, the environment pill, the bell, the theme toggle (light, dark
 * or matching the device) and the avatar.
 *
 * The search box is a doorway, not a field: clicking it or typing into it
 * opens the command palette with whatever was typed, and the palette takes
 * the focus from there. The box itself never holds text.
 *
 * The workspace chip left the bar in S1: the workspace is the sidebar's own
 * card now, and the bar keeps its space for the crumb strip and the
 * environment pill. Sign out moved into the avatar menu (with My activity
 * and the release notes), so a phone's bar, which has no room for a third
 * control, keeps sign-out reachable through the avatar.
 *
 * The environment chip names what the operator started the server as
 * (-environment: Production, Staging, Development, Local or Test), sent
 * with the licence. With no -environment there is no chip: the console
 * never works it out from the address. Beside it, the licence pill says
 * "Licensed" on a licensed deployment and, like LicenseBanner, nothing on
 * an unlicensed one: the multi-tenant service has no licence by design.
 */
export function Topbar({
  session,
  tenantName,
  license,
  onSignOut,
  onSearch,
}: {
  session: SessionInfo;
  tenantName?: string;
  /** The deployment's licence, from the Shell's one call; the pill's fact. */
  license?: LicenseState | null;
  onSignOut: () => void;
  /** Open the command palette, with this text already in it. */
  onSearch: (text: string) => void;
}) {
  const band = useShellBand();
  const { rail: userRail, sheetOpen, setSheetOpen, toggle } = useShellRail();
  const searchIcon = useMediaQuery(SEARCH_ICON_QUERY);
  const themeInMenu = useMediaQuery(THEME_IN_MENU_QUERY);
  const pathname = useLocation().pathname;

  // At ≥1280 the toggle flips the column between the expanded list and the
  // 72px rail. Below 1280 (and at 1024–1279, where the rail is forced) it
  // opens the off-canvas Sheet instead: the user's stored pick stays in
  // storage and applies again at ≥1280.
  const wide = band === "wide";
  const onToggle = wide ? toggle : () => setSheetOpen(true);
  const showOpenIcon = wide ? !userRail : sheetOpen;

  // On a device or incident page the last crumb is the record's own name
  // (hostname, incident title) once the page has it.
  const detailName = useDetailName(pathname);
  // A record opened on the page's own address (the policy editor) adds
  // itself as the last crumb.
  const childCrumb = useChildCrumb(pathname);
  const crumbs = withChildCrumb(
    crumbTrailFor(pathname, tenantName, detailName),
    pathname,
    childCrumb,
  );
  const env = environmentLabel(license?.environment);

  return (
    <div className="topbar">
      <button
        type="button"
        className="topbar-toggle"
        aria-label="Toggle sidebar"
        aria-pressed={!wide ? sheetOpen : userRail}
        onClick={onToggle}
        title="Toggle sidebar"
      >
        {showOpenIcon ? (
          <PanelLeftOpen size={16} strokeWidth={2} aria-hidden="true" />
        ) : (
          <PanelLeftClose size={16} strokeWidth={2} aria-hidden="true" />
        )}
      </button>
      <span className="topbar-divider" aria-hidden="true" />

      <nav className="topbar-crumbs" aria-label="Breadcrumb">
        {crumbs.map((crumb, i) => (
          <span key={i} style={{ display: "contents" }}>
            {i > 0 ? (
              <span className="topbar-crumb-sep" aria-hidden="true">
                <ChevronRight size={12} strokeWidth={2.25} />
              </span>
            ) : null}
            {crumb.to !== undefined ? (
              <Link
                className="topbar-crumb topbar-crumb-link"
                to={crumb.to}
                title={crumb.label}
              >
                {crumb.label}
              </Link>
            ) : (
              <span
                className="topbar-crumb"
                aria-current={i === crumbs.length - 1 ? "page" : undefined}
              >
                {crumb.label}
              </span>
            )}
          </span>
        ))}
      </nav>

      <span className="topbar-spacer" />

      {searchIcon ? (
        <Tooltip>
          <TooltipTrigger asChild>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              // Framed like the bell and the theme toggle beside it, a 40 px
              // touch target below 1024 (RA5).
              className={cn("topbar-search-icon", ICON_BUTTON)}
              aria-label="Search devices, users, incidents"
              onClick={() => onSearch("")}
            >
              <Search aria-hidden="true" />
            </Button>
          </TooltipTrigger>
          <TooltipContent>
            Search devices, users, incidents and pages.
          </TooltipContent>
        </Tooltip>
      ) : (
        <label className="topbar-search" title="Search, or press the shortcut">
          <Search size={14} strokeWidth={2} aria-hidden="true" />
          <input
            type="text"
            value=""
            placeholder="Search or jump to…"
            aria-label="Search devices, users, incidents"
            autoComplete="off"
            onChange={(e) => onSearch(e.target.value)}
            onClick={() => onSearch("")}
            onKeyDown={(e) => {
              if (e.key === "Enter") onSearch("");
            }}
          />
          <kbd className="kbd" aria-hidden="true">
            {shortcutHint(navigator.platform)}
          </kbd>
        </label>
      )}

      {env ? (
        <span
          className="env-pill"
          data-env={license?.environment}
          title={environmentHint(env)}
        >
          <span className="env-pill-dot" aria-hidden="true" />
          {env}
        </span>
      ) : null}
      {license?.licensed ? (
        <span
          className="env-pill"
          data-env="licensed"
          title="The deployment's licence state"
        >
          <span className="env-pill-dot" aria-hidden="true" />
          Licensed
        </span>
      ) : null}

      <NotificationBell />
      {themeInMenu ? null : <ThemeToggle className={ICON_BUTTON} />}
      <AvatarMenu
        session={session}
        onSignOut={onSignOut}
        licensed={!!license?.licensed}
        environment={license?.environment}
        themeItem={themeInMenu}
      />
    </div>
  );
}

/** The chip's words for each -environment value; undefined (no chip) for
 *  none, or for a value this console does not know. */
export function environmentLabel(
  env: DeploymentEnvironment | string | undefined,
): string | undefined {
  switch (env) {
    case "production":
      return "Production";
    case "staging":
      return "Staging";
    case "development":
      return "Development";
    case "local":
      return "Local";
    case "test":
      return "Test";
    default:
      return undefined;
  }
}

/** The chip's tooltip: where the name comes from, in one sentence. */
export function environmentHint(label: string): string {
  return `The operator who runs this server marked it as ${label} when starting it.`;
}

/**
 * The far-right avatar: the person's initials with the online dot, opening
 * the account menu. The free-standing "Sign out" button moved here in S1
 * (and into the Sheet's footer on the phone, where this bar has no room),
 * so every layout keeps sign-out one tap away.
 */
function AvatarMenu({
  session,
  onSignOut,
  licensed = false,
  environment,
  themeItem = false,
}: {
  session: SessionInfo;
  onSignOut: () => void;
  /** The environment chip's fact, shown here below 1024 like the licence. */
  environment?: DeploymentEnvironment;
  /** The theme switch as a menu item, where the bar has no room for it. */
  themeItem?: boolean;
  /** The environment pill's fact, shown here below 1024 where the bar
   *  has no room for the pill (S3). */
  licensed?: boolean;
}) {
  const role = session.role.charAt(0).toUpperCase() + session.role.slice(1);
  // The release notes' state and panel live here, outside the menu: the
  // menu's content unmounts as soon as an item is chosen, and the panel has
  // to outlive it.
  const notes = useReleaseNotes();

  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <button
            type="button"
            className="topbar-avatar"
            aria-label="Account menu"
            title="Account menu"
          >
            <Avatar
              email={session.email}
              className="size-[34px] max-lg:size-10 bg-tone-info-bg text-xs font-semibold text-tone-info-fg"
            />
            <span className="topbar-avatar-dot" aria-hidden="true" />
          </button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-60">
          <DropdownMenuLabel>
            <span className="avatar-menu-who">
              <b>{session.email}</b>
              <span>{role}</span>
            </span>
          </DropdownMenuLabel>
          {environmentLabel(environment) ? (
            <DropdownMenuLabel
              className="avatar-menu-env items-center gap-2 py-1 text-xs font-normal text-foreground-secondary"
              title={environmentHint(environmentLabel(environment)!)}
            >
              <span
                className="env-pill-dot"
                data-env={environment}
                aria-hidden="true"
              />
              {environmentLabel(environment)} environment
            </DropdownMenuLabel>
          ) : null}
          {licensed ? (
            <DropdownMenuLabel
              className="avatar-menu-env items-center gap-2 py-1 text-xs font-normal text-foreground-secondary"
              title="The deployment's licence state"
            >
              <span
                className="env-pill-dot"
                data-env="licensed"
                aria-hidden="true"
              />
              Licensed deployment
            </DropdownMenuLabel>
          ) : null}
          <DropdownMenuSeparator />
          <DropdownMenuItem asChild>
            <Link to="/my-activity" aria-label="My activity">
              <History aria-hidden="true" /> My activity
            </Link>
          </DropdownMenuItem>
          <ReleaseNotesItem notes={notes} />
          {themeItem ? <ThemeMenuItem /> : null}
          <DropdownMenuSeparator />
          <DropdownMenuItem
            variant="destructive"
            onSelect={() => onSignOut()}
            aria-label="Sign out"
          >
            <LogOut aria-hidden="true" /> Sign out
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      {notes.open && notes.data ? (
        <ReleaseNotes
          releases={notes.entries}
          lastSeen={notes.lastSeen ?? ""}
          onMarkRead={notes.markRead}
          onClose={notes.close}
        />
      ) : null}
    </>
  );
}

/** The release notes' data, the person's "marked read" marker and whether
 *  the panel is open -- the same server data the sidebar footer reads. */
function useReleaseNotes() {
  const releases = useAsync(() => api.releases(), []);
  const seen = useAsync(() => api.releasesSeen(), []);
  const [lastSeen, setLastSeen] = useState<string | undefined>();
  useEffect(() => {
    if (seen.data) setLastSeen(seen.data.last_seen_release);
  }, [seen.data]);
  const [open, setOpen] = useState(false);
  const close = useCallback(() => setOpen(false), []);

  const entries = releases.data?.releases ?? [];
  const unread = lastSeen === undefined ? 0 : unreadCount(entries, lastSeen);

  const markRead = async () => {
    const current = releases.data?.current;
    if (!current) return;
    await api.markReleasesSeen(current);
    setLastSeen(current);
  };
  return {
    data: releases.data,
    entries,
    lastSeen,
    unread,
    open,
    show: () => setOpen(true),
    close,
    markRead,
  };
}

/**
 * The release-notes trigger, kept reachable from the account menu as well as
 * the sidebar footer (which is off-screen on the phone, inside the Sheet):
 * the same panel, the same data. Choosing it only opens the panel; the
 * panel itself renders outside the menu (AvatarMenu).
 */
/** The theme switch inside the avatar menu (phone): the same cycle as the
 *  bar's toggle, system → light → dark; the menu stays open so the change
 *  can be seen. */
function ThemeMenuItem() {
  const theme = useThemeStore((s) => s.theme);
  const cycle = useThemeStore((s) => s.cycle);
  const label =
    theme === "light"
      ? "Light"
      : theme === "dark"
        ? "Dark"
        : "Matching your device";
  const Icon = theme === "light" ? Sun : theme === "dark" ? Moon : SunMoon;
  return (
    <DropdownMenuItem
      onSelect={(e) => {
        e.preventDefault();
        cycle();
      }}
      aria-label={`Theme: ${label}. Change theme`}
    >
      <Icon aria-hidden="true" /> Theme
      <span className="ml-auto text-xs text-muted-foreground">{label}</span>
    </DropdownMenuItem>
  );
}

function ReleaseNotesItem({
  notes,
}: {
  notes: ReturnType<typeof useReleaseNotes>;
}) {
  const { unread } = notes;
  return (
    <DropdownMenuItem
      onSelect={() => notes.show()}
      disabled={!notes.data}
      aria-label={
        unread > 0 ? `What changed, ${unread} unread` : "What changed"
      }
    >
      <ScrollText aria-hidden="true" /> What changed
      {unread > 0 ? (
        <span className="avatar-menu-unread" aria-hidden="true">
          {unread}
        </span>
      ) : null}
    </DropdownMenuItem>
  );
}

/**
 * The bell: how many notices are waiting, on every page, refreshed each
 * minute while the tab is visible. The count comes from the same endpoint
 * the Notifications page reads, so the two never disagree. Click lands on
 * the page rather than opening a dropdown: the page already lists the feed
 * and the controls that decide what reaches it.
 */
function NotificationBell() {
  const feed = useAsync(
    () => api.notifications({ unread: true, limit: 1 }),
    [],
    { refreshMs: 60_000 },
  );
  // Between polls, a page that just changed the count says so.
  const reloadFeed = feed.reload;
  useEffect(() => onUnreadChanged(reloadFeed), [reloadFeed]);
  const unread = feed.data?.unread ?? 0;
  const label = `Notifications, ${unread} unread`;
  return (
    <Button asChild variant="ghost" size="icon-sm" className={ICON_BUTTON}>
      <Link
        to="/notifications"
        className="topbar-bell"
        aria-label={label}
        title={label}
      >
        <Bell size={16} strokeWidth={2} aria-hidden="true" />
        {unread > 0 ? (
          <span className="topbar-bell-badge" aria-hidden="true">
            {unread > 99 ? "99+" : unread}
          </span>
        ) : null}
      </Link>
    </Button>
  );
}
