import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  Bell,
  Building2,
  Check,
  ChevronDown,
  Plus,
  Search,
} from "lucide-react";
import {
  api,
  type LicenseState,
  type SessionInfo,
  type WorkspaceRow,
} from "../lib/api";
import { onUnreadChanged } from "../lib/notifications";
import { shortcutHint } from "../lib/palette";
import { useAsync } from "../lib/useAsync";
import { useLayout, useMediaQuery } from "../lib/useMediaQuery";
import { workspaceSummary } from "../lib/workspace";
import { filterByQuery, switcherMeta } from "../lib/workspaces";
import { WorkspaceMark } from "../pages/Workspaces";
import { ThemeToggle } from "./ui";
import { Button } from "@/components/ui/button";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";

/** Below this the search box would shrink to "Sear…": it becomes an icon. */
export const SEARCH_ICON_QUERY = "(max-width: 639.98px)";

/**
 * The strip above every page: which workspace this is, the theme, sign out.
 *
 * The workspace chip is the one piece of fleet state that follows a person
 * everywhere. It carries the seat count so a licence near its cap is seen on
 * whatever page someone happens to be on, in amber, before the day the
 * fleet stops enrolling. Everything else about the workspace belongs on its
 * own page; the chip only says where you are.
 *
 * With more than one workspace the chip is also the way to another: it
 * opens a switcher listing every tenant the person's email belongs to.
 * With one it is a plain link to the page that would list it.
 *
 * The search box is a doorway, not a field: clicking it or typing into it
 * opens the command palette with whatever was typed, and the palette takes
 * the focus from there. The box itself never holds text.
 */
export function Topbar({
  session,
  tenantName,
  onSignOut,
  onSearch,
}: {
  session: SessionInfo;
  tenantName?: string;
  onSignOut: () => void;
  /** Open the command palette, with this text already in it. */
  onSearch: (text: string) => void;
}) {
  const [license, setLicense] = useState<LicenseState | null>(null);
  const [workspaces, setWorkspaces] = useState<WorkspaceRow[]>([]);
  // On a phone the sign-out button moves into the More sheet (Sidebar.tsx):
  // the chip, the theme toggle and a third control do not fit in 390px at a
  // tappable size, and signing out is the rarest of the three.
  const layout = useLayout();
  const searchIcon = useMediaQuery(SEARCH_ICON_QUERY);

  useEffect(() => {
    let cancelled = false;
    api
      .license()
      .then((s) => {
        if (!cancelled) setLicense(s);
      })
      // Silent on purpose: without it the chip still names the tenant.
      .catch(() => {});
    api
      .workspaces()
      .then((w) => {
        if (!cancelled) setWorkspaces(w.workspaces);
      })
      // Likewise: with no list the chip is a link, which is the right
      // fallback for one workspace and a harmless one for several.
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  const ws = workspaceSummary(session, license, tenantName);
  const current = workspaces.find((w) => w.current);

  return (
    <div className="topbar">
      {workspaces.length > 1 ? (
        <WorkspaceSwitcher
          label={ws.name}
          meta={ws.meta}
          tone={ws.tone}
          title={ws.title}
          current={current}
          workspaces={workspaces}
        />
      ) : (
        <Link
          className="workspace-chip"
          data-tone={ws.tone}
          title={ws.title}
          aria-label={ws.title}
          to="/workspaces"
        >
          <span className="workspace-chip-mark" aria-hidden="true">
            <Building2 size={13} strokeWidth={2.25} />
          </span>
          <span className="workspace-chip-name">{ws.name}</span>
          {ws.meta ? (
            <span className="workspace-chip-meta">{ws.meta}</span>
          ) : null}
        </Link>
      )}
      <span className="topbar-spacer" />
      {searchIcon ? (
        <Tooltip>
          <TooltipTrigger asChild>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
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
            placeholder="Search devices, users, incidents…"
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
      <NotificationBell />
      <ThemeToggle />
      {layout !== "phone" ? (
        <Button variant="outline" size="sm" onClick={onSignOut}>
          Sign out
        </Button>
      ) : null}
    </div>
  );
}

function WorkspaceSwitcher({
  label,
  meta,
  tone,
  title,
  current,
  workspaces,
}: {
  label: string;
  meta: string;
  tone: "neutral" | "warn";
  title: string;
  current: WorkspaceRow | undefined;
  workspaces: WorkspaceRow[];
}) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [switching, setSwitching] = useState<string | null>(null);
  const [error, setError] = useState<string | undefined>();
  const root = useRef<HTMLDivElement>(null);

  // Outside click and Escape both close; the button toggles.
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

  return (
    <div className="workspace-switcher" ref={root}>
      <button
        type="button"
        className="workspace-chip"
        data-tone={tone}
        title={title}
        aria-label={`${title}. Switch workspace`}
        aria-expanded={open}
        aria-haspopup="dialog"
        onClick={() => setOpen((v) => !v)}
      >
        {current ? (
          <WorkspaceMark name={current.name} slug={current.slug} size="chip" />
        ) : (
          <span className="workspace-chip-mark" aria-hidden="true">
            <Building2 size={13} strokeWidth={2.25} />
          </span>
        )}
        <span className="workspace-chip-name">{label}</span>
        {meta ? <span className="workspace-chip-meta">{meta}</span> : null}
        <ChevronDown size={12} strokeWidth={2.5} aria-hidden="true" />
      </button>

      {open ? (
        // A dialog, not a menu: it holds a text field, and a menu's
        // arrow-key contract would fight the caret in it. Rows are plain
        // buttons and links, reached with Tab like any other.
        <div className="ws-menu" role="dialog" aria-label="Workspaces">
          <label className="ws-menu-search">
            <Search size={14} strokeWidth={2} aria-hidden="true" />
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
    <Button asChild variant="outline" size="sm">
      <Link
        to="/notifications"
        className="topbar-bell"
        aria-label={label}
        title={label}
      >
      <Bell size={14} strokeWidth={2.25} aria-hidden="true" />
      {unread > 0 ? (
        <span className="topbar-bell-badge" aria-hidden="true">
          {unread > 99 ? "99+" : unread}
        </span>
      ) : null}
      </Link>
    </Button>
  );
}
