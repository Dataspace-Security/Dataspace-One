import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Bell, Building2 } from "lucide-react";
import { api, type LicenseState, type SessionInfo } from "../lib/api";
import { workspaceSummary } from "../lib/workspace";
import { useAsync } from "../lib/useAsync";
import { ThemeToggle } from "./ui";

/**
 * The strip above every page: which workspace this is, the theme, sign out.
 *
 * The workspace chip is the one piece of fleet state that follows a person
 * everywhere. It carries the seat count so a licence near its cap is seen on
 * whatever page someone happens to be on, in amber, before the day the
 * fleet stops enrolling. Everything else about the workspace belongs on its
 * own page; the chip only says where you are.
 */
export function Topbar({
  session,
  tenantName,
  onSignOut,
}: {
  session: SessionInfo;
  tenantName?: string;
  onSignOut: () => void;
}) {
  const [license, setLicense] = useState<LicenseState | null>(null);

  useEffect(() => {
    let cancelled = false;
    api
      .license()
      .then((s) => {
        if (!cancelled) setLicense(s);
      })
      // Silent on purpose: without it the chip still names the tenant.
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  const ws = workspaceSummary(session, license, tenantName);

  return (
    <div className="topbar">
      <span
        className="workspace-chip"
        data-tone={ws.tone}
        title={ws.title}
        aria-label={ws.title}
      >
        <span className="workspace-chip-mark" aria-hidden="true">
          <Building2 size={13} strokeWidth={2.25} />
        </span>
        <span className="workspace-chip-name">{ws.name}</span>
        {ws.meta ? (
          <span className="workspace-chip-meta">{ws.meta}</span>
        ) : null}
      </span>
      <span className="topbar-spacer" />
      <NotificationBell />
      <ThemeToggle />
      <button className="button button-small" onClick={onSignOut}>
        Sign out
      </button>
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
  const unread = feed.data?.unread ?? 0;
  const label = `Notifications, ${unread} unread`;
  return (
    <Link
      to="/notifications"
      className="button button-small topbar-bell"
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
  );
}
