import { useCallback, useEffect, useState, type KeyboardEvent } from "react";
import { NavLink, useLocation } from "react-router-dom";
import { Activity, ChevronDown, ShieldCheck } from "lucide-react";
import { api, type SessionInfo } from "../lib/api";
import {
  PINNED,
  groupsFor,
  isGroupOpen,
  matches,
  type NavGroup,
} from "../lib/nav";
import { unreadCount } from "../lib/status";
import { useAsync } from "../lib/useAsync";
import { useNavStore } from "../store/nav";
import { ReleaseNotes } from "./ReleaseNotes";
import { Avatar } from "./ui";

/**
 * The sidebar: brand, three pinned pages, folding groups, and the person.
 *
 * Group headers are buttons, not headings: Enter and Space toggle them, the
 * left arrow folds and the right arrow unfolds, and `aria-expanded` tells a
 * screen reader which state it is in. A folded group's pages are not in the
 * document at all, so tabbing through the sidebar is as short as the person
 * made it.
 */
export function Sidebar({
  session,
  tenantName,
}: {
  session: SessionInfo;
  tenantName?: string;
}) {
  const location = useLocation();
  const groups = groupsFor(session.role);

  return (
    <nav className="sidebar" aria-label="Sections">
      <div className="brand">
        <span className="brand-mark" aria-hidden="true">
          <ShieldCheck size={20} strokeWidth={2.25} />
        </span>
        <span className="brand-text">
          Dataspace DLP
          <span>{tenantName ?? session.email}</span>
        </span>
      </div>

      {PINNED.map((item) => (
        <NavLink key={item.to} className="nav-link" to={item.to} end={item.end}>
          <item.icon size={16} strokeWidth={2} />
          {item.label}
        </NavLink>
      ))}

      {groups.map((group) => (
        <Group key={group.id} group={group} currentPath={location.pathname} />
      ))}

      <div className="sidebar-footer">
        {/* Click your own name to see your own history -- the whole point
            of this page is that it needs no navigation-pillar entry of its
            own; it belongs next to the identity it is about. */}
        <NavLink
          className="sidebar-footer-user"
          to="/my-activity"
          title="See what this console has recorded about your own actions"
        >
          <Avatar email={session.email} />
          <div className="sidebar-footer-who">
            <strong>{session.email}</strong>
            <span className="muted">{session.role}</span>
          </div>
        </NavLink>
        <VersionRow />
      </div>
    </nav>
  );
}

/**
 * The version link and the status link under the person.
 *
 * The version is the newest entry in the release notes the server embeds,
 * and clicking it opens the "What changed" panel. The dot beside it shows
 * while there are entries this person has not marked read. Both requests are
 * best effort: a sidebar that cannot show a version shows a dash, never an
 * error, and never signs anyone out over it.
 */
function VersionRow() {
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

  return (
    <div className="sidebar-footer-row sidebar-version-row">
      <button
        type="button"
        className="sidebar-version"
        onClick={() => setOpen(true)}
        disabled={!releases.data}
        aria-haspopup="dialog"
        aria-expanded={open}
        title={
          unread > 0
            ? `What changed — ${unread} unread`
            : "What changed in this release"
        }
      >
        {unread > 0 ? (
          <span
            className="sidebar-unread"
            role="img"
            aria-label={`${unread} unread release notes`}
          />
        ) : null}
        <span className="mono">{current || "—"}</span>
      </button>
      <NavLink
        className="sidebar-footer-link"
        to="/status"
        title="Platform status — public, no sign-in needed"
      >
        <Activity size={12} strokeWidth={2.25} aria-hidden="true" />
        Status
      </NavLink>
      {open && releases.data ? (
        <ReleaseNotes
          releases={entries}
          lastSeen={lastSeen ?? ""}
          onMarkRead={markRead}
          onClose={close}
        />
      ) : null}
    </div>
  );
}

function Group({
  group,
  currentPath,
}: {
  group: NavGroup;
  currentPath: string;
}) {
  const folded = useNavStore((s) => s.folded);
  const setFolded = useNavStore((s) => s.setFolded);
  const open = isGroupOpen(group, folded, currentPath);
  // The group holding the current page cannot be folded away from under the
  // person; the header still toggles, which records the choice for later.
  const holdsCurrent = group.items.some((it) => matches(it, currentPath));

  const onKey = (e: KeyboardEvent<HTMLButtonElement>) => {
    if (e.key === "ArrowLeft" && open) {
      e.preventDefault();
      setFolded(group.id, true);
    } else if (e.key === "ArrowRight" && !open) {
      e.preventDefault();
      setFolded(group.id, false);
    }
  };

  return (
    <>
      <button
        type="button"
        className="nav-group"
        aria-expanded={open}
        aria-controls={`nav-group-${group.id}`}
        onClick={() => setFolded(group.id, open)}
        onKeyDown={onKey}
        title={
          holdsCurrent && open
            ? `${group.label} stays open while you are on one of its pages`
            : open
              ? `Fold ${group.label}`
              : `Unfold ${group.label}`
        }
      >
        <span>{group.label}</span>
        <ChevronDown size={12} strokeWidth={2.5} aria-hidden="true" />
      </button>
      {open ? (
        <div id={`nav-group-${group.id}`} className="nav-group-items">
          {group.items.map((item) => (
            <NavLink
              key={item.to}
              className="nav-link"
              to={item.to}
              end={item.end}
            >
              <item.icon size={16} strokeWidth={2} />
              {item.label}
            </NavLink>
          ))}
        </div>
      ) : null}
    </>
  );
}
