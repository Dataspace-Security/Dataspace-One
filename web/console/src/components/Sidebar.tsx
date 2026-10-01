import type { KeyboardEvent } from "react";
import { NavLink, useLocation } from "react-router-dom";
import { ChevronDown, ShieldCheck } from "lucide-react";
import type { SessionInfo } from "../lib/api";
import {
  PINNED,
  groupsFor,
  isGroupOpen,
  matches,
  type NavGroup,
} from "../lib/nav";
import { useNavStore } from "../store/nav";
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
      </div>
    </nav>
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
