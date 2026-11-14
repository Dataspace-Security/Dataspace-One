import {
  Fragment,
  useCallback,
  useEffect,
  useState,
  type KeyboardEvent,
} from "react";
import { Link, NavLink, useLocation } from "react-router-dom";
import { Activity, ChevronDown, Menu, ShieldCheck, X } from "lucide-react";
import { api, type OnboardingState, type SessionInfo } from "../lib/api";
import {
  PINNED,
  groupsFor,
  isGroupOpen,
  matches,
  showsGroup,
  visibleItems,
  type NavContext,
  type NavGroup,
  type NavItem,
} from "../lib/nav";
import {
  MORE_TAB,
  PHONE_TABS,
  activeTab,
  moreSheetGroups,
} from "../lib/responsive";
import { useLayout } from "../lib/useMediaQuery";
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
 *
 * On a tablet the same navigation is an icon rail (see Rail below); on a
 * phone it is a bottom tab bar with a sheet for the rest (see PhoneTabs).
 * Which one renders is decided by the viewport, not by CSS hiding two of
 * three copies: a screen reader should find one navigation, not three.
 */
export function Sidebar({
  session,
  tenantName,
  onboarding,
  products,
  onSignOut,
}: {
  session: SessionInfo;
  tenantName?: string;
  /** The first-run checklist, from the Shell's one call; decides whether
   *  "Get started" is listed (lib/nav.ts's showsItem). */
  onboarding?: OnboardingState;
  /** The tenant's per-product entitlement set (account.products), for the
   *  product/feature nav gate -- hides products not purchased and features
   *  not entitled, and the Patcher pillar when the tenant lacks it. */
  products?: Record<string, Record<string, boolean>>;
  /** Sign out lives in the phone's More sheet; the top bar has it elsewhere. */
  onSignOut: () => void;
}) {
  const location = useLocation();
  const layout = useLayout();
  const ctx: NavContext = { onboarding, products };
  // Filtered once here, so the three layouts below never disagree about
  // which pages exist. The group gate (showsGroup) drops a whole pillar the
  // tenant has not purchased; visibleItems then drops individual gated pages.
  const groups = groupsFor(session.role)
    .filter((g) => showsGroup(g, ctx))
    .map((g) => ({
      ...g,
      items: visibleItems(g, ctx),
    }));

  if (layout === "phone") {
    return (
      <PhoneTabs
        session={session}
        tenantName={tenantName}
        currentPath={location.pathname}
        nav={ctx}
        onSignOut={onSignOut}
      />
    );
  }
  if (layout === "tablet") {
    return <Rail session={session} tenantName={tenantName} groups={groups} />;
  }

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

/**
 * The tablet rail: the same pages as the sidebar, as 44px icons.
 *
 * Nothing folds, because there is nothing to fold away: a column of icons
 * is already as short as the navigation gets. Groups are separators with the
 * group's name on hover, and every icon carries its page's name as both the
 * tooltip and the accessible name, so the rail reads the same to a pointer,
 * a screen reader and someone tabbing through it.
 */
function Rail({
  session,
  tenantName,
  groups,
}: {
  session: SessionInfo;
  tenantName?: string;
  groups: NavGroup[];
}) {
  return (
    <nav className="sidebar rail-nav" aria-label="Sections">
      <div
        className="brand"
        title={`Dataspace DLP · ${tenantName ?? session.email}`}
      >
        <span className="brand-mark" aria-hidden="true">
          <ShieldCheck size={20} strokeWidth={2.25} />
        </span>
      </div>

      {PINNED.map((item) => (
        <RailLink key={item.to} item={item} />
      ))}

      {groups.map((group) => (
        <Fragment key={group.id}>
          <hr className="rail-sep" title={group.label} />
          {group.items.map((item) => (
            <RailLink key={item.to} item={item} />
          ))}
        </Fragment>
      ))}

      <div className="sidebar-footer">
        <NavLink
          className="sidebar-footer-user"
          to="/my-activity"
          title={`${session.email} · ${session.role}. See what this console has recorded about your own actions`}
          aria-label="My activity"
        >
          <Avatar email={session.email} />
        </NavLink>
      </div>
    </nav>
  );
}

function RailLink({ item }: { item: NavItem }) {
  return (
    <NavLink
      className="nav-link rail-link"
      to={item.to}
      end={item.end}
      title={item.label}
      aria-label={item.label}
    >
      <item.icon size={20} strokeWidth={1.75} aria-hidden="true" />
    </NavLink>
  );
}

/**
 * The phone's bottom tab bar and its More sheet.
 *
 * Four tabs for the daily path -- Overview, Incidents, Approvals, Fleet --
 * and a fifth that opens a sheet with everything else the sidebar would have
 * shown this role, grouped the same way. Sign out is in the sheet too: the
 * top bar is 390px wide and the chip, the theme toggle and a sign-out button
 * do not all fit at a tappable size.
 *
 * The sheet closes on navigation, on Escape, and on a tap outside it, and
 * the More tab is `aria-expanded` so its state is announced. Which tab is
 * lit comes from activeTab in lib/responsive.ts, because the Fleet tab
 * stands for a whole group and a NavLink's own prefix match cannot say so.
 */
function PhoneTabs({
  session,
  tenantName,
  currentPath,
  nav,
  onSignOut,
}: {
  session: SessionInfo;
  tenantName?: string;
  currentPath: string;
  nav: NavContext;
  onSignOut: () => void;
}) {
  const [open, setOpen] = useState(false);
  const active = activeTab(currentPath);

  useEffect(() => setOpen(false), [currentPath]);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);

  return (
    <>
      {open ? (
        <div className="sheet-backdrop" onClick={() => setOpen(false)}>
          <div
            id="phone-more"
            className="sheet"
            role="dialog"
            aria-modal="true"
            aria-label="More sections"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="sheet-head">
              <span className="brand-mark" aria-hidden="true">
                <ShieldCheck size={18} strokeWidth={2.25} />
              </span>
              <span className="brand-text">
                Dataspace DLP
                <span>{tenantName ?? session.email}</span>
              </span>
              <button
                type="button"
                className="button button-small button-icon"
                onClick={() => setOpen(false)}
                aria-label="Close"
              >
                <X size={16} strokeWidth={2.25} aria-hidden="true" />
              </button>
            </div>

            {moreSheetGroups(session.role, nav).map((group) => (
              <section key={group.id} className="sheet-group">
                <h2 className="eyebrow">{group.label}</h2>
                {visibleItems(group, nav).map((item) => (
                  <NavLink
                    key={item.to}
                    className="sheet-link"
                    to={item.to}
                    end={item.end}
                    onClick={() => setOpen(false)}
                  >
                    <item.icon size={18} strokeWidth={2} aria-hidden="true" />
                    {item.label}
                  </NavLink>
                ))}
              </section>
            ))}

            <div className="sheet-foot">
              <div className="sidebar-footer-user">
                <Avatar email={session.email} />
                <div className="sidebar-footer-who">
                  <strong>{session.email}</strong>
                  <span className="muted">{session.role}</span>
                </div>
              </div>
              <button type="button" className="button" onClick={onSignOut}>
                Sign out
              </button>
            </div>
          </div>
        </div>
      ) : null}

      <nav className="phone-tabs" aria-label="Sections">
        {PHONE_TABS.map((tab) => (
          <Link
            key={tab.to}
            className="phone-tab"
            to={tab.to}
            aria-current={active === tab.to ? "page" : undefined}
          >
            <tab.icon size={20} strokeWidth={1.75} aria-hidden="true" />
            {tab.label}
          </Link>
        ))}
        <button
          type="button"
          className="phone-tab"
          aria-expanded={open}
          aria-controls="phone-more"
          aria-current={active === MORE_TAB ? "page" : undefined}
          onClick={() => setOpen((o) => !o)}
        >
          <Menu size={20} strokeWidth={1.75} aria-hidden="true" />
          More
        </button>
      </nav>
    </>
  );
}
