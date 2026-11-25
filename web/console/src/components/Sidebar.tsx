import { useCallback, useEffect, useState } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";
import { Activity, ShieldCheck } from "lucide-react";
import { api, type OnboardingState, type SessionInfo } from "../lib/api";
import {
  groupsFor,
  sectionOf,
  showsGroup,
  type NavContext,
  type NavSection,
} from "../lib/nav";
import { phoneTabsFor } from "../lib/responsive";
import { useLayout } from "../lib/useMediaQuery";
import { unreadCount } from "../lib/status";
import { useAsync } from "../lib/useAsync";
import { ReleaseNotes } from "./ReleaseNotes";
import { Avatar } from "./ui";
import { buttonVariants } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";

/**
 * The sidebar: brand, the six sections, and the person.
 *
 * Home, Incidents, Protect, Devices, Reports and Settings -- nothing folds
 * and nothing hides in a "More". A section's own pages are the tabs across
 * the top of the page (SectionTabs), so any page is two clicks away. Icons
 * are neutral; the section you are in is the row with the indigo bar
 * (styles.css, `[data-section]`, theme §4).
 *
 * On a tablet the same navigation is an icon rail (see Rail below); on a
 * phone it is a bottom tab bar of the same six (see PhoneTabs).
 * Which one renders is decided by the viewport, not by CSS hiding two of
 * three copies: a screen reader should find one navigation, not three.
 */
export function Sidebar({
  session,
  tenantName,
  onboarding,
  products,
}: {
  session: SessionInfo;
  tenantName?: string;
  /** The first-run checklist, from the Shell's one call. */
  onboarding?: OnboardingState;
  /** The tenant's per-product entitlement set (account.products), for the
   *  product/feature gate (lib/nav.ts's itemState). */
  products?: Record<string, Record<string, boolean>>;
}) {
  const location = useLocation();
  const layout = useLayout();
  const ctx: NavContext = { onboarding, products };
  // Filtered once here, so the three layouts never disagree about which
  // sections exist for this role and tenant.
  const sections = groupsFor(session.role).filter((s) => showsGroup(s, ctx));
  const current = sectionOf(location.pathname)?.id;

  if (layout === "phone") {
    return <PhoneTabs session={session} nav={ctx} current={current} />;
  }
  if (layout === "tablet") {
    return (
      <Rail
        session={session}
        tenantName={tenantName}
        sections={sections}
        current={current}
      />
    );
  }

  return (
    <nav className="sidebar" aria-label="Sections">
      <div className="brand">
        <span className="brand-mark" aria-hidden="true">
          <ShieldCheck size={20} strokeWidth={2.25} />
        </span>
        <span className="brand-text">
          DSS ONE
          <span>{tenantName ?? session.email}</span>
        </span>
      </div>

      <div className="nav-sections">
        {sections.map((s) => (
          <SectionLink key={s.id} section={s} current={current} />
        ))}
      </div>

      <div className="sidebar-footer">
        {/* Click your own name to see your own history -- it needs no
            section of its own; it belongs next to the identity it is about. */}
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

/** One section in the sidebar. Lit for every page inside the section, which
 *  a NavLink's own prefix match cannot say (Data types lives under Protect). */
function SectionLink({
  section,
  current,
}: {
  section: NavSection;
  current: string | undefined;
}) {
  const here = current === section.id;
  return (
    <Link
      className={here ? "nav-link active" : "nav-link"}
      to={section.to}
      data-section={section.id}
      aria-current={here ? "page" : undefined}
    >
      <span className="nav-icon" aria-hidden="true">
        <section.icon size={16} strokeWidth={2} />
      </span>
      {section.label}
    </Link>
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
      {/* A ghost button at the sm size, like the other quiet controls; the
          version itself is a chip inside it, not a button style of its own. */}
      <Tooltip>
        <TooltipTrigger asChild>
          <button
            type="button"
            className={cn(
              buttonVariants({ variant: "ghost", size: "sm" }),
              "-ml-2 px-2 text-foreground",
            )}
            onClick={() => setOpen(true)}
            disabled={!releases.data}
            aria-haspopup="dialog"
            aria-expanded={open}
          >
            {unread > 0 ? (
              <span
                className="sidebar-unread"
                role="img"
                aria-label={`${unread} unread release notes`}
              />
            ) : null}
            <Badge variant="neutral" className="font-mono">
              {current || "—"}
            </Badge>
          </button>
        </TooltipTrigger>
        <TooltipContent>
          {unread > 0
            ? `What changed — ${unread} unread`
            : "What changed in this release"}
        </TooltipContent>
      </Tooltip>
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

/**
 * The tablet rail: the same six sections as 44px icons, each carrying its
 * name as both the tooltip and the accessible name.
 */
function Rail({
  session,
  tenantName,
  sections,
  current,
}: {
  session: SessionInfo;
  tenantName?: string;
  sections: NavSection[];
  current: string | undefined;
}) {
  return (
    <nav className="sidebar rail-nav" aria-label="Sections">
      <div className="brand" title={`DSS ONE · ${tenantName ?? session.email}`}>
        <span className="brand-mark" aria-hidden="true">
          <ShieldCheck size={20} strokeWidth={2.25} />
        </span>
      </div>

      {sections.map((s) => {
        const here = current === s.id;
        return (
          <Link
            key={s.id}
            className={
              here ? "nav-link rail-link active" : "nav-link rail-link"
            }
            to={s.to}
            data-section={s.id}
            title={s.label}
            aria-label={s.label}
            aria-current={here ? "page" : undefined}
          >
            <s.icon size={20} strokeWidth={1.75} aria-hidden="true" />
          </Link>
        );
      })}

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

/**
 * The phone's bottom tab bar: the six sections. Sign out, which the top bar
 * has no room for at 390px, is on the Settings page.
 */
function PhoneTabs({
  session,
  nav,
  current,
}: {
  session: SessionInfo;
  nav: NavContext;
  current: string | undefined;
}) {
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
