import { Link } from "react-router-dom";
import { ArrowLeft, Lock } from "lucide-react";
import {
  groupsFor,
  itemFor,
  itemState,
  sectionOf,
  type NavContext,
  type NavItem,
} from "../lib/nav";
import { isDetailPath } from "../lib/shellLayout";

/**
 * The tabs across the top of every page: the pages of the section you are
 * in, and below them the tabs inside the page you are on (Data types,
 * Patches). With the six-item sidebar this is what makes every page two
 * clicks from anywhere.
 *
 * A page the plan does not include is shown greyed with the plan that does
 * ("Available on Team") and is not a link -- an owner gets a link to Billing
 * beside it instead. Settings is the exception to tabs: its own page lists
 * every setting under headings, so a setting's page shows the way back and
 * its neighbours under the same heading.
 */
export function SectionTabs({
  role,
  path,
  nav,
  isOwner,
}: {
  role: string;
  path: string;
  nav: NavContext;
  isOwner: boolean;
}) {
  const section = sectionOf(path);
  if (!section) return null;
  // A record's own page (one incident, one device, one remote session) has
  // no tab strip in the design; the page keeps its back link.
  if (isDetailPath(path) || /^\/remote\/[^/]+\/?$/.test(path)) return null;
  // Notifications is a page of its own in the design (the bell's page, with
  // its own category tabs); the Settings strip stays on its siblings.
  if (path === "/notifications") return null;
  const mine = groupsFor(role).find((s) => s.id === section.id);
  if (!mine) return null;

  if (section.id === "settings") {
    if (path === "/settings") return null;
    const here = itemFor(mine.items, path);
    const siblings = here
      ? mine.items.filter(
          (it) => it.group === here.group && itemState(it, nav) !== "hidden",
        )
      : [];
    return (
      <nav
        className="section-tabs"
        data-section="settings"
        aria-label="Settings pages"
      >
        <Link className="section-back" to="/settings">
          <ArrowLeft size={14} strokeWidth={2.25} aria-hidden="true" />
          All settings
        </Link>
        {siblings.length > 1 ? (
          <TabRow items={siblings} active={here} nav={nav} isOwner={isOwner} />
        ) : null}
      </nav>
    );
  }

  const items = mine.items.filter((it) => itemState(it, nav) !== "hidden");
  const active = itemFor(items, path);
  const children =
    active?.children && itemState(active, nav) === "open"
      ? active.children
      : undefined;
  if (items.length <= 1 && !children) return null;

  return (
    <nav
      className="section-tabs"
      data-section={section.id}
      aria-label={`${section.label} pages`}
    >
      {items.length > 1 ? (
        <TabRow items={items} active={active} nav={nav} isOwner={isOwner} />
      ) : null}
      {children ? (
        <TabRow
          sub
          items={children}
          active={itemFor(children, path)}
          nav={nav}
          isOwner={isOwner}
          label={`${active!.label} tabs`}
        />
      ) : null}
    </nav>
  );
}

/** A tab row that scrolls sideways (a phone) shows its current tab: the
 *  active link is scrolled into view, sideways only, when it mounts. */
function revealActive(el: HTMLAnchorElement | null) {
  if (el && typeof el.scrollIntoView === "function") {
    el.scrollIntoView({ inline: "nearest", block: "nearest" });
  }
}

function TabRow({
  items,
  active,
  nav,
  isOwner,
  sub,
  label,
}: {
  items: readonly NavItem[];
  active: NavItem | undefined;
  nav: NavContext;
  isOwner: boolean;
  sub?: boolean;
  label?: string;
}) {
  return (
    <ul
      className={
        sub ? "section-tab-row section-tab-row-sub" : "section-tab-row"
      }
      aria-label={label}
    >
      {items.map((it) => {
        const state = itemState(it, nav);
        if (state === "locked") {
          return (
            <li key={it.to}>
              <span
                className="section-tab section-tab-locked"
                aria-disabled="true"
                title={`${it.label}: ${it.locked}`}
              >
                <Lock size={12} strokeWidth={2.25} aria-hidden="true" />
                {it.label}
                <span className="section-tab-plan">{it.locked}</span>
              </span>
              {isOwner ? (
                <Link className="section-tab-upgrade" to="/billing">
                  See plans
                </Link>
              ) : null}
            </li>
          );
        }
        const here = active?.to === it.to;
        return (
          <li key={it.to}>
            <Link
              className={here ? "section-tab active" : "section-tab"}
              to={it.to}
              aria-current={here ? "page" : undefined}
              ref={here ? revealActive : undefined}
            >
              {it.label}
            </Link>
          </li>
        );
      })}
    </ul>
  );
}
