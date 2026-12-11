import { useEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { LayoutGroup } from "motion/react";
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
import { api } from "../lib/api";
import { integrationsApi } from "../lib/integrations";
import { useAsync } from "../lib/useAsync";
import { onNavCountsChanged, onSettingsCountsChanged } from "../lib/navCounts";
import { DATA_TYPES_PATH, readDataTypeTabCounts } from "../lib/dataTypeCounts";
import { TabInk } from "../lib/motion";

/** A tab of a settings page the design draws as one page with tabs. */
interface SettingsTab {
  /** Where it goes; Invitations is Members opened on its invitations. */
  to: string;
  label: string;
  /** Shown with a count read from the list the tab opens. */
  counted?: boolean;
}

/**
 * The settings pages the design draws as one page with page tabs, in its
 * order (members.html, integrations.html). Each tab keeps its page's own
 * nav entry for who sees it and what the plan includes. Notifications, each
 * person's own alert preferences, trails the integrations as an extra.
 */
export const SETTINGS_TAB_SETS: readonly (readonly SettingsTab[])[] = [
  [
    { to: "/members", label: "Members", counted: true },
    { to: "/roles", label: "Roles" },
    { to: "/scim-groups", label: "Groups (SCIM)" },
    { to: "/members?tab=invited", label: "Invitations", counted: true },
  ],
  [
    { to: "/siem", label: "SIEM" },
    { to: "/ticketing", label: "Ticketing" },
    { to: "/playbooks", label: "Playbooks", counted: true },
    { to: "/integrations/tools", label: "Connected tools" },
    // The integrations' trailing extra: the notification preferences.
    { to: "/notifications/settings", label: "Notifications" },
  ],
];

const pathOf = (to: string) => to.split("?")[0]!;

/** Settings pages whose design has no strip or back link above the header. */
const NO_STRIP_PATHS: ReadonlySet<string> = new Set([
  "/settings/retention",
  "/settings/security",
]);

/**
 * The tab counts, from the lists the tabs open: accounts and open
 * invitations (the Members page's own two reads), and playbooks. Read once
 * per page in the set; a list that cannot be read (a role without the
 * read) leaves its tab without a count rather than a guess.
 */
async function settingsCounts(
  set: number,
  role: string,
): Promise<Record<string, number>> {
  const out: Record<string, number> = {};
  if (set === 0) {
    // Invitations are an owner's or admin's read; asking for another role
    // only earns a 403 in the console, so the count is left off instead.
    const mayReadInvitations = role === "owner" || role === "admin";
    const [members, invitations] = await Promise.allSettled([
      api.members(),
      mayReadInvitations
        ? api.invitations()
        : Promise.reject(new Error("not asked")),
    ]);
    if (members.status === "fulfilled") out["/members"] = members.value.length;
    if (invitations.status === "fulfilled")
      out["/members?tab=invited"] = invitations.value.length;
  } else if (set === 1) {
    const playbooks = await integrationsApi.playbooks().catch(() => undefined);
    if (playbooks) out["/playbooks"] = playbooks.length;
  }
  return out;
}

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
  const { search } = useLocation();
  const section = sectionOf(path);
  const tabSet =
    section?.id === "settings"
      ? SETTINGS_TAB_SETS.findIndex((set) =>
          set.some((t) => pathOf(t.to) === path),
        )
      : -1;
  // Re-read on every page in the set, and at once after an invite, a
  // revoke, a removal or a playbook change (lib/navCounts.ts), so a count
  // never lags the list it counts.
  const [changed, setChanged] = useState(0);
  useEffect(() => onSettingsCountsChanged(() => setChanged((n) => n + 1)), []);
  const counts = useAsync(
    () => (tabSet < 0 ? Promise.resolve({}) : settingsCounts(tabSet, role)),
    [tabSet, path, changed, role],
  );
  // The Detect strip counts the requests waiting on a decision on its
  // Requests tab (S4), the sidebar's own figure: pending approvals, asked
  // only for a role that decides them (an auditor is refused the read),
  // and re-read whenever a decision may have moved it.
  const detect = section?.id === "incidents";
  const canDecide = role !== "auditor";
  const [navTick, setNavTick] = useState(0);
  useEffect(() => onNavCountsChanged(() => setNavTick((n) => n + 1)), []);
  const pending = useAsync(
    () =>
      detect && canDecide
        ? api
            .approvals()
            .then((rows) => rows.filter((r) => r.status === "pending").length)
            .catch(() => undefined)
        : Promise.resolve(undefined),
    [detect, canDecide, path, navTick],
  );
  // The Data types tabs' counts (data-types.html), re-read on each tab.
  const onDataTypes = DATA_TYPES_PATH.test(path);
  const subCounts = useAsync(
    () => (onDataTypes ? readDataTypeTabCounts() : Promise.resolve({})),
    // `changed`: a saved or deleted pattern, document or dataset re-reads
    // them at once (lib/navCounts.ts), not after a reload.
    [onDataTypes, path, changed],
  );
  if (!section) return null;
  // A record's own page (one incident, one device, one remote session) has
  // no tab strip in the design; the page keeps its back link.
  if (isDetailPath(path) || /^\/remote\/[^/]+\/?$/.test(path)) return null;
  // Notifications is a page of its own in the design (the bell's page, with
  // its own category tabs); the Settings strip stays on its siblings.
  if (path === "/notifications") return null;
  // Data retention and Security controls are drawn with neither the back
  // link nor a tab strip above their header (retention.html,
  // security-controls.html); the breadcrumb's Settings crumb is the way
  // back, and Retention carries the employee notice on the page itself.
  if (NO_STRIP_PATHS.has(path)) return null;
  const mine = groupsFor(role).find((s) => s.id === section.id);
  if (!mine) return null;

  if (section.id === "settings") {
    if (path === "/settings") return null;
    const here = itemFor(mine.items, path);
    if (tabSet >= 0) {
      // The design's tabs for this page, each standing in for its nav entry
      // (role, plan), with the current one picked by path and query.
      const current =
        path === "/members" &&
        new URLSearchParams(search).get("tab") === "invited"
          ? "/members?tab=invited"
          : path;
      const tabs: NavItem[] = [];
      let active: NavItem | undefined;
      for (const t of SETTINGS_TAB_SETS[tabSet]!) {
        const base = itemFor(mine.items, pathOf(t.to));
        if (!base || itemState(base, nav) === "hidden") continue;
        const item: NavItem = { ...base, to: t.to, label: t.label };
        tabs.push(item);
        if (t.to === current) active = item;
      }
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
          {tabs.length > 1 ? (
            <TabRow
              items={tabs}
              active={active}
              nav={nav}
              isOwner={isOwner}
              counts={counts.data}
            />
          ) : null}
        </nav>
      );
    }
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
        <TabRow
          items={items}
          active={active}
          nav={nav}
          isOwner={isOwner}
          counts={
            detect && pending.data
              ? { "/requests": pending.data, "/approval-inbox": pending.data }
              : undefined
          }
        />
      ) : null}
      {children ? (
        <TabRow
          sub
          items={children}
          active={itemFor(children, path)}
          nav={nav}
          isOwner={isOwner}
          label={`${active!.label} tabs`}
          counts={onDataTypes ? subCounts.data : undefined}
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
  counts,
}: {
  items: readonly NavItem[];
  active: NavItem | undefined;
  nav: NavContext;
  isOwner: boolean;
  sub?: boolean;
  label?: string;
  /** A count beside a tab, keyed by the tab's `to`. */
  counts?: Readonly<Record<string, number>>;
}) {
  // The page row's active tab carries the 3 px ink, which glides to the
  // next tab on navigation (DESIGN-SYSTEM §5, CHARTS-AND-MOTION §4: the
  // shared layoutId, scoped to this row). Sub-rows mark the active tab
  // with a border instead.
  return (
    <LayoutGroup id={sub ? "section-tabs-sub" : "section-tabs"}>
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
                {counts?.[it.to] !== undefined ? (
                  <span className="section-tab-count">{counts[it.to]}</span>
                ) : null}
                {here && !sub ? (
                  <TabInk className="bottom-0 rounded-[2px]" />
                ) : null}
              </Link>
            </li>
          );
        })}
      </ul>
    </LayoutGroup>
  );
}
