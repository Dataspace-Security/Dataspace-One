import { Link } from "react-router-dom";
import {
  ChevronRight,
  Lock,
  LogOut,
  UserCircle,
  Building2,
} from "lucide-react";
import type { SessionInfo } from "../lib/api";
import {
  SETTINGS_GROUPS,
  groupsFor,
  itemState,
  type NavContext,
  type NavItem,
} from "../lib/nav";
import { PageHead } from "../components/ui";
import { CorporateDomainsCard } from "../components/CorporateDomains";
import { OutlookAddinCard } from "../components/OutlookAddinCard";
import { PrivacyCard } from "../components/PrivacyCard";

/**
 * Settings, as one page: every setting under its heading (Members & roles,
 * Sign-in & SSO, Directory, Integrations, Change approvals & break-glass, API
 * & developers, Billing & usage), one click from here and two from anywhere.
 *
 * What a role is not listed is not shown; what the plan does not include is
 * shown greyed with the plan that does. Sign out is here too, because a
 * phone's top bar has no room for it.
 */
export function SettingsHome({
  session,
  nav,
  onSignOut,
}: {
  session: SessionInfo;
  nav: NavContext;
  onSignOut: () => void;
}) {
  const settings = groupsFor(session.role).find((s) => s.id === "settings");
  const items = (settings?.items ?? []).filter(
    (it) => itemState(it, nav) !== "hidden",
  );
  const groups = SETTINGS_GROUPS.map((g) => ({
    heading: g,
    items: items.filter((it) => it.group === g),
  })).filter((g) => g.items.length > 0);
  const isOwner = session.role === "owner";

  return (
    <>
      <PageHead
        title="Settings"
        subtitle="Everything about the workspace itself: who can sign in, what it connects to, and how changes are checked."
      />
      <div className="settings-grid">
        {groups.map((g) => (
          <section key={g.heading} className="card settings-group">
            <h2 className="card-title">{g.heading}</h2>
            <ul className="settings-links">
              {g.items.map((it) => (
                <SettingLink
                  key={it.to}
                  item={it}
                  locked={itemState(it, nav) === "locked"}
                  isOwner={isOwner}
                />
              ))}
            </ul>
          </section>
        ))}

        <CorporateDomainsCard
          canEdit={session.role === "owner" || session.role === "admin"}
        />

        <OutlookAddinCard
          canEdit={session.role === "owner" || session.role === "admin"}
        />

        <PrivacyCard role={session.role} />

        <section className="card settings-group">
          <h2 className="card-title">You</h2>
          <ul className="settings-links">
            <li>
              <Link className="settings-link" to="/my-activity">
                <UserCircle size={16} strokeWidth={2} aria-hidden="true" />
                <span className="settings-link-text">
                  <strong>My activity</strong>
                  <span className="muted">
                    What this console recorded about your own actions.
                  </span>
                </span>
                <ChevronRight size={14} aria-hidden="true" />
              </Link>
            </li>
            <li>
              <Link className="settings-link" to="/workspaces">
                <Building2 size={16} strokeWidth={2} aria-hidden="true" />
                <span className="settings-link-text">
                  <strong>Workspaces</strong>
                  <span className="muted">
                    Switch to, or create, another workspace.
                  </span>
                </span>
                <ChevronRight size={14} aria-hidden="true" />
              </Link>
            </li>
            <li>
              <button
                type="button"
                className="settings-link"
                onClick={onSignOut}
              >
                <LogOut size={16} strokeWidth={2} aria-hidden="true" />
                <span className="settings-link-text">
                  <strong>Sign out</strong>
                  <span className="muted">{session.email}</span>
                </span>
              </button>
            </li>
          </ul>
        </section>
      </div>
    </>
  );
}

function SettingLink({
  item,
  locked,
  isOwner,
}: {
  item: NavItem;
  locked: boolean;
  isOwner: boolean;
}) {
  if (locked) {
    return (
      <li>
        <span
          className="settings-link settings-link-locked"
          aria-disabled="true"
        >
          <Lock size={16} strokeWidth={2} aria-hidden="true" />
          <span className="settings-link-text">
            <strong>{item.label}</strong>
            <span className="muted">
              {item.locked}.{" "}
              {isOwner ? <Link to="/billing">See plans</Link> : null}
            </span>
          </span>
        </span>
      </li>
    );
  }
  return (
    <li>
      <Link className="settings-link" to={item.to}>
        <item.icon size={16} strokeWidth={2} aria-hidden="true" />
        <span className="settings-link-text">
          <strong>{item.label}</strong>
          {item.hint ? <span className="muted">{item.hint}</span> : null}
        </span>
        <ChevronRight size={14} aria-hidden="true" />
      </Link>
    </li>
  );
}
