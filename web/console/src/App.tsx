import { useCallback, useEffect, useState } from "react";
import {
  NavLink,
  Navigate,
  Route,
  Routes,
  useLocation,
} from "react-router-dom";
import {
  Activity,
  Boxes,
  ClipboardCheck,
  ClipboardList,
  Database,
  FileCog,
  FingerprintPattern,
  GitBranch,
  History,
  Laptop,
  LayoutDashboard,
  Package,
  Radio,
  Rocket,
  Settings as SettingsIcon,
  ShieldAlert,
  ShieldCheck,
  Table2,
  Ticket,
  UserPlus,
} from "lucide-react";
import { ApiError, api, type SessionInfo } from "./lib/api";
import { LicenseBanner } from "./components/LicenseBanner";
import { Dashboard } from "./pages/Dashboard";
import { DataFlow } from "./pages/DataFlow";
import { Devices } from "./pages/Devices";
import { Enrollment } from "./pages/Enrollment";
import { Events } from "./pages/Events";
import { Incidents } from "./pages/Incidents";
import { MyActivity } from "./pages/MyActivity";
import { Approvals } from "./pages/Approvals";
import { Login } from "./pages/Login";
import { Bundles } from "./pages/Bundles";
import { Policies } from "./pages/Policies";
import { Datasets } from "./pages/Datasets";
import { Fingerprints } from "./pages/Fingerprints";
import { Inventory } from "./pages/Inventory";
import { Siem } from "./pages/Siem";
import { Ticketing } from "./pages/Ticketing";
import { Audit } from "./pages/Audit";
import { Compliance } from "./pages/Compliance";
import { Rollout } from "./pages/Rollout";
import { Software } from "./pages/Software";
import { Settings } from "./pages/Settings";
import { Avatar, ThemeToggle } from "./components/ui";

type SessionState =
  | { status: "loading" }
  | { status: "out" }
  | { status: "in"; info: SessionInfo };

export function App() {
  const [session, setSession] = useState<SessionState>({ status: "loading" });

  // Ask the server who we are rather than trusting anything stored locally.
  // The cookie is httpOnly, so this is the only way to know, and it means a
  // session revoked from another device is noticed on the next page load.
  useEffect(() => {
    let cancelled = false;
    api
      .session()
      .then((info) => {
        if (!cancelled) setSession({ status: "in", info });
      })
      .catch(() => {
        if (!cancelled) setSession({ status: "out" });
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const signedOut = useCallback(() => setSession({ status: "out" }), []);

  if (session.status === "loading") {
    return <div className="empty">Loading…</div>;
  }

  if (session.status === "out") {
    return <Login onSignedIn={(info) => setSession({ status: "in", info })} />;
  }

  return <Shell session={session.info} onSignedOut={signedOut} />;
}

function Shell({
  session,
  onSignedOut,
}: {
  session: SessionInfo;
  onSignedOut: () => void;
}) {
  const location = useLocation();

  const signOut = async () => {
    try {
      await api.signOut();
    } catch (err) {
      // A failed sign-out still clears local state: leaving someone apparently
      // signed in because the network blipped is the wrong side to err on.
      if (!(err instanceof ApiError)) console.error(err);
    }
    onSignedOut();
  };

  return (
    <div className="shell">
      <a className="skip-link" href="#main">
        Skip to content
      </a>

      <nav className="sidebar" aria-label="Sections">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            <ShieldCheck size={20} strokeWidth={2.25} />
          </span>
          <span className="brand-text">
            Dataspace DLP
            <span>{session.email}</span>
          </span>
        </div>

        <NavLink className="nav-link" to="/" end>
          <LayoutDashboard size={16} strokeWidth={2} />
          Dashboard
        </NavLink>
        <NavLink className="nav-link" to="/incidents">
          <ShieldAlert size={16} strokeWidth={2} />
          Incidents
        </NavLink>
        <NavLink className="nav-link" to="/approvals">
          <ClipboardCheck size={16} strokeWidth={2} />
          Approvals
        </NavLink>
        <NavLink className="nav-link" to="/events">
          <Activity size={16} strokeWidth={2} />
          Events
        </NavLink>
        <NavLink className="nav-link" to="/inventory">
          <Database size={16} strokeWidth={2} />
          Data at rest
        </NavLink>
        <NavLink className="nav-link" to="/data-flow">
          <GitBranch size={16} strokeWidth={2} />
          Data flow
        </NavLink>

        <div className="nav-group">Fleet</div>
        <NavLink className="nav-link" to="/devices">
          <Laptop size={16} strokeWidth={2} />
          Devices
        </NavLink>
        <NavLink className="nav-link" to="/enrollment">
          <UserPlus size={16} strokeWidth={2} />
          Enrollment
        </NavLink>
        <NavLink className="nav-link" to="/software">
          <Package size={16} strokeWidth={2} />
          Software
        </NavLink>

        <div className="nav-group">Protection</div>
        <NavLink className="nav-link" to="/policies">
          <FileCog size={16} strokeWidth={2} />
          Policies
        </NavLink>
        <NavLink className="nav-link" to="/bundles">
          <Boxes size={16} strokeWidth={2} />
          Bundles
        </NavLink>
        <NavLink className="nav-link" to="/datasets">
          <Table2 size={16} strokeWidth={2} />
          Datasets
        </NavLink>
        <NavLink className="nav-link" to="/fingerprints">
          <FingerprintPattern size={16} strokeWidth={2} />
          Fingerprints
        </NavLink>
        <NavLink className="nav-link" to="/rollout">
          <Rocket size={16} strokeWidth={2} />
          Rollout
        </NavLink>

        <div className="nav-group">Governance</div>
        <NavLink className="nav-link" to="/compliance">
          <ClipboardList size={16} strokeWidth={2} />
          Compliance
        </NavLink>
        <NavLink className="nav-link" to="/audit">
          <History size={16} strokeWidth={2} />
          Audit log
        </NavLink>

        <div className="nav-group">Integrations</div>
        <NavLink className="nav-link" to="/siem">
          <Radio size={16} strokeWidth={2} />
          SIEM
        </NavLink>
        <NavLink className="nav-link" to="/ticketing">
          <Ticket size={16} strokeWidth={2} />
          Ticketing
        </NavLink>

        {session.role === "owner" || session.role === "admin" ? (
          <>
            <div className="nav-group">Administration</div>
            <NavLink className="nav-link" to="/settings">
              <SettingsIcon size={16} strokeWidth={2} />
              Sign-in settings
            </NavLink>
          </>
        ) : null}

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
          <div className="sidebar-footer-row">
            <ThemeToggle />
            <button className="button button-small" onClick={signOut}>
              Sign out
            </button>
          </div>
        </div>
      </nav>

      <main className="main" id="main">
        {/* Outside the keyed wrapper below, so navigating does not remount it
            and re-ask the server. The licence is a deployment-wide fact and it
            does not change between two clicks. */}
        <LicenseBanner />

        <div key={location.pathname}>
          <Routes>
            <Route
              path="/"
              element={<Dashboard onUnauthenticated={onSignedOut} />}
            />
            <Route
              path="/incidents"
              element={
                <Incidents session={session} onUnauthenticated={onSignedOut} />
              }
            />
            <Route
              path="/approvals"
              element={
                <Approvals session={session} onUnauthenticated={onSignedOut} />
              }
            />
            <Route
              path="/events"
              element={<Events onUnauthenticated={onSignedOut} />}
            />
            <Route
              path="/devices"
              element={
                <Devices session={session} onUnauthenticated={onSignedOut} />
              }
            />
            <Route
              path="/enrollment"
              element={
                <Enrollment session={session} onUnauthenticated={onSignedOut} />
              }
            />
            <Route
              path="/policies"
              element={
                <Policies session={session} onUnauthenticated={onSignedOut} />
              }
            />
            <Route
              path="/bundles"
              element={
                <Bundles session={session} onUnauthenticated={onSignedOut} />
              }
            />
            <Route
              path="/rollout"
              element={
                <Rollout session={session} onUnauthenticated={onSignedOut} />
              }
            />
            <Route
              path="/datasets"
              element={
                <Datasets session={session} onUnauthenticated={onSignedOut} />
              }
            />
            <Route
              path="/fingerprints"
              element={
                <Fingerprints
                  session={session}
                  onUnauthenticated={onSignedOut}
                />
              }
            />
            <Route
              path="/inventory"
              element={
                <Inventory session={session} onUnauthenticated={onSignedOut} />
              }
            />
            <Route
              path="/data-flow"
              element={<DataFlow onUnauthenticated={onSignedOut} />}
            />
            <Route
              path="/my-activity"
              element={
                <MyActivity session={session} onUnauthenticated={onSignedOut} />
              }
            />
            <Route
              path="/software"
              element={<Software onUnauthenticated={onSignedOut} />}
            />
            <Route
              path="/compliance"
              element={
                <Compliance session={session} onUnauthenticated={onSignedOut} />
              }
            />
            <Route
              path="/audit"
              element={
                <Audit session={session} onUnauthenticated={onSignedOut} />
              }
            />
            <Route
              path="/siem"
              element={
                <Siem session={session} onUnauthenticated={onSignedOut} />
              }
            />
            <Route
              path="/ticketing"
              element={
                <Ticketing session={session} onUnauthenticated={onSignedOut} />
              }
            />
            <Route
              path="/settings"
              element={
                <Settings session={session} onUnauthenticated={onSignedOut} />
              }
            />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </div>
      </main>
    </div>
  );
}
