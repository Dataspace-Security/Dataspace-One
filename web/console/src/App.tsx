import { useCallback, useEffect, useState } from "react";
import {
  NavLink,
  Navigate,
  Route,
  Routes,
  useLocation,
} from "react-router-dom";
import { ApiError, api, type SessionInfo } from "./lib/api";
import { LicenseBanner } from "./components/LicenseBanner";
import { Dashboard } from "./pages/Dashboard";
import { Devices } from "./pages/Devices";
import { Enrollment } from "./pages/Enrollment";
import { Events } from "./pages/Events";
import { Incidents } from "./pages/Incidents";
import { Approvals } from "./pages/Approvals";
import { Login } from "./pages/Login";
import { Bundles } from "./pages/Bundles";
import { Policies } from "./pages/Policies";
import { Datasets } from "./pages/Datasets";
import { Inventory } from "./pages/Inventory";
import { Siem } from "./pages/Siem";
import { Audit } from "./pages/Audit";
import { Compliance } from "./pages/Compliance";
import { Rollout } from "./pages/Rollout";
import { Software } from "./pages/Software";
import { ThemeToggle } from "./components/ui";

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
          Dataspace DLP
          <span>{session.email}</span>
        </div>

        <NavLink className="nav-link" to="/" end>
          Dashboard
        </NavLink>
        <NavLink className="nav-link" to="/incidents">
          Incidents
        </NavLink>
        <NavLink className="nav-link" to="/approvals">
          Approvals
        </NavLink>
        <NavLink className="nav-link" to="/events">
          Events
        </NavLink>
        <NavLink className="nav-link" to="/inventory">
          Data at rest
        </NavLink>

        <div className="nav-group">Fleet</div>
        <NavLink className="nav-link" to="/devices">
          Devices
        </NavLink>
        <NavLink className="nav-link" to="/enrollment">
          Enrollment
        </NavLink>
        <NavLink className="nav-link" to="/software">
          Software
        </NavLink>

        <div className="nav-group">Protection</div>
        <NavLink className="nav-link" to="/policies">
          Policies
        </NavLink>
        <NavLink className="nav-link" to="/bundles">
          Bundles
        </NavLink>
        <NavLink className="nav-link" to="/datasets">
          Datasets
        </NavLink>
        <NavLink className="nav-link" to="/rollout">
          Rollout
        </NavLink>

        <div className="nav-group">Governance</div>
        <NavLink className="nav-link" to="/compliance">
          Compliance
        </NavLink>
        <NavLink className="nav-link" to="/audit">
          Audit log
        </NavLink>

        <div className="nav-group">Integrations</div>
        <NavLink className="nav-link" to="/siem">
          SIEM
        </NavLink>

        <div className="sidebar-footer">
          <div style={{ marginBottom: 8 }}>
            Signed in as <strong>{session.role}</strong>
          </div>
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
              path="/inventory"
              element={<Inventory onUnauthenticated={onSignedOut} />}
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
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </div>
      </main>
    </div>
  );
}
