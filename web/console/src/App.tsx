import { useCallback, useEffect, useState } from "react";
import {
  Navigate,
  Route,
  Routes,
  useLocation,
  useNavigate,
} from "react-router-dom";
import { ApiError, api, type SessionInfo } from "./lib/api";
import { WELCOME_OFFERED_KEY, shouldOfferWelcome } from "./lib/onboarding";
import { LicenseBanner } from "./components/LicenseBanner";
import {
  AccountBanner,
  AccountGate,
  showGate,
  useAccountState,
} from "./components/AccountState";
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
import { Notifications } from "./pages/Notifications";
import { WebhooksPage } from "./pages/WebhooksPage";
import { Status } from "./pages/Status";
import { Billing } from "./pages/Billing";
import { Members } from "./pages/Members";
import { Usage } from "./pages/Usage";
import { Siem } from "./pages/Siem";
import { Ticketing } from "./pages/Ticketing";
import { Audit } from "./pages/Audit";
import { Compliance } from "./pages/Compliance";
import { Rollout } from "./pages/Rollout";
import { Software } from "./pages/Software";
import { Settings } from "./pages/Settings";
import { Onboarding } from "./pages/Onboarding";
import { Signup } from "./pages/Signup";
import { Workspaces } from "./pages/Workspaces";
import { Developers } from "./pages/Developers";
import { Sidebar } from "./components/Sidebar";
import { Topbar } from "./components/Topbar";
import { CommandPalette } from "./components/CommandPalette";
import { isPaletteShortcut } from "./lib/palette";

type SessionState =
  | { status: "loading" }
  | { status: "out" }
  | { status: "in"; info: SessionInfo };

export function App() {
  const location = useLocation();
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

  // The status page is public and stands outside the shell: it renders
  // whether or not there is a session, and before the session check has
  // answered, because the person reading it may be here precisely because
  // sign-in is not working.
  if (location.pathname === "/status") {
    return <Status />;
  }

  if (session.status === "loading") {
    return <div className="empty">Loading…</div>;
  }

  if (session.status === "out") {
    // Sign-up is the one page a signed-out visitor can reach besides
    // sign-in. Everything else lands on sign-in, as before.
    if (location.pathname === "/signup") {
      return (
        <Signup onSignedIn={(info) => setSession({ status: "in", info })} />
      );
    }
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
  const navigate = useNavigate();

  // First run: an owner or admin landing on "/" whose tenant has not finished
  // the welcome checklist, and who has not dismissed it, is sent to /welcome
  // -- once per browser session, so a reload never bounces them back, and
  // never from any other page. The rule itself is lib/onboarding.ts's
  // shouldOfferWelcome; this only asks the server and remembers the offer.
  useEffect(() => {
    if (location.pathname !== "/") return;
    let offered = false;
    try {
      offered = sessionStorage.getItem(WELCOME_OFFERED_KEY) === "1";
    } catch {
      // Storage unavailable: offer at most once per mount instead.
    }
    // Cheap checks first, so analysts and repeat visits never make the call.
    if (offered) return;
    if (session.role !== "owner" && session.role !== "admin") return;
    let cancelled = false;
    api
      .onboarding()
      .then((state) => {
        if (cancelled) return;
        if (!shouldOfferWelcome(session, state, offered)) return;
        try {
          sessionStorage.setItem(WELCOME_OFFERED_KEY, "1");
        } catch {
          // See above.
        }
        navigate("/welcome", { replace: true });
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
    // Once, on arrival. The path check above keeps this to the dashboard.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // The account's standing (trial, dunning, suspension), polled while the
  // tab is visible; the banner and the gate below both read it.
  const account = useAccountState(onSignedOut);

  // The tenant's display name, for the brand line and the workspace chip.
  // Best effort: the endpoint is for administrators, and everyone else sees
  // their own email in the brand line and the tenant identifier in the chip.
  const [tenantName, setTenantName] = useState<string | undefined>();
  useEffect(() => {
    let cancelled = false;
    api
      .tenant()
      .then((t) => {
        if (!cancelled && t.name) setTenantName(t.name);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  // The command palette: closed, or open with the text that opened it.
  // ⌘K / Ctrl+K toggles it from anywhere; the top bar's box opens it with
  // whatever was typed there. Mounted only while open (see the component).
  const [palette, setPalette] = useState<{ open: boolean; query: string }>({
    open: false,
    query: "",
  });
  const openPalette = useCallback(
    (query: string) => setPalette({ open: true, query }),
    [],
  );
  const closePalette = useCallback(
    () => setPalette({ open: false, query: "" }),
    [],
  );
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!isPaletteShortcut(e)) return;
      e.preventDefault();
      setPalette((p) => ({ open: !p.open, query: "" }));
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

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

      <Sidebar session={session} tenantName={tenantName} onSignOut={signOut} />

      <div className="main-col">
        <Topbar
          session={session}
          tenantName={tenantName}
          onSignOut={signOut}
          onSearch={openPalette}
        />

        <main className="main" id="main">
          {/* Outside the keyed wrapper below, so navigating does not remount it
            and re-ask the server. The licence is a deployment-wide fact and it
            does not change between two clicks. */}
          <AccountBanner account={account} />
          <LicenseBanner />

          {/* A sibling that hides the page rather than a wrapper around it,
            so the route list below keeps its shape. */}
          <AccountGate
            account={account}
            tenantName={tenantName}
            pathname={location.pathname}
          />
          <div
            key={location.pathname}
            hidden={showGate(account, location.pathname)}
          >
            <Routes>
              <Route
                path="/"
                element={<Dashboard onUnauthenticated={onSignedOut} />}
              />
              <Route
                path="/incidents"
                element={
                  <Incidents
                    session={session}
                    onUnauthenticated={onSignedOut}
                  />
                }
              />
              <Route
                path="/approvals"
                element={
                  <Approvals
                    session={session}
                    onUnauthenticated={onSignedOut}
                  />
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
                  <Enrollment
                    session={session}
                    onUnauthenticated={onSignedOut}
                  />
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
                  <Inventory
                    session={session}
                    onUnauthenticated={onSignedOut}
                  />
                }
              />
              <Route
                path="/data-flow"
                element={<DataFlow onUnauthenticated={onSignedOut} />}
              />
              <Route
                path="/my-activity"
                element={
                  <MyActivity
                    session={session}
                    onUnauthenticated={onSignedOut}
                  />
                }
              />
              <Route
                path="/software"
                element={<Software onUnauthenticated={onSignedOut} />}
              />
              <Route
                path="/compliance"
                element={
                  <Compliance
                    session={session}
                    onUnauthenticated={onSignedOut}
                  />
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
                  <Ticketing
                    session={session}
                    onUnauthenticated={onSignedOut}
                  />
                }
              />
              <Route
                path="/settings"
                element={
                  <Settings session={session} onUnauthenticated={onSignedOut} />
                }
              />
              <Route
                path="/workspaces"
                element={<Workspaces onUnauthenticated={onSignedOut} />}
              />
              <Route
                path="/developers"
                element={
                  <Developers
                    session={session}
                    onUnauthenticated={onSignedOut}
                  />
                }
              />
              <Route
                path="/welcome"
                element={
                  <Onboarding
                    session={session}
                    onUnauthenticated={onSignedOut}
                  />
                }
              />
              <Route
                path="/usage"
                element={
                  <Usage session={session} onUnauthenticated={onSignedOut} />
                }
              />
              <Route
                path="/members"
                element={
                  <Members session={session} onUnauthenticated={onSignedOut} />
                }
              />
              <Route
                path="/billing"
                element={
                  <Billing session={session} onUnauthenticated={onSignedOut} />
                }
              />
              <Route
                path="/developers/webhooks"
                element={
                  <WebhooksPage
                    session={session}
                    onUnauthenticated={onSignedOut}
                  />
                }
              />
              <Route path="*" element={<Navigate to="/" replace />} />
              {/* Every role: the bell in the Topbar lands here, and personal
                preferences are each person's own. Only the sidebar entry is
                admin-gated, through the Organization group. */}
              <Route
                path="/notifications"
                element={
                  <Notifications
                    session={session}
                    onUnauthenticated={onSignedOut}
                  />
                }
              />
            </Routes>
          </div>
        </main>
      </div>

      {palette.open ? (
        <CommandPalette
          session={session}
          initialQuery={palette.query}
          onClose={closePalette}
          onSignOut={signOut}
        />
      ) : null}
    </div>
  );
}
