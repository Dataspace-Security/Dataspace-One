import { v2Enabled } from "./lib/v2flag";
import { inboxRedirectFor } from "./lib/requestsInbox";
import { Suspense, useCallback, useEffect, useRef, useState } from "react";
import { lazyPage } from "./lib/lazyPage";
import {
  Navigate,
  Route,
  Routes,
  useLocation,
  useNavigate,
} from "react-router-dom";
import {
  ApiError,
  api,
  type LicenseState,
  type OnboardingState,
  type SessionInfo,
} from "./lib/api";
import { TENANT_RENAMED_EVENT } from "./lib/workspace";
import { shouldOfferWelcome, welcomeOfferedKey } from "./lib/onboarding";
import { PlanContext } from "./components/PlanNotice";
import { RouteTransition } from "./components/RouteTransition";
import { AgentUpdateBanner } from "./components/AgentUpdateBanner";
import { LicenseBanner } from "./components/LicenseBanner";
import { CatalogueStaleBanner } from "./components/CatalogueStaleBanner";
import { ManagedByBanner } from "./components/ManagedByBanner";
import { EmergencyBanner } from "./components/EmergencyStop";
import {
  AccountBanner,
  AccountGate,
  showGate,
  useAccountState,
} from "./components/AccountState";
import { Login } from "./pages/Login";
import { pageTitle } from "./lib/nav";
import { SectionTabs } from "./components/SectionTabs";
import { legacyRedirect } from "./lib/patchLive";
import { Sidebar } from "./components/Sidebar";
import { Topbar } from "./components/Topbar";
import { CommandPalette } from "./components/CommandPalette";
import { isPaletteShortcut } from "./lib/palette";
import { IdentityGuard } from "./components/IdentityGuard";
import { classifySessionError, reconnectingText } from "./lib/sessionCheck";

// Each page is its own chunk, fetched on first visit (lib/lazyPage.ts).
const Dashboard = lazyPage(() => import("./pages/Dashboard"), "Dashboard");
const DataFlow = lazyPage(() => import("./pages/DataFlow"), "DataFlow");
const Devices = lazyPage(() => import("./pages/Devices"), "Devices");
const DeviceDetail = lazyPage(
  () => import("./pages/DeviceDetail"),
  "DeviceDetail",
);
const RemoteSessionPage = lazyPage(
  () => import("./pages/RemoteSession"),
  "RemoteSessionPage",
);
const RemoteSessions = lazyPage(
  () => import("./pages/RemoteSessions"),
  "RemoteSessions",
);
const Enrollment = lazyPage(() => import("./pages/Enrollment"), "Enrollment");
const Events = lazyPage(() => import("./pages/Events"), "Events");
const AllActivity = lazyPage(
  () => import("./pages/AllActivity"),
  "AllActivity",
);
const Incidents = lazyPage(() => import("./pages/Incidents"), "Incidents");
const IncidentDetail = lazyPage(
  () => import("./pages/IncidentDetail"),
  "IncidentDetail",
);
const MyActivity = lazyPage(() => import("./pages/MyActivity"), "MyActivity");
// PRD 39, 40, 4/5: remediation, the self-service portal's requests and
// their queue, insider-risk indicators and timelines.
const MyRequests = lazyPage(() => import("./pages/MyRequests"), "MyRequests");
const ServiceRequests = lazyPage(
  () => import("./pages/ServiceRequests"),
  "ServiceRequests",
);
const Remediation = lazyPage(
  () => import("./pages/Remediation"),
  "Remediation",
);
const Timeline = lazyPage(() => import("./pages/InsiderRisk"), "Timeline");
const EmployeeShell = lazyPage(
  () => import("./components/EmployeeShell"),
  "EmployeeShell",
);
const Requests = lazyPage(() => import("./pages/Requests"), "Requests");
const Policies = lazyPage(() => import("./pages/Policies"), "Policies");
const Datasets = lazyPage(() => import("./pages/Datasets"), "Datasets");
const Fingerprints = lazyPage(
  () => import("./pages/Fingerprints"),
  "Fingerprints",
);
const Classifiers = lazyPage(
  () => import("./pages/Classifiers"),
  "Classifiers",
);
const CustomDetectors = lazyPage(
  () => import("./pages/CustomDetectors"),
  "CustomDetectors",
);
const Inventory = lazyPage(() => import("./pages/Inventory"), "Inventory");
const Fim = lazyPage(() => import("./pages/Fim"), "Fim");
const Baselines = lazyPage(() => import("./pages/Baselines"), "Baselines");
const InfraUpdates = lazyPage(
  () => import("./pages/InfraUpdates"),
  "InfraUpdates",
);
const Notifications = lazyPage(
  () => import("./pages/Notifications"),
  "Notifications",
);
const NotificationSettings = lazyPage(
  () => import("./pages/Notifications"),
  "NotificationSettings",
);
const Status = lazyPage(() => import("./pages/Status"), "Status");
const Trust = lazyPage(() => import("./pages/Trust"), "Trust");
const Billing = lazyPage(() => import("./pages/Billing"), "Billing");
const Members = lazyPage(() => import("./pages/Members"), "Members");
const Usage = lazyPage(() => import("./pages/Usage"), "Usage");
const Siem = lazyPage(() => import("./pages/Siem"), "Siem");
const Ticketing = lazyPage(() => import("./pages/Ticketing"), "Ticketing");
const Playbooks = lazyPage(() => import("./pages/Playbooks"), "Playbooks");
const CleanupConfirm = lazyPage(
  () => import("./pages/CleanupConfirm"),
  "CleanupConfirm",
);
const Audit = lazyPage(() => import("./pages/Audit"), "Audit");
const Compliance = lazyPage(() => import("./pages/Compliance"), "Compliance");
const ReportPacks = lazyPage(
  () => import("./pages/ReportPacks"),
  "ReportPacks",
);
const Reports = lazyPage(() => import("./pages/Reports"), "Reports");
const Insights = lazyPage(() => import("./pages/Insights"), "Insights");
const RetentionSettings = lazyPage(
  () => import("./pages/RetentionSettings"),
  "RetentionSettings",
);
const RiskScoring = lazyPage(
  () => import("./pages/RiskScoring"),
  "RiskScoring",
);
const EmployeeNotice = lazyPage(
  () => import("./pages/EmployeeNotice"),
  "EmployeeNotice",
);
const Rollout = lazyPage(() => import("./pages/Rollout"), "Rollout");
const Releases = lazyPage(() => import("./pages/Releases"), "Releases");
const ReleaseDetail = lazyPage(
  () => import("./pages/ReleaseDetail"),
  "ReleaseDetail",
);
const Software = lazyPage(() => import("./pages/Software"), "Software");
const Scripts = lazyPage(() => import("./pages/Scripts"), "Scripts");
// The approval workflow engine (PRD 17): the unified inbox and the policy
// editor.
const ApprovalInbox = lazyPage(
  () => import("./pages/ApprovalInbox"),
  "ApprovalInbox",
);
const ApprovalPolicies = lazyPage(
  () => import("./pages/ApprovalPolicies"),
  "ApprovalPolicies",
);
// Automation workflows (PRD 18): the builder and runs, and one run's detail.
const Workflows = lazyPage(() => import("./pages/Workflows"), "Workflows");
const WorkflowRun = lazyPage(
  () => import("./pages/WorkflowRun"),
  "WorkflowRun",
);
const SignInSettings = lazyPage(() => import("./pages/Settings"), "Settings");
const SettingsHome = lazyPage(
  () => import("./pages/SettingsHome"),
  "SettingsHome",
);
const DeviceControl = lazyPage(
  () => import("./pages/DeviceControl"),
  "DeviceControl",
);
const Destinations = lazyPage(
  () => import("./pages/Destinations"),
  "Destinations",
);
const Adaptive = lazyPage(() => import("./pages/Adaptive"), "Adaptive");
const Onboarding = lazyPage(() => import("./pages/Onboarding"), "Onboarding");
const Signup = lazyPage(() => import("./pages/Signup"), "Signup");
const Platform = lazyPage(
  () => import("./pages/platform/Platform"),
  "Platform",
);
const Workspaces = lazyPage(() => import("./pages/Workspaces"), "Workspaces");
const Developers = lazyPage(() => import("./pages/Developers"), "Developers");
const Roles = lazyPage(() => import("./pages/Roles"), "Roles");
const ScimGroups = lazyPage(() => import("./pages/ScimGroups"), "ScimGroups");
const BreakGlass = lazyPage(() => import("./pages/BreakGlass"), "BreakGlass");
const JustInTime = lazyPage(() => import("./pages/JustInTime"), "JustInTime");
const SignInHistory = lazyPage(
  () => import("./pages/SignInHistory"),
  "SignInHistory",
);
const OrgStructure = lazyPage(
  () => import("./pages/OrgStructure"),
  "OrgStructure",
);
const BrandingQuotas = lazyPage(
  () => import("./pages/BrandingQuotas"),
  "BrandingQuotas",
);
const IntegrationsHub = lazyPage(
  () => import("./pages/IntegrationsHub"),
  "IntegrationsHub",
);
const SecurityControls = lazyPage(
  () => import("./pages/SecurityControls"),
  "SecurityControls",
);
const Patches = lazyPage(() => import("./pages/patch/Patches"), "Patches");

// Pages added on docs/dss-patcher, loaded the same way.
const EstateCoverage = lazyPage(
  () => import("./pages/EstateCoverage"),
  "EstateCoverage",
);
const PartnerAccess = lazyPage(
  () => import("./pages/PartnerAccess"),
  "PartnerAccess",
);
const DeadLetters = lazyPage(
  () => import("./pages/DeadLetters"),
  "DeadLetters",
);
const RolloutSettings = lazyPage(
  () => import("./pages/RolloutSettings"),
  "RolloutSettings",
);
const RingSizesCard = lazyPage(
  () => import("./pages/RingSizesCard"),
  "RingSizesCard",
);
const AppControl = lazyPage(() => import("./pages/AppControl"), "AppControl");
const DeviceGroups = lazyPage(
  () => import("./pages/DeviceGroups"),
  "DeviceGroups",
);
const Servers = lazyPage(() => import("./pages/Servers"), "Servers");
const OrganizationPage = lazyPage(
  () => import("./pages/OrganizationPage"),
  "OrganizationPage",
);
const FileEncryption = lazyPage(
  () => import("./pages/FileEncryption"),
  "FileEncryption",
);
const ThreatModelPage = lazyPage(
  () => import("./pages/ThreatModel"),
  "ThreatModelPage",
);
const PartnerConsole = lazyPage(
  () => import("./pages/PartnerConsole"),
  "PartnerConsole",
);
const MdmSettings = lazyPage(
  () => import("./pages/MdmSettings"),
  "MdmSettings",
);
const ConnectedTools = lazyPage(
  () => import("./pages/ConnectedTools"),
  "ConnectedTools",
);
const ImagesSettings = lazyPage(
  () => import("./pages/ImagesSettings"),
  "ImagesSettings",
);
const ContainersCloud = lazyPage(
  () => import("./pages/ContainersCloud"),
  "ContainersCloud",
);
const CloudSettings = lazyPage(
  () => import("./pages/CloudSettings"),
  "CloudSettings",
);
const LeaversSettings = lazyPage(
  () => import("./pages/LeaversSettings"),
  "LeaversSettings",
);
const SecretsSettings = lazyPage(
  () => import("./pages/SecretsSettings"),
  "SecretsSettings",
);
const IndexedSettings = lazyPage(
  () => import("./pages/IndexedSettings"),
  "IndexedSettings",
);
const AIHostTiers = lazyPage(
  () => import("./pages/AIHostTiers"),
  "AIHostTiers",
);
const MCPProcesses = lazyPage(
  () => import("./pages/MCPProcesses"),
  "MCPProcesses",
);
const PolicyContextSettings = lazyPage(
  () => import("./pages/PolicyContextSettings"),
  "PolicyContextSettings",
);
const Classification = lazyPage(
  () => import("./pages/Classification"),
  "Classification",
);
const ScreenSample = lazyPage(
  () => import("./pages/ScreenSample"),
  "ScreenSample",
);
const NamesConnectorSettings = lazyPage(
  () => import("./pages/NamesConnectorSettings"),
  "NamesConnectorSettings",
);
const CloudConnectors = lazyPage(
  () => import("./pages/CloudConnectors"),
  "CloudConnectors",
);
const Vulnerabilities = lazyPage(
  () => import("./pages/Vulnerabilities"),
  "Vulnerabilities",
);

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
  // Only a 401 signs out: a rate limit, a server error or a network blip
  // keeps the state and asks again (lib/sessionCheck.ts), with a small
  // "Reconnecting…" notice meanwhile.
  const [reconnecting, setReconnecting] = useState<string | undefined>();
  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const check = (attempt: number) => {
      api
        .session()
        .then((info) => {
          if (cancelled) return;
          setReconnecting(undefined);
          setSession({ status: "in", info });
        })
        .catch((err) => {
          if (cancelled) return;
          const f = classifySessionError(err, attempt);
          if (f.kind === "out") {
            setReconnecting(undefined);
            setSession({ status: "out" });
            return;
          }
          setReconnecting(reconnectingText(f));
          timer = setTimeout(() => check(attempt + 1), f.delayMs);
        });
    };
    check(0);
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, []);

  const signedOut = useCallback(() => setSession({ status: "out" }), []);
  const signedIn = useCallback(
    (info: SessionInfo) => setSession({ status: "in", info }),
    [],
  );

  // The status page is public and stands outside the shell: it renders
  // whether or not there is a session, and before the session check has
  // answered, because the person reading it may be here precisely because
  // sign-in is not working.
  if (location.pathname === "/status") {
    return <Status />;
  }
  // The trust page is public for the same reason: a buyer's reviewer reads
  // it before anyone at their company has an account.
  if (location.pathname === "/trust") {
    return <Trust />;
  }

  // The platform operator console likewise stands outside the workspace shell:
  // its own sign-in and session, never a workspace's. A workspace member who
  // finds it is shown a sign-in only an operator address can pass.
  if (location.pathname === "/platform") {
    return <Platform />;
  }

  // A file owner's clean-up link: public, no session asked for. The token
  // is in the fragment, which never reaches the server.
  if (location.pathname === "/cleanup") {
    return <CleanupConfirm />;
  }

  if (session.status === "loading") {
    return (
      <div className="empty">
        Loading…
        {reconnecting ? (
          <p role="status" aria-live="polite" className="session-reconnecting">
            {reconnecting}
          </p>
        ) : null}
      </div>
    );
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

  // The second-factor gate, the step-up prompt and the idle sign-out.
  return (
    <IdentityGuard
      session={session.info}
      onSession={signedIn}
      onSignedOut={signedOut}
    >
      {session.info.role === "employee" ? (
        // The one role with no admin page: its own header and My activity
        // only (docs/screens/my-activity.md, "Shell decision").
        <EmployeeShell session={session.info} onSignedOut={signedOut} />
      ) : (
        <Shell session={session.info} onSignedOut={signedOut} />
      )}
    </IdentityGuard>
  );
}

/** The key the page transition runs on: the path, except that the policy
 *  list and its editor (/policies, /policies/new, /policies/:id) are one
 *  page, so moving between them keeps the page's loaded reads instead of
 *  remounting it. */
export function transitionKey(pathname: string): string {
  return pathname === "/policies" || pathname.startsWith("/policies/")
    ? "/policies"
    : pathname;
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

  // The tab's title follows the page, so tabs, history and a screen reader's
  // route announcement can tell one page from another.
  useEffect(() => {
    document.title = pageTitle(location.pathname);
  }, [location.pathname]);

  // The first-run checklist's standing, asked once for the roles that can
  // act on it and kept for two readers. The sidebar drops "Get started" when
  // the tenant is set up or this person said "not now" (lib/nav.ts's
  // showsItem). And on arrival: an owner or admin landing on "/" whose
  // tenant has not finished the checklist, and who has not dismissed it, is
  // sent to /welcome -- once per browser session, so a reload never bounces
  // them back, and never from any other page (lib/onboarding.ts's
  // shouldOfferWelcome). The welcome page polls on its own, so this never
  // asks while it is open, and asks again when the person leaves it: that
  // is the one place the answer changes.
  const [onboarding, setOnboarding] = useState<OnboardingState | undefined>();
  const onWelcome = location.pathname === "/welcome";
  const welcomeConsidered = useRef(false);
  useEffect(() => {
    if (session.role !== "owner" && session.role !== "admin") return;
    if (onWelcome) {
      // Being there is as good as having been offered it.
      welcomeConsidered.current = true;
      return;
    }
    let cancelled = false;
    api
      .onboarding()
      .then((state) => {
        if (cancelled) return;
        setOnboarding(state);
        if (welcomeConsidered.current) return;
        welcomeConsidered.current = true;
        if (location.pathname !== "/") return;
        const offeredKey = welcomeOfferedKey(session);
        let offered = false;
        try {
          offered = sessionStorage.getItem(offeredKey) === "1";
        } catch {
          // Storage unavailable: offer at most once per mount instead.
        }
        if (!shouldOfferWelcome(session, state, offered)) return;
        try {
          sessionStorage.setItem(offeredKey, "1");
        } catch {
          // See above.
        }
        navigate("/welcome", { replace: true });
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
    // On arrival and on leaving the welcome page; the path is read inside.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [onWelcome, session.role]);

  // The account's standing (trial, dunning, suspension), polled while the
  // tab is visible; the banner and the gate below both read it.
  const account = useAccountState(onSignedOut);

  // The tenant's display name, for the brand line and the workspace chip.
  // Best effort: the endpoint is for administrators, and everyone else sees
  // their own email in the brand line and the tenant identifier in the chip.
  const [tenantName, setTenantName] = useState<string | undefined>();
  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    // A rate-limited read (429) is asked again after the server's
    // Retry-After, a few times, so a busy minute does not leave the raw
    // tenant id in the workspace chip for the whole session.
    const read = (tries: number) =>
      api
        .tenant()
        .then((t) => {
          if (!cancelled && t.name) setTenantName(t.name);
        })
        .catch((err) => {
          if (cancelled || tries <= 0) return;
          if (err instanceof ApiError && err.status === 429)
            timer = setTimeout(
              () => void read(tries - 1),
              Math.max(1, err.retryAfterSeconds ?? 5) * 1000,
            );
        });
    void read(3);
    // A rename on the Workspaces page shows here at once (Workspaces.tsx).
    const renamed = (e: Event) => {
      const name = (e as CustomEvent<string>).detail;
      if (name) setTenantName(name);
    };
    window.addEventListener(TENANT_RENAMED_EVENT, renamed);
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
      window.removeEventListener(TENANT_RENAMED_EVENT, renamed);
    };
  }, []);

  // The deployment's licence, from the Shell's one call: the sidebar's
  // workspace card reads the seat line off it, and the top bar's pill says
  // which state it runs in. Best effort, like the tenant name.
  const [license, setLicense] = useState<LicenseState | null>(null);
  useEffect(() => {
    let cancelled = false;
    api
      .license()
      .then((s) => {
        if (!cancelled) setLicense(s);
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

      <Sidebar
        session={session}
        tenantName={tenantName}
        onboarding={onboarding}
        products={account.state?.products}
        license={license}
        onSignOut={signOut}
      />

      <div className="main-col">
        <Topbar
          session={session}
          tenantName={tenantName}
          license={license}
          onSignOut={signOut}
          onSearch={openPalette}
        />

        <main className="main" id="main">
          {/* Outside the keyed wrapper below, so navigating does not remount it
            and re-ask the server. The licence is a deployment-wide fact and it
            does not change between two clicks. */}
          <AccountBanner account={account} />
          <LicenseBanner />
          <CatalogueStaleBanner />
          <EmergencyBanner onUnauthenticated={onSignedOut} />
          <ManagedByBanner partnerSession={!!session.partner} />

          {/* A sibling that hides the page rather than a wrapper around it,
            so the route list below keeps its shape. */}
          <AccountGate
            account={account}
            tenantName={tenantName}
            pathname={location.pathname}
          />
          {showGate(account, location.pathname) ? null : (
            <SectionTabs
              role={session.role}
              path={location.pathname}
              nav={{ onboarding, products: account.state?.products }}
              isOwner={session.role === "owner"}
            />
          )}
          <RouteTransition
            routeKey={transitionKey(location.pathname)}
            hidden={showGate(account, location.pathname)}
          >
            <PlanContext.Provider
              value={{
                account: account.state,
                isOwner: session.role === "owner",
              }}
            >
              {/* Inside the provider: the patch half of the strip asks the
                Patcher gate of the account, like the dashboard's patch
                posture. */}
              <AgentUpdateBanner onUnauthenticated={onSignedOut} />
              <Suspense fallback={<PageLoading />}>
                <Routes location={location}>
                  <Route
                    path="/"
                    element={
                      <Dashboard
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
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
                  {/* One incident on its own page; /incidents?id= still opens
                    the queue's panel. */}
                  <Route
                    path="/incidents/:id"
                    element={
                      <IncidentDetail
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  {/* v2 Requests inbox: the four old pages land on the one
                      inbox, first so they win over the old routes below. */}
                  {v2Enabled()
                    ? // Only the pages that are lists. /change-approvals,
                      // /requests, /service-requests and /patches/approvals
                      // are where those requests are decided (the inbox's
                      // decide_at links there), so they stay until the inbox
                      // can decide them itself.
                      ["/approvals", "/my-requests"].map((path) => (
                        <Route
                          key={path}
                          path={path}
                          element={<InboxRedirect />}
                        />
                      ))
                    : null}
                  <Route
                    path="/requests"
                    element={
                      <Requests
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route path="/approvals" element={<ApprovalsRedirect />} />
                  <Route
                    path="/events"
                    element={
                      <Events
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/activity"
                    element={
                      <AllActivity
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/devices"
                    element={
                      <Devices
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  {/* Remote connect: the history, and one session's viewer. */}
                  <Route
                    path="/remote"
                    element={
                      <RemoteSessions
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/remote/:id"
                    element={
                      <RemoteSessionPage
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  {/* Adding devices is the Devices page's own primary action
                    now; the old address lands on the same flow. */}
                  <Route
                    path="/enrollment"
                    element={<Navigate to="/devices/add" replace />}
                  />
                  {/* PRD 33: estate coverage and machines without the agent. */}
                  <Route
                    path="/devices/coverage"
                    element={
                      <EstateCoverage
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/devices/add"
                    element={
                      <Enrollment
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  {/* Device 360: one device on its own page (the Devices
                    drawer stays; "/devices/add" above is a static route
                    and wins over this one). */}
                  <Route
                    path="/devices/:id"
                    element={
                      <DeviceDetail
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  {/* The list, and the policy editor on its own address:
                    /policies/new and /policies/:id (Policies reads which
                    from the path), so an editor link deep-links and
                    survives a reload. */}
                  <Route
                    path="/policies/*"
                    element={
                      <Policies
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  {/* Bundles merged into Policies: publishing and the version
                    history live there now. Old links and bookmarks land on
                    the history. */}
                  <Route
                    path="/bundles"
                    element={<Navigate to="/policies#versions" replace />}
                  />
                  {/* Templates open as the first screen of a new policy. */}
                  <Route
                    path="/policy-templates"
                    element={<Navigate to="/policies/new" replace />}
                  />
                  {/* v2 release model: every change moving to the fleet. */}
                  {v2Enabled() ? (
                    <Route
                      path="/releases"
                      element={<Releases onUnauthenticated={onSignedOut} />}
                    />
                  ) : null}
                  {v2Enabled() ? (
                    <Route
                      path="/releases/:id"
                      element={
                        <ReleaseDetail onUnauthenticated={onSignedOut} />
                      }
                    />
                  ) : null}
                  <Route
                    path="/rollout"
                    element={
                      v2Enabled() ? (
                        <Navigate to="/releases" replace />
                      ) : (
                        <Rollout
                          session={session}
                          onUnauthenticated={onSignedOut}
                        />
                      )
                    }
                  />
                  <Route
                    path="/settings/rollout"
                    element={
                      <RolloutSettings
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  {/* Data types: one library with four tabs. The old pages'
                      addresses land on their tab. */}
                  <Route
                    path="/data-types"
                    element={
                      <Classifiers
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/data-types/fingerprints"
                    element={
                      <Fingerprints
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/data-types/detectors"
                    element={
                      <CustomDetectors
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/data-types/datasets"
                    element={
                      <Datasets
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/classifiers"
                    element={<Navigate to="/data-types" replace />}
                  />
                  <Route
                    path="/fingerprints"
                    element={<Navigate to="/data-types/fingerprints" replace />}
                  />
                  <Route
                    path="/detectors"
                    element={<Navigate to="/data-types/detectors" replace />}
                  />
                  <Route
                    path="/datasets"
                    element={<Navigate to="/data-types/datasets" replace />}
                  />
                  <Route
                    path="/destinations"
                    element={
                      <Destinations
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/device-control"
                    element={
                      <DeviceControl
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/adaptive"
                    element={
                      <Adaptive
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
                    path="/fim"
                    element={
                      <Fim session={session} onUnauthenticated={onSignedOut} />
                    }
                  />
                  <Route
                    path="/baselines"
                    element={
                      <Baselines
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
                    path="/my-requests"
                    element={<MyRequests onUnauthenticated={onSignedOut} />}
                  />
                  <Route
                    path="/service-requests"
                    element={
                      <ServiceRequests
                        onUnauthenticated={onSignedOut}
                        canDecide={session.role !== "auditor"}
                      />
                    }
                  />
                  <Route
                    path="/remediation"
                    element={
                      <Remediation
                        onUnauthenticated={onSignedOut}
                        isAdmin={
                          session.role === "owner" || session.role === "admin"
                        }
                      />
                    }
                  />
                  <Route
                    path="/insider-risk"
                    element={<Navigate to="/activity?view=people" replace />}
                  />
                  <Route
                    path="/timeline"
                    element={<Timeline onUnauthenticated={onSignedOut} />}
                  />
                  <Route
                    path="/software"
                    element={
                      <Software
                        onUnauthenticated={onSignedOut}
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                      />
                    }
                  />
                  <Route
                    path="/vulnerabilities"
                    element={
                      <Vulnerabilities
                        canImport={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/scripts"
                    element={
                      <Scripts
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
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
                    path="/reports"
                    element={
                      <Reports
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/insights"
                    element={
                      <Insights
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/report-packs"
                    element={
                      <ReportPacks
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/retention"
                    element={
                      <RetentionSettings
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/risk-scoring"
                    element={
                      <RiskScoring
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/employee-notice"
                    element={
                      <EmployeeNotice
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/audit"
                    element={
                      <Audit
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/connectors"
                    element={
                      <CloudConnectors
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/saas"
                    element={
                      <NamesConnectorSettings
                        key="saas"
                        kind="saas"
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/vectors"
                    element={
                      <NamesConnectorSettings
                        key="vector"
                        kind="vector"
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/screen"
                    element={
                      <ScreenSample
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/policy-context"
                    element={
                      <PolicyContextSettings
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/classification"
                    element={
                      <Classification
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/mcp"
                    element={
                      <MCPProcesses
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/ai-hosts"
                    element={
                      <AIHostTiers
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/indexed"
                    element={
                      <IndexedSettings
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/secrets"
                    element={
                      <SecretsSettings
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/leavers"
                    element={
                      <LeaversSettings
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/cloud"
                    element={
                      <CloudSettings
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/containers"
                    element={
                      <ContainersCloud onUnauthenticated={onSignedOut} />
                    }
                  />
                  <Route
                    path="/settings/images"
                    element={
                      <ImagesSettings
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  {/* PRD 45: partners. The customer's control over them, and
                      a partner's own customers. */}
                  <Route
                    path="/settings/threat-model"
                    element={
                      <ThreatModelPage onUnauthenticated={onSignedOut} />
                    }
                  />
                  <Route
                    path="/settings/file-encryption"
                    element={
                      <FileEncryption
                        isOwner={session.role === "owner"}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/organization"
                    element={
                      <OrganizationPage onUnauthenticated={onSignedOut} />
                    }
                  />
                  <Route
                    path="/settings/app-control"
                    element={
                      <AppControl
                        canEdit={session.role === "owner"}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/device-groups"
                    element={
                      <DeviceGroups
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/servers"
                    element={
                      <Servers
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/ring-sizes"
                    element={
                      <RingSizesCard
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                      />
                    }
                  />
                  <Route
                    path="/settings/dead-letters"
                    element={<DeadLetters onUnauthenticated={onSignedOut} />}
                  />
                  <Route
                    path="/settings/partner-access"
                    element={
                      <PartnerAccess
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/partner"
                    element={
                      <PartnerConsole
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/integrations/tools"
                    element={
                      <ConnectedTools
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/mdm"
                    element={
                      <MdmSettings
                        canEdit={
                          session.role === "owner" || session.role === "admin"
                        }
                        onUnauthenticated={onSignedOut}
                      />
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
                    path="/playbooks"
                    element={
                      <Playbooks
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  {/* The approval workflow engine (PRD 17). */}
                  <Route
                    path="/approval-inbox"
                    element={
                      <ApprovalInbox
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/approval-policies"
                    element={
                      <ApprovalPolicies
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  {/* Automation workflows (PRD 18). */}
                  <Route
                    path="/workflows"
                    element={
                      <Workflows
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/workflows/runs/:id"
                    element={<WorkflowRun onUnauthenticated={onSignedOut} />}
                  />

                  {/* Settings is one page listing every setting; sign-in
                    settings, which used to be /settings itself, moved under
                    it. */}
                  <Route
                    path="/settings"
                    element={
                      <SettingsHome
                        session={session}
                        nav={{ onboarding, products: account.state?.products }}
                        onSignOut={signOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/sign-in"
                    element={
                      <SignInSettings
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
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
                  {/* Identity administration: the pages stay reachable by
                their paths for every role, as the rest do; the sidebar
                offers them only to the roles that the server's own
                guards admit (an owner or admin for Roles and SCIM
                groups, a decider for the approval queue, and the
                analyst/auditor pair for break-glass) -- the same split
                the Organisation group draws for its own pages. */}
                  <Route
                    path="/roles"
                    element={
                      <Roles
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/scim-groups"
                    element={<ScimGroups onUnauthenticated={onSignedOut} />}
                  />
                  <Route
                    path="/change-approvals"
                    element={<Navigate to="/requests?tab=changes" replace />}
                  />
                  <Route
                    path="/break-glass"
                    element={
                      <BreakGlass
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/access"
                    element={
                      <JustInTime
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/sign-ins"
                    element={
                      <SignInHistory
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/structure"
                    element={
                      <OrgStructure
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/branding"
                    element={
                      <BrandingQuotas
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/integrations"
                    element={
                      <IntegrationsHub
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/settings/security"
                    element={
                      <SecurityControls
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
                      <Usage
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/members"
                    element={
                      <Members
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/billing"
                    element={
                      <Billing
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  {/* Another workspace, from inside this one. The sign-up flow
                creates the tenant and signs this browser into it, so when it
                finishes the cookie names the new tenant and the whole console
                reloads under it, the same as a workspace switch. */}
                  <Route
                    path="/signup"
                    element={
                      <Signup
                        embedded
                        onSignedIn={() =>
                          window.location.assign(import.meta.env.BASE_URL)
                        }
                      />
                    }
                  />
                  {/* The Patcher pillar: one page. The routes exist for every
                tenant -- a route table is not a permission -- but the sidebar
                only offers it when the tenant holds Patcher (lib/nav.ts's
                "patches" gate), the same way other product views are reached
                by path but listed only when entitled. Each tab is its own
                address (/patches/needed, deployments, approvals, automation,
                catalogue); the old sub-pages redirect to the tab that holds
                what they showed. */}
                  <Route
                    path="/patches"
                    element={<Navigate to="/patches/needed" replace />}
                  />
                  {/* Infrastructure updates (PRD 7.10-7.16): one tab per kind
                of infrastructure; listed with Patches under the same
                Patcher gate. */}
                  <Route
                    path="/infrastructure"
                    element={<Navigate to="/infrastructure/database" replace />}
                  />
                  <Route
                    path="/infrastructure/:tab"
                    element={
                      <InfraUpdates
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/patches/approvals"
                    element={<Navigate to="/requests?tab=patches" replace />}
                  />
                  <Route
                    path="/patches/:tab"
                    element={
                      <Patches
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  {(
                    [
                      "catalog",
                      "approve",
                      "deploy",
                      "exposure",
                      "library",
                      "imports",
                      "windows",
                      "exceptions",
                    ] as const
                  ).map((view) => (
                    <Route
                      key={view}
                      path={`/patches/${view}`}
                      element={<Navigate to={legacyRedirect(view)} replace />}
                    />
                  ))}
                  {/* Every role: the bell in the Topbar lands here, and personal
                preferences are each person's own. Only the sidebar entry is
                admin-gated, through the Organization group. */}
                  <Route
                    path="/notifications/settings"
                    element={
                      <NotificationSettings
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route
                    path="/notifications"
                    element={
                      <Notifications
                        session={session}
                        onUnauthenticated={onSignedOut}
                      />
                    }
                  />
                  <Route path="*" element={<Navigate to="/" replace />} />
                </Routes>
              </Suspense>
            </PlanContext.Provider>
          </RouteTransition>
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

/** An old requests page's address, sent to the matching filtered view of
 *  the inbox. What was already in the query (an id, a filter) is kept. */
function InboxRedirect() {
  const { pathname, search } = useLocation();
  return (
    <Navigate
      to={inboxRedirectFor(pathname, search) ?? "/approval-inbox"}
      replace
    />
  );
}

function ApprovalsRedirect() {
  const { search } = useLocation();
  return <Navigate to={`/requests${search}`} replace />;
}

/** What shows while a page's chunk downloads: the shell stays, only the
 *  page area waits. Said in words for screen readers, not just a spinner. */
export function PageLoading() {
  return (
    <div className="empty" role="status" aria-live="polite">
      Loading…
    </div>
  );
}
