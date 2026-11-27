import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { useNavigate } from "react-router-dom";
import {
  Fingerprint,
  KeyRound,
  Laptop,
  LifeBuoy,
  Lock,
  Mail,
  ShieldCheck,
} from "lucide-react";
import { api, type AuthMethods, type SessionInfo } from "../lib/api";
import { activeLoginTab, type LoginTab } from "../lib/login";
import { identityApi } from "../lib/identity";
import { takeSignOutNotice } from "../lib/idle";
import { passkeyErrorMessage, webauthnSupported } from "../lib/webauthn";
import { Notice, ProviderIcon } from "../components/ui";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";
import { Input } from "@/components/ui/input";
import { Button, buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";

type Tab = LoginTab;

const PROVIDER_LABEL: Record<string, string> = {
  google: "Google",
  microsoft: "Microsoft",
  okta: "Okta",
  generic: "single sign-on",
};

/** The one-sentence IdP tooltip, by the provider the workspace actually has. */
function providerTooltip(methods: AuthMethods): string {
  const label = PROVIDER_LABEL[methods.oidc_provider ?? ""];
  if (label && label !== "single sign-on")
    return `Signs you in with your ${label} work account.`;
  return "Signs you in with your organisation's identity provider.";
}

/**
 * Sign in.
 *
 * Three independent paths, each shown only when the server says it is
 * available: single sign-on (the real path for a production deployment),
 * an emailed one-time code (a fallback for a user who already has an
 * account but whose organisation has not set up SSO, or who cannot reach
 * it), and a pasted access token (development only — see the note near the
 * bottom of this file). Nothing here ever touches a password: SSO redirects
 * to the identity provider, and the code and the token are both single-use
 * or scoped credentials the server verifies on its own.
 *
 * The brand half is the marketing panel: what the product is and its
 * privacy promise, static and true. The air-gapped deployment needs no
 * network here — the typefaces are bundled (main.tsx's @fontsource
 * imports), so this page works on a machine that cannot reach the internet.
 */
export function Login({
  onSignedIn,
}: {
  onSignedIn: (info: SessionInfo) => void;
}) {
  const [methods, setMethods] = useState<AuthMethods | undefined>();
  const [organisation, setOrganisation] = useState("");
  const [tab, setTab] = useState<Tab>("sso");
  const [error, setError] = useState<string | undefined>();
  // Why the console signed itself out (lib/idle.ts), read once.
  const [signedOutNotice] = useState(takeSignOutNotice);

  // The identity provider redirects failures back here with a message rather
  // than leaving the user staring at JSON with no way back.
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const ssoError = params.get("sso_error");
    if (ssoError) {
      setError(ssoError);
      window.history.replaceState({}, "", window.location.pathname);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    // An invitation links here with ?org=<slug>, so the invitee is not asked
    // a question their invite never told them the answer to. Asking the
    // server about that slug makes it the known tenant: the field is filled
    // and hidden, and the email box is the only thing left to complete.
    const invitedOrg =
      new URLSearchParams(window.location.search).get("org")?.trim() ||
      undefined;
    api
      .authMethods(invitedOrg)
      .then((m) => {
        if (cancelled) return;
        setMethods(m);
        if (m.tenant) setOrganisation(m.tenant);
        if (m.otp_fallback_until && m.email_otp) setTab("otp");
        else if (!m.oidc && !m.saml && m.email_otp) setTab("otp");
        else if (!m.oidc && !m.saml && !m.email_otp && m.dev_token)
          setTab("token");
      })
      .catch(() => {
        // A server that cannot answer still gets a usable form.
        if (!cancelled)
          setMethods({ oidc: false, email_otp: false, dev_token: true });
      });
    return () => {
      cancelled = true;
    };
  }, []);

  if (!methods) {
    return (
      <div className="login">
        <LoginHero />
        <div className="login-card-wrap">
          <div className="card login-card">
            <BlockSkeleton label="Loading sign-in" rows={4} />
          </div>
        </div>
      </div>
    );
  }

  const knownTenant = Boolean(methods.tenant);
  const tabs: { id: Tab; label: string; icon: typeof KeyRound }[] = [
    ...(methods.oidc || methods.saml || !knownTenant
      ? [{ id: "sso" as const, label: "Single sign-on", icon: ShieldCheck }]
      : []),
    ...(methods.email_otp
      ? [{ id: "otp" as const, label: "Email code", icon: Mail }]
      : []),
    ...(methods.dev_token
      ? [{ id: "token" as const, label: "Access token", icon: KeyRound }]
      : []),
  ];
  const activeTab = activeLoginTab(tab, tabs.map((t) => t.id));

  return (
    <div className="login">
      <LoginHero />
      <div className="login-card-wrap">
        <div className="login-brand">
          <span className="brand-mark" aria-hidden="true">
            <ShieldCheck size={22} strokeWidth={2.25} />
          </span>
          DSS ONE
        </div>

        <div className="card login-card">
          <h1>Sign in to DSS ONE</h1>
          <p className="sub">Use your work account to continue.</p>

          {signedOutNotice && !error ? (
            <Notice tone="info">{signedOutNotice}</Notice>
          ) : null}
          {error ? <Notice>{error}</Notice> : null}

          {methods.otp_fallback_until && methods.email_otp ? (
            <Notice tone="warning">
              Single sign-on is being repaired. Everyone can sign in with an
              email code until it is fixed.
            </Notice>
          ) : null}

          {tabs.length > 1 && activeTab !== "recovery" ? (
            <div className="login-tabs" role="tablist">
              {tabs.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  role="tab"
                  aria-selected={activeTab === t.id}
                  className={
                    activeTab === t.id
                      ? "login-tab login-tab-active"
                      : "login-tab"
                  }
                  onClick={() => setTab(t.id)}
                >
                  <t.icon size={14} strokeWidth={2} />
                  {t.label}
                </button>
              ))}
            </div>
          ) : null}

          {activeTab === "sso" ? (
            <SSOTab
              methods={methods}
              knownTenant={knownTenant}
              organisation={organisation}
              setOrganisation={setOrganisation}
              setError={setError}
            />
          ) : null}

          {activeTab === "otp" ? (
            <OTPTab
              knownTenant={knownTenant}
              organisation={organisation}
              setOrganisation={setOrganisation}
              onSignedIn={onSignedIn}
            />
          ) : null}

          {activeTab === "token" ? <TokenTab onSignedIn={onSignedIn} /> : null}

          {methods.passkey &&
          activeTab !== "recovery" &&
          webauthnSupported() ? (
            <PasskeySignIn
              knownTenant={knownTenant}
              organisation={organisation}
              onSignedIn={onSignedIn}
              setError={setError}
            />
          ) : null}

          {activeTab === "recovery" ? (
            <RecoveryTab
              knownTenant={knownTenant}
              organisation={organisation}
              setOrganisation={setOrganisation}
              emailOTP={methods.email_otp}
              onSignedIn={onSignedIn}
              onBack={() => setTab("sso")}
            />
          ) : activeTab === "sso" ? (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className={cn("login-link-button", "w-full")}
              onClick={() => setTab("recovery")}
            >
              <LifeBuoy size={13} strokeWidth={2} />
              Can&rsquo;t sign in with SSO? Owner recovery
            </Button>
          ) : null}
        </div>

        {/* Its own line under the card, not the end of a sentence about
          cookies: for someone arriving to try the product this is the one
          link that matters. */}
        <div className="login-foot">
          {methods.signup ? (
            <p className="login-signup">
              New to DSS ONE?{" "}
              <Link
                to="/signup"
                className={buttonVariants({ variant: "outline", size: "sm" })}
              >
                Create a workspace
              </Link>
            </p>
          ) : null}
          <p className="login-links">
            <Link to="/status" className="linklike">
              Status
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}

/**
 * The left half of the sign-in screen: what the product is, in three facts,
 * for the person who arrived from a bookmark and the one who was just sent
 * the link. Purely presentational; nothing here is fetched or interactive,
 * so it costs nothing while the methods request is in flight.
 */
function LoginHero() {
  return (
    <section className="login-hero" aria-label="About DSS ONE">
      <div className="login-hero-brand">
        <span className="brand-mark login-hero-mark" aria-hidden="true">
          <ShieldCheck size={20} strokeWidth={2.25} />
        </span>
        <span>
          <strong>DSS ONE</strong>
          <span className="login-hero-sub">Data security</span>
        </span>
      </div>
      <div className="login-hero-body">
        <span className="login-hero-eyebrow">Data loss prevention</span>
        <h2>
          Find and stop sensitive data{" "}
          <span className="login-hero-grad">before it leaves.</span>
        </h2>
        <div className="login-hero-facts">
          <div>
            <span className="login-hero-fact-icon" aria-hidden="true">
              <Laptop size={16} />
            </span>
            <span>
              <strong>Checked on the device</strong>
              <em>
                Files are scanned where they are. Their contents are not
                uploaded.
              </em>
            </span>
          </div>
          <div>
            <span className="login-hero-fact-icon" aria-hidden="true">
              <Fingerprint size={16} />
            </span>
            <span>
              <strong>Knows Aadhaar and PAN</strong>
              <em>
                In files, email, USB copies, cloud uploads and AI prompts.
              </em>
            </span>
          </div>
          <div>
            <span className="login-hero-fact-icon" aria-hidden="true">
              <ShieldCheck size={16} />
            </span>
            <span>
              <strong>Watch first, then enforce</strong>
              <em>
                Start in monitor mode; warn or block when a policy is ready.
              </em>
            </span>
          </div>
        </div>
      </div>
      <div className="login-hero-foot">
        <span>
          <Lock size={13} aria-hidden="true" />
          Data stays on your devices; only detections leave.
        </span>
        <span>&copy; {new Date().getFullYear()} Dataspace Security</span>
      </div>
    </section>
  );
}

function SSOTab({
  methods,
  knownTenant,
  organisation,
  setOrganisation,
  setError,
}: {
  methods: AuthMethods;
  knownTenant: boolean;
  organisation: string;
  setOrganisation: (v: string) => void;
  setError: (v: string | undefined) => void;
}) {
  const continueWithSSO = (event: FormEvent) => {
    event.preventDefault();
    const slug = organisation.trim();
    if (!slug) {
      setError("Enter your workspace name or identifier.");
      return;
    }
    // A full navigation, not fetch: the whole point is handing the browser to
    // the identity provider.
    window.location.href =
      `/api/v1/auth/oidc/start?tenant=${encodeURIComponent(slug)}` +
      `&redirect_to=${encodeURIComponent(window.location.pathname)}`;
  };

  // SAML is the same hand-over to the identity provider, through its own
  // start endpoint; failures come back as ?sso_error like OIDC's.
  const continueWithSAML = () => {
    const slug = organisation.trim();
    if (!slug) {
      setError("Enter your workspace name or identifier.");
      return;
    }
    window.location.href =
      `/api/v1/auth/saml/start?tenant=${encodeURIComponent(slug)}` +
      `&redirect_to=${encodeURIComponent(window.location.pathname)}`;
  };

  if (knownTenant && !methods.oidc && !methods.saml) {
    return (
      <Notice tone="warning">
        Single sign-on is not configured for this organisation.
      </Notice>
    );
  }

  const providerLabel = methods.oidc_provider
    ? PROVIDER_LABEL[methods.oidc_provider]
    : undefined;
  const showOIDC = methods.oidc || !knownTenant;

  return (
    <form onSubmit={showOIDC ? continueWithSSO : (e) => e.preventDefault()}>
      {!knownTenant ? (
        <div className="field">
          <label htmlFor="organisation">Organisation</label>
          <Input
            id="organisation"
            autoFocus
            autoComplete="organization"
            value={organisation}
            onChange={(e) => setOrganisation(e.target.value)}
            placeholder="Workspace name, e.g. Acme Bank"
          />
        </div>
      ) : null}

      {showOIDC ? (
        <InfoTooltip text={providerTooltip(methods)}>
          <Button
            className={cn("button-sso idp-btn", "w-full")}
            type="submit"
            variant="secondary"
          >
            {methods.oidc_provider ? (
              <ProviderIcon provider={methods.oidc_provider} size={17} />
            ) : (
              <ShieldCheck size={16} strokeWidth={2} />
            )}
            {providerLabel && providerLabel !== "single sign-on"
              ? `Continue with ${providerLabel}`
              : "Continue with single sign-on"}
          </Button>
        </InfoTooltip>
      ) : null}
      {methods.saml ? (
        <InfoTooltip text="Signs you in through your organisation's SAML service provider.">
          <Button
            className={cn("button-sso idp-btn", "w-full")}
            variant={showOIDC ? "outline" : "secondary"}
            type="button"
            onClick={continueWithSAML}
          >
            <ShieldCheck size={16} strokeWidth={2} />
            Continue with SAML SSO
          </Button>
        </InfoTooltip>
      ) : null}
    </form>
  );
}

/**
 * A discoverable passkey: the browser offers the accounts it holds for this
 * site, so nothing but the workspace is asked for. The passkey is the whole
 * sign-in and its own second factor.
 */
function PasskeySignIn({
  knownTenant,
  organisation,
  onSignedIn,
  setError,
}: {
  knownTenant: boolean;
  organisation: string;
  onSignedIn: (info: SessionInfo) => void;
  setError: (v: string | undefined) => void;
}) {
  const [busy, setBusy] = useState(false);

  const signIn = async () => {
    const slug = organisation.trim();
    if (!knownTenant && !slug) {
      setError("Enter your workspace name or identifier.");
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      onSignedIn(await identityApi.signInWithPasskey(slug));
    } catch (err) {
      setError(passkeyErrorMessage(err));
      setBusy(false);
    }
  };

  return (
    <InfoTooltip text="Offers the accounts this browser holds; the passkey is the whole sign-in.">
      <Button
        type="button"
        variant="outline"
        className={cn("button-sso", "w-full")}
        disabled={busy}
        onClick={() => void signIn()}
      >
        <Fingerprint size={16} strokeWidth={2} />
        {busy ? "Waiting for your passkey…" : "Sign in with a passkey"}
      </Button>
    </InfoTooltip>
  );
}

function OTPTab({
  knownTenant,
  organisation,
  setOrganisation,
  onSignedIn,
}: {
  knownTenant: boolean;
  organisation: string;
  setOrganisation: (v: string) => void;
  onSignedIn: (info: SessionInfo) => void;
}) {
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [sent, setSent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | undefined>();

  const requestCode = async (event: FormEvent) => {
    event.preventDefault();
    const slug = organisation.trim();
    if (!knownTenant && !slug) {
      setNote("Enter your workspace name or identifier.");
      return;
    }
    if (!email.trim()) {
      setNote("Enter your email address.");
      return;
    }
    setBusy(true);
    setNote(undefined);
    try {
      await api.requestOTP(slug, email.trim());
      setSent(true);
      // The server answers the same whether or not the address has an account
      // in that workspace (it must not reveal which addresses do), so this
      // cannot say "sent". It says what was asked for, and what to check when
      // nothing arrives -- the organisation first: a code is only sent when
      // the address belongs to the workspace named here.
      const where = slug ? ` in ${slug}` : "";
      setNote(
        `If ${email.trim()} has an account${where}, a sign-in code is on its way. It expires in 10 minutes. ` +
          `Nothing after a minute? Check that the organisation is your workspace's name or identifier ` +
          `(it is in your invitation email), then your spam folder.`,
      );
    } catch (err) {
      setNote(err instanceof Error ? err.message : "Could not send a code");
    } finally {
      setBusy(false);
    }
  };

  const verify = async (event: FormEvent) => {
    event.preventDefault();
    if (!code.trim() || busy) return;
    setBusy(true);
    setNote(undefined);
    try {
      onSignedIn(
        await api.verifyOTP(organisation.trim(), email.trim(), code.trim()),
      );
    } catch (err) {
      setNote(err instanceof Error ? err.message : "That code did not work");
      setBusy(false);
    }
  };

  // The two steps are keyed so that each is its own <form> element. Unkeyed,
  // React reused one form for both, and "Use a different address" (a plain
  // button) turned into "Email me a code" (a submit button) while its own
  // click was still being handled -- so the browser submitted the form and
  // mailed another code instead of going back.
  if (sent) {
    return (
      <form key="code" onSubmit={verify}>
        {note ? (
          <p className="tile-note" style={{ marginBottom: 12 }}>
            {note}
          </p>
        ) : null}
        <div className="field">
          <label htmlFor="otp-code">6-digit code</label>
          <Input
            id="otp-code"
            className="input login-code-input"
            autoFocus
            inputMode="numeric"
            pattern="[0-9]*"
            maxLength={6}
            autoComplete="one-time-code"
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/[^0-9]/g, ""))}
            placeholder="000000"
          />
        </div>
        <Button variant="default" type="submit" disabled={busy || code.length !== 6}>
          {busy ? "Verifying…" : "Verify and sign in"}
        </Button>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className={cn("login-link-button", "w-full")}
          onClick={() => {
            setSent(false);
            setCode("");
            setNote(undefined);
          }}
        >
          Use a different address
        </Button>
      </form>
    );
  }

  return (
    <form key="address" onSubmit={requestCode}>
      {!knownTenant ? (
        <div className="field">
          <label htmlFor="otp-organisation">Organisation</label>
          <Input
            id="otp-organisation"
            autoComplete="organization"
            value={organisation}
            onChange={(e) => setOrganisation(e.target.value)}
            placeholder="Workspace name, e.g. Acme Bank"
          />
        </div>
      ) : null}
      <div className="field">
        <label htmlFor="otp-email">Email</label>
        <Input
          id="otp-email"
          type="email"
          autoFocus
          autoComplete="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="you@your-organisation.example"
        />
      </div>
      {note ? (
        <p className="tile-note" style={{ marginBottom: 12 }}>
          {note}
        </p>
      ) : null}
      <Button variant="default" type="submit" disabled={busy}>
        <Mail size={16} strokeWidth={2} />
        {busy ? "Sending…" : "Email me a code"}
      </Button>
    </form>
  );
}

function TokenTab({ onSignedIn }: { onSignedIn: (info: SessionInfo) => void }) {
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const signInWithToken = async (event: FormEvent) => {
    event.preventDefault();
    if (!token.trim() || busy) return;

    setBusy(true);
    setError(undefined);
    try {
      onSignedIn(await api.signIn(token.trim()));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not sign in");
      setBusy(false);
    }
  };

  return (
    <>
      <form onSubmit={signInWithToken}>
        <div className="field">
          <label htmlFor="token">Access token</label>
          <Input
            id="token"
            type="password"
            autoComplete="off"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="Paste your access token"
          />
        </div>
        {error ? <Notice>{error}</Notice> : null}
        <Button variant="outline" type="submit" disabled={busy}>
          {busy ? "Signing in…" : "Sign in with a token"}
        </Button>
      </form>
      <p className="tile-note" style={{ marginTop: 14 }}>
        The token field is a development fallback. It disappears once the server
        is started without <code>-dev-principal</code>.
      </p>
    </>
  );
}

/**
 * The SSO break-glass path, owners only. The recovery code was minted when
 * SSO (OIDC or SAML) was configured, or by an owner under Security
 * controls, and shown once; it buys a 60-minute session that is
 * marked in the audit log, enough to fix the identity provider's
 * certificate -- and, if that will take longer, to open email-code sign-in
 * to everyone until it is fixed. Three failures lock the source for 15
 * minutes; the server says how many attempts are left.
 */
function RecoveryTab({
  knownTenant,
  organisation,
  setOrganisation,
  emailOTP,
  onSignedIn,
  onBack,
}: {
  knownTenant: boolean;
  organisation: string;
  setOrganisation: (v: string) => void;
  emailOTP: boolean;
  onSignedIn: (info: SessionInfo) => void;
  onBack: () => void;
}) {
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | undefined>();
  const [session, setSession] = useState<SessionInfo | undefined>();
  const [fallback, setFallback] = useState<string | undefined>();

  const formatCode = (raw: string) => {
    const clean = raw
      .toUpperCase()
      .replace(/[^A-Z0-9]/g, "")
      .slice(0, 12);
    return clean.replace(/(.{4})(?=.)/g, "$1-");
  };
  const complete = /^[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(code);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy || !complete) return;
    if (!knownTenant && !organisation.trim()) {
      setNote("Enter your workspace name or identifier.");
      return;
    }
    if (!email.trim()) {
      setNote("Enter the owner's email address.");
      return;
    }
    setBusy(true);
    setNote(undefined);
    try {
      setSession(await api.recovery(organisation.trim(), email.trim(), code));
    } catch (err) {
      setNote(err instanceof Error ? err.message : "That code did not work");
    } finally {
      setBusy(false);
    }
  };

  const openFallback = async () => {
    setBusy(true);
    setNote(undefined);
    try {
      const r = await api.oidcFallback();
      setFallback(r.otp_fallback_until);
    } catch (err) {
      setNote(
        err instanceof Error ? err.message : "Could not open the fallback",
      );
    } finally {
      setBusy(false);
    }
  };

  if (session) {
    return (
      <div className="login-recovery login-recovery-done">
        <Notice tone="success">
          Signed in as owner with SSO bypassed. This session lasts 60 minutes
          and is marked in the audit log.
        </Notice>
        {fallback ? (
          <Notice tone="warning">
            Everyone can now sign in with an email code until SSO is fixed.
          </Notice>
        ) : null}
        {note ? <Notice tone="warning">{note}</Notice> : null}
        <Button
          type="button"
          onClick={() => {
            onSignedIn(session);
            navigate("/settings/sign-in");
          }}
        >
          Open Sign-in settings to fix the certificate
        </Button>
        {emailOTP && !fallback ? (
          <Button
            variant="outline"
            type="button"
            disabled={busy}
            onClick={openFallback}
          >
            {busy ? "Opening…" : "Fall back to email codes for everyone"}
          </Button>
        ) : null}
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className={cn("login-link-button", "w-full")}
          onClick={() => onSignedIn(session)}
        >
          Continue to the console
        </Button>
      </div>
    );
  }

  return (
    <form className="login-recovery" onSubmit={submit}>
      <p className="eyebrow">Break-glass sign-in · owners only</p>
      <p className="tile-note" style={{ margin: 0 }}>
        The recovery code was shown once when single sign-on (OIDC or SAML) was
        set up, or when an owner created one under Security controls. It signs
        an owner in for 60 minutes without the identity provider.
      </p>
      {!knownTenant ? (
        <div className="field">
          <label htmlFor="recovery-organisation">Organisation</label>
          <Input
            id="recovery-organisation"
            autoComplete="organization"
            value={organisation}
            onChange={(e) => setOrganisation(e.target.value)}
            placeholder="Workspace name, e.g. Acme Bank"
          />
        </div>
      ) : null}
      <div className="field">
        <label htmlFor="recovery-email">Owner email</label>
        <Input
          id="recovery-email"
          type="email"
          autoFocus
          autoComplete="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="owner@your-organisation.example"
        />
      </div>
      <div className="field">
        <label htmlFor="recovery-code">Recovery code</label>
        <Input
          id="recovery-code"
          className="input login-code-input"
          autoComplete="off"
          spellCheck={false}
          value={code}
          onChange={(e) => setCode(formatCode(e.target.value))}
          placeholder="XXXX-XXXX-XXXX"
        />
      </div>
      {note ? <Notice tone="warning">{note}</Notice> : null}
      <Button type="submit" disabled={busy || !complete}>
        {busy ? "Checking…" : "Continue"}
      </Button>
      <Button
        type="button"
        variant="ghost"
        size="sm"
        className={cn("login-link-button", "w-full")}
        onClick={onBack}
      >
        Back to sign-in
      </Button>
    </form>
  );
}
