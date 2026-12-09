import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { LdapSignIn } from "../components/LdapSignIn";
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
  ArrowRight,
} from "lucide-react";
import { api, type AuthMethods, type SessionInfo } from "../lib/api";
import { activeLoginTab, type LoginTab } from "../lib/login";
import { identityApi } from "../lib/identity";
import { takeSignOutNotice } from "../lib/idle";
import { passkeyErrorMessage, webauthnSupported } from "../lib/webauthn";
import { Notice, ProviderIcon, ThemeToggle } from "../components/ui";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";
import { GoogleSignInButton } from "../components/GoogleSignInButton";
import { GoogleWorkspaceChooser } from "../components/GoogleWorkspaceChooser";
import { googleSignInApi } from "../lib/googleSignIn";
import { Input } from "@/components/ui/input";
import { Button, buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import {
  PRIVACY_URL,
  TERMS_URL,
  discoverMethods,
  idpButton,
  ssoHint,
  type AuthMethodsP3,
} from "../lib/api-p3";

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
 * The card shows one thing: a work email and Continue. Continue finds the
 * workspace and either redirects to its identity provider or emails a code.
 * Password, the development token, a passkey, and owner recovery stay
 * behind More options, and only when the server says that door exists.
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
  // The shared "Continue with Google" (lib/googleSignIn.ts): shown only when
  // this deployment has it configured.
  const [sharedGoogle, setSharedGoogle] = useState(false);
  // Back from Google with more than one workspace to pick from.
  const [googleChoosing, setGoogleChoosing] = useState(
    () =>
      new URLSearchParams(window.location.search).get("google_choose") === "1",
  );

  useEffect(() => {
    if (new URLSearchParams(window.location.search).get("google_choose")) {
      window.history.replaceState({}, "", window.location.pathname);
    }
  }, []);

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
    // Asked together, so the shared Google button (which never fails: it
    // answers false) decides the first tab along with the rest.
    Promise.all([api.authMethods(invitedOrg), googleSignInApi.available()])
      .then(([m, google]) => {
        if (cancelled) return;
        setSharedGoogle(google);
        setMethods(m);
        if (m.tenant) setOrganisation(m.tenant);
        if (m.otp_fallback_until && m.email_otp) setTab("otp");
        else if (!m.oidc && !m.saml && m.email_otp) setTab("otp");
        else if (!m.oidc && !m.saml && !m.email_otp && !google && m.dev_token)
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
        <div className="login-card-wrap relative">
          <LoginThemeToggle />
          <div className="card login-card">
            <BlockSkeleton label="Loading sign-in" rows={4} />
          </div>
        </div>
      </div>
    );
  }

  const knownTenant = Boolean(methods.tenant);
  const tabs: { id: Tab; label: string; icon: typeof KeyRound }[] = [
    ...(methods.oidc || methods.saml || !knownTenant || sharedGoogle
      ? [{ id: "sso" as const, label: "Single sign-on", icon: ShieldCheck }]
      : []),
    ...(methods.local_auth
      ? [{ id: "local" as const, label: "Password", icon: KeyRound }]
      : []),
    ...(methods.ldap
      ? [{ id: "ldap" as const, label: "Directory", icon: KeyRound }]
      : []),
    ...(methods.email_otp
      ? [{ id: "otp" as const, label: "Email code", icon: Mail }]
      : []),
    ...(methods.dev_token
      ? [{ id: "token" as const, label: "Access token", icon: KeyRound }]
      : []),
  ];
  const activeTab = activeLoginTab(
    tab,
    tabs.map((t) => t.id),
  );

  return (
    <div className="login">
      <LoginHero />
      <div className="login-card-wrap relative">
        <LoginThemeToggle />
        <div className="login-brand">
          <span className="brand-mark" aria-hidden="true">
            <ShieldCheck size={22} strokeWidth={2.25} />
          </span>
          DSS ONE
        </div>

        <div className="card login-card">
          <h1>Sign in</h1>
          <p className="sub">Enter your work email.</p>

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

          {/* Email first (gaps-p3, GA8): the workspace's own provider
              button when the workspace is known, then the work email, which
              finds the workspace by its verified domain. */}
          {googleChoosing ? (
            <GoogleWorkspaceChooser onBack={() => setGoogleChoosing(false)} />
          ) : activeTab === "sso" || activeTab === "otp" ? (
            <EmailFirst
              sharedGoogle={sharedGoogle}
              methods={methods}
              organisation={organisation}
              setOrganisation={setOrganisation}
              onSignedIn={onSignedIn}
              setError={setError}
            />
          ) : null}

          {activeTab === "local" ? (
            <>
              <LocalPasswordTab onSignedIn={onSignedIn} setError={setError} />
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="mt-2 w-full"
                onClick={() => setTab("sso")}
              >
                Use your work email instead
              </Button>
            </>
          ) : null}

          {activeTab === "ldap" ? (
            <>
              <LdapSignIn
                organisation={organisation}
                knownTenant={knownTenant}
                setOrganisation={setOrganisation}
                onSignedIn={onSignedIn}
                setError={setError}
              />
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="mt-2 w-full"
                onClick={() => setTab("sso")}
              >
                Use your work email instead
              </Button>
            </>
          ) : null}

          {activeTab === "token" ? (
            <>
              <TokenTab onSignedIn={onSignedIn} />
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="mt-2 w-full"
                onClick={() => setTab("sso")}
              >
                Use your work email instead
              </Button>
            </>
          ) : null}

          {methods.ldap && activeTab !== "ldap" && activeTab !== "recovery" ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="mt-2 w-full"
              onClick={() => setTab("ldap")}
            >
              Sign in with your directory account
            </Button>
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
          ) : (
            <MoreOptions
              localAuth={!!methods.local_auth && activeTab !== "local"}
              devToken={!!methods.dev_token && activeTab !== "token"}
              passkey={
                !!methods.passkey && webauthnSupported() ? (
                  <PasskeySignIn
                    knownTenant={knownTenant}
                    organisation={organisation}
                    onSignedIn={onSignedIn}
                    setError={setError}
                  />
                ) : null
              }
              sso={tabs.some((t) => t.id === "sso")}
              emailCode={!!methods.email_otp}
              onLocal={() => setTab("local")}
              onToken={() => setTab("token")}
              onRecovery={() => setTab("recovery")}
            />
          )}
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
          <p className="login-links flex justify-center gap-4">
            <a
              href={PRIVACY_URL}
              className="text-muted-foreground hover:text-foreground"
              target="_blank"
              rel="noopener noreferrer"
            >
              Privacy
            </a>
            <a
              href={TERMS_URL}
              className="text-muted-foreground hover:text-foreground"
              target="_blank"
              rel="noopener noreferrer"
            >
              Terms
            </a>
            <Link
              to="/status"
              className="text-muted-foreground hover:text-foreground"
            >
              Status
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}

/**
 * Everything that is not the work-email path. Closed until asked for, so
 * the card stays one field and one button. Each door is rendered only when
 * this deployment actually has it.
 */
function MoreOptions({
  localAuth,
  devToken,
  passkey,
  sso,
  emailCode,
  onLocal,
  onToken,
  onRecovery,
}: {
  localAuth: boolean;
  devToken: boolean;
  passkey: ReactNode;
  sso: boolean;
  emailCode: boolean;
  onLocal: () => void;
  onToken: () => void;
  onRecovery: () => void;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="mt-[18px] text-[13px]">
      <div className="flex justify-center">
        <button
          type="button"
          aria-expanded={open}
          aria-controls="login-more"
          onClick={() => setOpen((o) => !o)}
          className="rounded-md font-medium text-link hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
        >
          More options
        </button>
      </div>
      {open ? (
        <div id="login-more" className="mt-2.5 flex flex-col gap-2 text-left">
          {localAuth ? (
            <button
              type="button"
              className="font-medium text-link hover:underline"
              onClick={onLocal}
            >
              Sign in with email &amp; password
            </button>
          ) : null}
          {devToken ? (
            <button
              type="button"
              className="font-medium text-link hover:underline"
              title="Development builds only: sign in with an access token."
              onClick={onToken}
            >
              Use an access token
            </button>
          ) : null}
          {passkey}
          {sso ? (
            <button
              type="button"
              className="inline-flex items-center gap-1.5 font-medium text-link hover:underline"
              onClick={onRecovery}
            >
              <LifeBuoy size={13} strokeWidth={2} aria-hidden="true" />
              Owner recovery
            </button>
          ) : null}
          <ul className="flex list-disc flex-col gap-1.5 rounded-[10px] border border-border bg-muted/50 py-3 pr-3.5 pl-7 text-foreground-secondary">
            <li>
              Check the workspace name; your owner or admin can tell you what it
              is.
            </li>
            {emailCode ? (
              <li>
                Codes are sent by email: look in spam, and ask for a new code if
                it stopped working.
              </li>
            ) : null}
            {sso ? (
              <li>
                If the identity provider is down, a workspace owner can still
                get in with Owner recovery and the recovery code.
              </li>
            ) : null}
            <li>
              A new member signs in from their invitation; an owner or admin can
              resend it from Members.
            </li>
            <li>
              The{" "}
              <Link to="/status" className="text-link hover:underline">
                Status
              </Link>{" "}
              page says whether the service is having trouble.
            </li>
          </ul>
        </div>
      ) : null}
    </div>
  );
}

/** Light / dark / system, top-right of the form side (the shell's own
 *  toggle; the choice is stored where the shell reads it). */
function LocalPasswordTab({
  onSignedIn,
  setError,
}: {
  onSignedIn: (s: SessionInfo) => void;
  setError: (e: string | undefined) => void;
}) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const info = await api.localLogin(email.trim(), password);
      onSignedIn(info);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not sign in");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="mt-3 flex flex-col gap-3">
      <div className="field">
        <label htmlFor="local-email">Work email</label>
        <Input
          id="local-email"
          type="email"
          autoComplete="username"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          required
        />
      </div>
      <div className="field">
        <label htmlFor="local-password">Password</label>
        <Input
          id="local-password"
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
        />
      </div>
      <Button type="submit" disabled={busy || !email.trim() || !password}>
        {busy ? "Signing in…" : "Sign in"}
      </Button>
    </form>
  );
}

function LoginThemeToggle() {
  return (
    <div className="absolute top-5 right-5 [&_button]:size-10 [&_button]:rounded-lg [&_button]:bg-intent-neutral [&_button]:text-intent-neutral-foreground">
      <ThemeToggle />
    </div>
  );
}

/**
 * The left half of the sign-in screen: what the product is, for the person
 * who arrived from a bookmark and the one who was just sent the link. Purely
 * presentational; nothing here is fetched or interactive, so it costs
 * nothing while the methods request is in flight.
 *
 * Every line is a product fact: scanning runs in the agent on the device;
 * the detectors include Aadhaar, PAN and exact-match (EDM) datasets; a
 * policy can run in Simulate or Notify before Enforce; and the agent fails open
 * (Bundle.FailOpen defaults to true, ADR-0004), so it never strands a user.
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
        <p className="m-0 max-w-[520px] text-[14.5px] leading-relaxed opacity-75">
          One signed policy, one agent, one console. Enrol a device, publish a
          bundle and watch incidents arrive with an explanation of every point
          in their risk score.
        </p>
        <div className="login-hero-facts">
          <div>
            <span className="login-hero-fact-icon" aria-hidden="true">
              <Laptop size={16} />
            </span>
            <span>
              <strong>Checked on the device</strong>
              <em>
                The agent scans files where they are; nothing is uploaded to be
                scanned.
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
                Run a policy in Simulate or Notify first; it blocks only once
                you set it to Enforce.
              </em>
            </span>
          </div>
        </div>
        {/* The three product facts the console has always led with. */}
        <dl className="m-0 grid grid-cols-3 gap-4 border-t border-white/10 pt-5 dark:border-border">
          {HERO_FACTS.map((f) => (
            <div key={f.eyebrow} className="flex min-w-0 flex-col gap-1">
              <dt className="font-mono text-[11px] uppercase tracking-[0.1em] text-(--hero-a)">
                {f.eyebrow}
              </dt>
              <dd className="m-0 text-[14.5px] font-semibold">{f.value}</dd>
              <dd className="m-0 text-[12.5px] leading-snug opacity-70">
                {f.note}
              </dd>
            </div>
          ))}
        </dl>
      </div>
      <div className="login-hero-foot">
        <span>
          <Lock size={13} aria-hidden="true" />
          Files are scanned on your devices, not uploaded for scanning.
        </span>
        <span>&copy; {new Date().getFullYear()} Dataspace Security</span>
      </div>
    </section>
  );
}

/** The facts row under the proof list (the pre-revamp hero's three facts). */
const HERO_FACTS = [
  {
    eyebrow: "Channels",
    value: "USB · Web · AI",
    note: "uploads, paste, prompts, print",
  },
  {
    eyebrow: "Detectors",
    value: "Aadhaar · PAN · EDM",
    note: "Indian identifier set + exact match",
  },
  {
    eyebrow: "Fail mode",
    value: "Open by design",
    note: "the agent never strands a user",
  },
] as const;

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
    <InfoTooltip text="Your browser offers the passkeys it holds for this site; the passkey is the whole sign-in.">
      <Button
        type="button"
        variant="secondary"
        intent="neutral"
        className={cn("button-sso idp-btn", "w-full")}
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
  startEmail,
  startNote,
  onBack,
}: {
  knownTenant: boolean;
  organisation: string;
  setOrganisation: (v: string) => void;
  onSignedIn: (info: SessionInfo) => void;
  /** Opened at the code step for this address (a code was just sent). */
  startEmail?: string;
  startNote?: string;
  /** "Use a different email" from the code step goes back here. */
  onBack?: () => void;
}) {
  const [email, setEmail] = useState(startEmail ?? "");
  const [code, setCode] = useState("");
  const [sent, setSent] = useState(Boolean(startEmail));
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | undefined>(startNote);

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
            className="input login-code-input h-[46px] rounded-[9px]"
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
        <Button
          variant="default"
          type="submit"
          className="h-[42px] w-full"
          disabled={busy || code.length !== 6}
        >
          {busy ? "Verifying…" : "Verify and sign in"}
        </Button>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className={cn("login-link-button", "w-full")}
          onClick={() => {
            if (onBack) {
              onBack();
              return;
            }
            setSent(false);
            setCode("");
            setNote(undefined);
          }}
        >
          Use a different email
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
            className="h-[42px] rounded-[9px]"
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
        <div className="relative">
          <Mail
            size={16}
            aria-hidden="true"
            className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-muted-foreground"
          />
          <Input
            className="h-[42px] rounded-[9px] pl-[38px]"
            id="otp-email"
            type="email"
            autoFocus
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="you@your-organisation.example"
          />
        </div>
      </div>
      {note ? (
        <p className="tile-note" style={{ marginBottom: 12 }}>
          {note}
        </p>
      ) : null}
      <Button
        variant="default"
        type="submit"
        className="h-[42px] w-full"
        disabled={busy}
      >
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
            className="h-[42px] rounded-[9px]"
            id="token"
            type="password"
            autoComplete="off"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="Paste your access token"
          />
        </div>
        {error ? <Notice>{error}</Notice> : null}
        <Button
          variant="outline"
          type="submit"
          className="h-[42px] w-full"
          disabled={busy}
        >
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
          className="h-[42px] w-full"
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
            className="h-[42px] w-full"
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
            className="h-[42px] rounded-[9px]"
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
          className="h-[42px] rounded-[9px]"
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
          className="input login-code-input h-[46px] rounded-[9px]"
          autoComplete="off"
          spellCheck={false}
          value={code}
          onChange={(e) => setCode(formatCode(e.target.value))}
          placeholder="XXXX-XXXX-XXXX"
        />
      </div>
      {note ? <Notice tone="warning">{note}</Notice> : null}
      <Button
        type="submit"
        className="h-[42px] w-full"
        disabled={busy || !complete}
      >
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

/**
 * Email-first sign-in (signin.md §4.2, gaps-p3 GA8).
 *
 * The provider button shows only for a workspace already known (an
 * invitation's ?org=, a single-workspace deployment, or an address whose
 * domain the workspace verified) and only for the provider it really has.
 * Continue finds the workspace from the address's domain -- the server
 * answers by domain only, never by person -- and goes to its single sign-on,
 * or sends an email code. A domain no workspace verified asks for the
 * workspace name, as the page always has.
 */
function EmailFirst({
  sharedGoogle,
  methods,
  organisation,
  setOrganisation,
  onSignedIn,
  setError,
}: {
  /** The shared Google button is configured on this deployment. */
  sharedGoogle?: boolean;
  methods: AuthMethods;
  organisation: string;
  setOrganisation: (v: string) => void;
  onSignedIn: (info: SessionInfo) => void;
  setError: (v: string | undefined) => void;
}) {
  const [email, setEmail] = useState("");
  const [found, setFound] = useState<AuthMethodsP3 | undefined>(
    methods.tenant ? methods : undefined,
  );
  const [unmatched, setUnmatched] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [codeStep, setCodeStep] = useState<
    { email: string; note: string; slug?: string } | undefined
  >();
  const [lastAsked, setLastAsked] = useState("");

  const tenant = found?.tenant || organisation.trim();
  const known = Boolean(found?.tenant);
  // Known before any address was typed (?org=, or a single workspace): an
  // address never changes the workspace then. Otherwise each new address is
  // asked about afresh.
  const knownFromStart = Boolean(methods.tenant);
  const domain = (found as AuthMethodsP3 | undefined)?.domain;
  const hint =
    found &&
    (found as AuthMethodsP3).discovered &&
    domain &&
    (found.oidc || found.saml)
      ? ssoHint(
          domain,
          found.oidc ? found.oidc_provider : undefined,
          found.email_otp,
          false,
        )
      : undefined;

  const looksLikeEmail = (v: string) =>
    /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v.trim());

  /** Ask which workspace the address's domain belongs to. */
  const discover = async (
    address: string,
  ): Promise<AuthMethodsP3 | undefined> => {
    const a = address.trim().toLowerCase();
    if (!looksLikeEmail(a)) return undefined;
    setLastAsked(a);
    try {
      const m = await discoverMethods(a);
      if (m.discovered && m.tenant) {
        setFound(m);
        setOrganisation(m.tenant);
        setUnmatched(undefined);
        return m;
      }
      if (!knownFromStart) {
        setFound(undefined);
        setUnmatched(m.domain ?? a.split("@")[1]);
      }
      return knownFromStart ? methods : undefined;
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not check that address",
      );
      return undefined;
    }
  };

  const go = (path: "oidc" | "saml", slug: string) => {
    window.location.href =
      `/api/v1/auth/${path}/start?tenant=${encodeURIComponent(slug)}` +
      `&redirect_to=${encodeURIComponent(window.location.pathname)}`;
  };

  const sendCode = async (slug: string, address: string) => {
    await api.requestOTP(slug, address);
    // The server answers the same whether or not the address has an account
    // there, so this cannot say "sent".
    setCodeStep({
      email: address,
      note:
        `If ${address} has an account in ${slug}, a sign-in code is on its way. It expires in 10 minutes. ` +
        (known
          ? "Nothing after a minute? Check your spam folder."
          : "Nothing after a minute? Check that the organisation is your workspace's name or identifier " +
            "(it is in your invitation email), then your spam folder."),
    });
  };

  const onContinue = async (event: FormEvent) => {
    event.preventDefault();
    setError(undefined);
    const address = email.trim().toLowerCase();
    if (!looksLikeEmail(address)) {
      setError("Enter your work email, like you@company.com.");
      return;
    }
    setBusy(true);
    try {
      let m: AuthMethods | undefined = found;
      if (!knownFromStart && address !== lastAsked) m = await discover(address);
      if (!m?.tenant && organisation.trim())
        m = await api.authMethods(organisation.trim());
      const slug = m?.tenant || organisation.trim();
      if (!m || !slug) {
        // No workspace owns the domain and none was typed: the person's own
        // account decides. The server emails a code for their workspace (or
        // a sign-in link where it uses SSO, or a choice when there are
        // several) and answers the same for every address, so the page goes
        // straight to the code.
        await api.requestOTP("", address);
        setCodeStep({
          email: address,
          slug: "",
          note:
            `If ${address} has a DSS ONE account, a sign-in code is on its way (or a sign-in link, ` +
            `if your organisation uses single sign-on). It expires in 10 minutes. ` +
            `Nothing after a minute? Check your spam folder.`,
        });
        setBusy(false);
        return;
      }
      if (m.oidc) return go("oidc", slug);
      if (m.saml) return go("saml", slug);
      if (m.email_otp) {
        await sendCode(slug, address);
        setBusy(false);
        return;
      }
      setError(
        "This workspace has no sign-in method this page can offer. Ask your workspace owner.",
      );
      setBusy(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not continue");
      setBusy(false);
    }
  };

  if (codeStep) {
    return (
      <OTPTab
        knownTenant
        organisation={codeStep.slug ?? tenant}
        setOrganisation={setOrganisation}
        onSignedIn={onSignedIn}
        startEmail={codeStep.email}
        startNote={codeStep.note}
        onBack={() => setCodeStep(undefined)}
      />
    );
  }

  const idp = found?.oidc ? idpButton(found.oidc_provider) : undefined;
  const ownProviderRow = known && (found?.oidc || found?.saml);
  // The shared Google button, unless the workspace's own provider button
  // already says "Continue with Google".
  const showSharedGoogle =
    !!sharedGoogle &&
    !(ownProviderRow && found?.oidc && found.oidc_provider === "google");
  const showProviderRow = ownProviderRow || showSharedGoogle;

  return (
    <div data-testid="email-first">
      {showProviderRow ? (
        <div className="flex flex-col gap-2.5">
          {ownProviderRow && found?.oidc ? (
            <InfoTooltip text={idp ? idp.title : providerTooltip(found)}>
              <Button
                className={cn("button-sso idp-btn", "w-full")}
                type="button"
                variant="outline"
                onClick={() => go("oidc", tenant)}
                data-testid="idp-button"
              >
                {found.oidc_provider ? (
                  <ProviderIcon provider={found.oidc_provider} size={17} />
                ) : (
                  <ShieldCheck size={16} strokeWidth={2} />
                )}
                {idp ? idp.label : "Continue with single sign-on"}
              </Button>
            </InfoTooltip>
          ) : null}
          {ownProviderRow && found?.saml ? (
            <InfoTooltip text="Signs you in through your organisation's SAML identity provider.">
              <Button
                className={cn("button-sso idp-btn", "w-full")}
                variant="outline"
                type="button"
                onClick={() => go("saml", tenant)}
              >
                <ShieldCheck size={16} strokeWidth={2} />
                Continue with SAML SSO
              </Button>
            </InfoTooltip>
          ) : null}
          {showSharedGoogle ? <GoogleSignInButton /> : null}
          <div
            className="my-[22px] flex items-center gap-3 text-xs text-muted-foreground"
            aria-hidden="true"
          >
            <span className="h-px flex-1 bg-border" />
            or
            <span className="h-px flex-1 bg-border" />
          </div>
        </div>
      ) : null}

      <form onSubmit={onContinue}>
        {unmatched && !methods.tenant ? (
          <>
            <p className="tile-note" role="status" style={{ marginBottom: 12 }}>
              We couldn&rsquo;t match {unmatched} to a workspace. Enter your
              workspace name.
            </p>
            <div className="field">
              <label htmlFor="organisation">Organisation</label>
              <Input
                className="h-[42px] rounded-[9px]"
                id="organisation"
                autoComplete="organization"
                value={organisation}
                onChange={(e) => setOrganisation(e.target.value)}
                placeholder="Workspace name, e.g. Acme Bank"
              />
            </div>
          </>
        ) : null}
        <div className="field">
          <label htmlFor="work-email">Work email</label>
          <div className="relative">
            <Mail
              size={16}
              aria-hidden="true"
              className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-muted-foreground"
            />
            <Input
              className="h-[42px] rounded-[9px] pl-[38px]"
              id="work-email"
              type="email"
              autoFocus
              autoComplete="username"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              onBlur={() => {
                const a = email.trim().toLowerCase();
                if (!knownFromStart && looksLikeEmail(a) && a !== lastAsked)
                  void discover(a);
              }}
              placeholder="you@company.com"
            />
          </div>
        </div>
        {hint ? (
          <p
            className="mb-3 flex items-start gap-2 rounded-[9px] bg-tone-info-bg px-3 py-2 text-[12.5px] text-tone-info-fg"
            role="status"
            data-testid="sso-hint"
          >
            <ShieldCheck
              size={14}
              aria-hidden="true"
              className="mt-0.5 shrink-0"
            />
            <span>
              <strong>{hint.split(".")[0]}.</strong>
              {hint.slice(hint.indexOf(".") + 1)}
            </span>
          </p>
        ) : null}
        <InfoTooltip text="Checks how your email domain signs in, then takes you to that sign-in step.">
          <Button
            variant="default"
            type="submit"
            className="h-[42px] w-full"
            disabled={busy}
          >
            {busy ? "Checking…" : "Continue"}
            <ArrowRight size={16} aria-hidden="true" />
          </Button>
        </InfoTooltip>
        {found?.email_otp &&
        (found.oidc || found.saml) &&
        looksLikeEmail(email) ? (
          <button
            type="button"
            className="mt-2 flex w-full justify-center text-[13px] font-medium text-link hover:underline"
            disabled={busy}
            onClick={() => {
              setBusy(true);
              setError(undefined);
              sendCode(tenant, email.trim().toLowerCase())
                .catch((err) =>
                  setError(
                    err instanceof Error
                      ? err.message
                      : "Could not send a code",
                  ),
                )
                .finally(() => setBusy(false));
            }}
          >
            Email me a code instead
          </button>
        ) : null}
      </form>
    </div>
  );
}
