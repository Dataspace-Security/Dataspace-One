import { useEffect, useState, type FormEvent } from "react";
import { Fingerprint, ShieldCheck, Smartphone } from "lucide-react";
import { api, ApiError, type SessionInfo } from "../lib/api";
import { hasFactor, identityApi } from "../lib/identity";
import { noteFactorVerified } from "../lib/stepUp";
import { passkeyErrorMessage, webauthnSupported } from "../lib/webauthn";
import { Notice } from "./ui";
import { CodeInput, PasskeyAdd, TotpEnrol } from "./TwoStep";

/**
 * The second-factor gate: shown instead of the console when the workspace
 * requires two-step verification for this person and this session has not
 * passed it yet. The server refuses everything else meanwhile
 * (mfa_required), so nothing behind it is mounted.
 *
 * Someone with a factor is asked for it. Someone without one is walked
 * through adding one -- an authenticator app or a passkey -- which also
 * satisfies this session. Either way the session is fetched again, and the
 * console opens when the server says so.
 */
export function MfaGate({
  session,
  onSession,
  onSignOut,
}: {
  session: SessionInfo;
  onSession: (info: SessionInfo) => void;
  onSignOut: () => void;
}) {
  const mfa = session.mfa;
  const enrolled = hasFactor(mfa);
  // Whether the deployment offers passkeys is in /me/mfa, not the session.
  const [webauthn, setWebauthn] = useState(false);
  useEffect(() => {
    let cancelled = false;
    identityApi
      .mfa()
      .then((m) => {
        if (!cancelled) setWebauthn(m.webauthn);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);
  const passkeysHere = webauthnSupported();

  const [error, setError] = useState<string | undefined>();

  const done = async () => {
    try {
      onSession(await api.session());
    } catch (err) {
      if (err instanceof ApiError && err.isUnauthenticated) onSignOut();
      else setError(err instanceof Error ? err.message : "Could not continue");
    }
  };

  return (
    <div className="login">
      <div className="login-card-wrap" style={{ margin: "0 auto" }}>
        <div className="login-brand">
          <span className="brand-mark" aria-hidden="true">
            <ShieldCheck size={22} strokeWidth={2.25} />
          </span>
          DSS ONE
        </div>
        <div className="card login-card">
          <h1>Two-step verification</h1>
          <p className="sub">
            {enrolled
              ? `Signed in as ${session.email}. Confirm it is you with your second factor.`
              : `Your workspace requires a second factor for ${session.email}. Add one to continue.`}
          </p>
          {error ? <Notice>{error}</Notice> : null}
          {enrolled ? (
            <VerifyFactor
              totp={!!mfa?.totp}
              passkey={(mfa?.passkeys ?? 0) > 0 && passkeysHere}
              onVerified={done}
            />
          ) : (
            <EnrolFactor passkey={webauthn && passkeysHere} onEnrolled={done} />
          )}
          <button
            type="button"
            className="button button-small login-link-button"
            onClick={onSignOut}
          >
            Sign out
          </button>
        </div>
      </div>
    </div>
  );
}

function VerifyFactor({
  totp,
  passkey,
  onVerified,
}: {
  totp: boolean;
  passkey: boolean;
  onVerified: () => void;
}) {
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const verifyCode = async (event: FormEvent) => {
    event.preventDefault();
    if (busy || code.length !== 6) return;
    setBusy(true);
    setError(undefined);
    try {
      noteFactorVerified((await identityApi.verifyTotp(code)).step_up_until);
      onVerified();
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 429
          ? "Too many attempts. Wait a minute and try again."
          : err instanceof Error
            ? err.message
            : "That code did not work",
      );
      setCode("");
    } finally {
      setBusy(false);
    }
  };

  const verifyWithPasskey = async () => {
    setBusy(true);
    setError(undefined);
    try {
      noteFactorVerified((await identityApi.verifyPasskey()).step_up_until);
      onVerified();
    } catch (err) {
      setError(passkeyErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      {error ? <Notice>{error}</Notice> : null}
      {totp ? (
        <form onSubmit={verifyCode}>
          <CodeInput id="gate-code" value={code} onChange={setCode} autoFocus />
          <button
            className="button button-primary"
            type="submit"
            disabled={busy || code.length !== 6}
          >
            {busy ? "Checking…" : "Verify"}
          </button>
        </form>
      ) : null}
      {passkey ? (
        <button
          type="button"
          className={totp ? "button" : "button button-primary"}
          style={totp ? { marginTop: 10 } : undefined}
          disabled={busy}
          onClick={() => void verifyWithPasskey()}
        >
          <Fingerprint size={15} strokeWidth={2} />
          Use a passkey
        </button>
      ) : null}
      {!totp && !passkey ? (
        <Notice tone="warning">
          Your only second factor is a passkey, and this browser cannot use
          passkeys. Sign in from a browser that can, or ask an administrator to
          reset your second factors.
        </Notice>
      ) : null}
    </>
  );
}

function EnrolFactor({
  passkey,
  onEnrolled,
}: {
  passkey: boolean;
  onEnrolled: () => void;
}) {
  const [choice, setChoice] = useState<"totp" | "passkey" | undefined>(
    passkey ? undefined : "totp",
  );

  if (choice === "totp")
    return (
      <TotpEnrol
        onEnrolled={onEnrolled}
        onCancel={passkey ? () => setChoice(undefined) : undefined}
      />
    );
  if (choice === "passkey")
    return (
      <PasskeyAdd onAdded={onEnrolled} onCancel={() => setChoice(undefined)} />
    );
  return (
    <div className="identity-steps">
      <button
        type="button"
        className="button button-primary"
        onClick={() => setChoice("passkey")}
      >
        <Fingerprint size={15} strokeWidth={2} />
        Use a passkey on this device
      </button>
      <button
        type="button"
        className="button"
        onClick={() => setChoice("totp")}
      >
        <Smartphone size={15} strokeWidth={2} />
        Use an authenticator app
      </button>
    </div>
  );
}
