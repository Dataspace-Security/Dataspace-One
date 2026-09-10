import { useEffect, useState, type FormEvent } from "react";
import { api, type AuthMethods, type SessionInfo } from "../lib/api";
import { Notice } from "../components/ui";

/**
 * Sign in.
 *
 * Single sign-on is the real path: the browser is redirected to the tenant's
 * identity provider and comes back with a session cookie already set, so
 * nothing here ever touches a credential. The token box only appears when the
 * server tells us the development verifier is enabled — a deployment with real
 * authentication should not be showing a paste-a-token field at all.
 */
export function Login({
  onSignedIn,
}: {
  onSignedIn: (info: SessionInfo) => void;
}) {
  const [methods, setMethods] = useState<AuthMethods | undefined>();
  const [organisation, setOrganisation] = useState("");
  const [token, setToken] = useState("");
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);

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
    api
      .authMethods()
      .then((m) => {
        if (cancelled) return;
        setMethods(m);
        if (m.tenant) setOrganisation(m.tenant);
      })
      .catch(() => {
        // A server that cannot answer still gets a usable form.
        if (!cancelled) setMethods({ oidc: false, dev_token: true });
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const continueWithSSO = (event: FormEvent) => {
    event.preventDefault();
    const slug = organisation.trim();
    if (!slug) {
      setError("Enter your organisation identifier.");
      return;
    }
    // A full navigation, not fetch: the whole point is handing the browser to
    // the identity provider.
    window.location.href =
      `/api/v1/auth/oidc/start?tenant=${encodeURIComponent(slug)}` +
      `&redirect_to=${encodeURIComponent(window.location.pathname)}`;
  };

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

  if (!methods) {
    return <div className="empty">Loading…</div>;
  }

  const knownTenant = Boolean(methods.tenant);

  return (
    <div className="login">
      <div className="card login-card">
        <h1>Dataspace DLP</h1>
        <p className="sub">Sign in to the control plane.</p>

        {error ? <Notice>{error}</Notice> : null}

        {methods.oidc || !knownTenant ? (
          <form onSubmit={continueWithSSO}>
            {!knownTenant ? (
              <div className="field">
                <label htmlFor="organisation">Organisation</label>
                <input
                  id="organisation"
                  className="input"
                  autoFocus
                  autoComplete="organization"
                  value={organisation}
                  onChange={(e) => setOrganisation(e.target.value)}
                  placeholder="your-organisation"
                />
              </div>
            ) : null}

            <button className="button button-primary" type="submit">
              Continue with single sign-on
            </button>
          </form>
        ) : (
          <Notice tone="warning">
            Single sign-on is not configured for this deployment.
          </Notice>
        )}

        {methods.dev_token ? (
          <>
            <div className="divider">
              <span>or</span>
            </div>

            <form onSubmit={signInWithToken}>
              <div className="field">
                <label htmlFor="token">Access token</label>
                <input
                  id="token"
                  className="input"
                  type="password"
                  autoComplete="off"
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder="Paste your access token"
                />
              </div>
              <button className="button" type="submit" disabled={busy}>
                {busy ? "Signing in…" : "Sign in with a token"}
              </button>
            </form>

            <p className="tile-note" style={{ marginTop: 14 }}>
              The token field is a development fallback. It disappears once the
              server is started without <code>-dev-principal</code>.
            </p>
          </>
        ) : null}
      </div>
    </div>
  );
}
