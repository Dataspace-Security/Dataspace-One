import { useState, type FormEvent } from "react";
import { api, type SessionInfo } from "../lib/api";
import { Notice } from "../components/ui";

/**
 * Sign in.
 *
 * The credential is exchanged for an httpOnly session cookie server-side; the
 * console never holds it. When OIDC replaces the development verifier this page
 * becomes a redirect to the identity provider and the session endpoint behind
 * it is unchanged.
 */
export function Login({
  onSignedIn,
}: {
  onSignedIn: (info: SessionInfo) => void;
}) {
  const [token, setToken] = useState("");
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent) => {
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
    <div className="login">
      <form className="card login-card" onSubmit={submit}>
        <h1>Dataspace DLP</h1>
        <p className="sub">Sign in to the control plane.</p>

        {error ? <Notice>{error}</Notice> : null}

        <div className="field">
          <label htmlFor="token">Access token</label>
          <input
            id="token"
            className="input"
            type="password"
            autoComplete="off"
            autoFocus
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="Paste your access token"
          />
        </div>

        <button className="button button-primary" type="submit" disabled={busy}>
          {busy ? "Signing in…" : "Sign in"}
        </button>

        <p className="tile-note" style={{ marginTop: 16 }}>
          Single sign-on is not configured yet. Until it is, this accepts the
          token the server was started with.
        </p>
      </form>
    </div>
  );
}
