import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { SessionInfo } from "../lib/api";
import { platformApi } from "../lib/platformGaps";

/**
 * The sign-in page's directory form (PRD 16): a username as the directory
 * knows it (asha@corp.example, CORP\asha or asha) and the directory
 * password. What happens next is the same as any other sign-in -- the
 * second-factor step if the workspace asks for one.
 */
export function LdapSignIn({
  organisation,
  knownTenant,
  setOrganisation,
  onSignedIn,
  setError,
}: {
  organisation: string;
  knownTenant: boolean;
  setOrganisation: (o: string) => void;
  onSignedIn: (s: SessionInfo) => void;
  setError: (e: string | undefined) => void;
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      onSignedIn(
        await platformApi.ldapLogin(
          organisation.trim(),
          username.trim(),
          password,
        ),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not sign in");
      setPassword("");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="mt-3 flex flex-col gap-3">
      {!knownTenant ? (
        <div className="field">
          <label htmlFor="ldap-org">Organisation</label>
          <Input
            id="ldap-org"
            value={organisation}
            onChange={(e) => setOrganisation(e.target.value)}
            required
          />
        </div>
      ) : null}
      <div className="field">
        <label htmlFor="ldap-user">Directory username</label>
        <Input
          id="ldap-user"
          autoComplete="username"
          placeholder="you@company.example or DOMAIN\you"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          required
        />
      </div>
      <div className="field">
        <label htmlFor="ldap-password">Directory password</label>
        <Input
          id="ldap-password"
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
        />
      </div>
      <Button
        type="submit"
        disabled={busy || !username.trim() || !password || !organisation.trim()}
      >
        {busy ? "Signing in…" : "Sign in with your directory account"}
      </Button>
    </form>
  );
}
