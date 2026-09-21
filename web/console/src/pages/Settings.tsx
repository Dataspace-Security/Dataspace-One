import { useEffect, useState } from "react";
import { KeyRound } from "lucide-react";
import { api, type OIDCConfig, type SessionInfo } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { Loading, Notice, PageHead, ProviderIcon } from "../components/ui";

/**
 * Presets for the identity providers a tenant is most likely to already run:
 * Google Workspace, Microsoft Entra ID, and Okta. Picking one only fills in
 * the issuer field with the shape that provider expects -- it changes
 * nothing about how sign-in is verified, which is entirely go-oidc's
 * discovery and the id_token's own checks, unchanged whichever button was
 * clicked. A tenant on something else picks Generic and pastes their own
 * issuer.
 */
const PRESETS = [
  {
    id: "google",
    label: "Google Workspace",
    issuer: "https://accounts.google.com",
    placeholder: "https://accounts.google.com",
  },
  {
    id: "microsoft",
    label: "Microsoft Entra ID",
    issuer: "https://login.microsoftonline.com/{tenant-id}/v2.0",
    placeholder: "https://login.microsoftonline.com/<your-tenant-id>/v2.0",
  },
  {
    id: "okta",
    label: "Okta",
    issuer: "https://{your-domain}.okta.com",
    placeholder: "https://your-domain.okta.com",
  },
  {
    id: "generic",
    label: "Other / generic OIDC",
    issuer: "",
    placeholder: "https://issuer.example.com",
  },
] as const;

export function Settings({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const isAdmin = session.role === "owner" || session.role === "admin";
  const config = useAsync(() => api.oidcConfig(), [], { onUnauthenticated });

  return (
    <>
      <PageHead
        title="Sign-in settings"
        subtitle="Single sign-on for this organisation — who it trusts, and who it lets in."
      />

      {!isAdmin ? (
        <Notice tone="warning">Only an administrator can change this.</Notice>
      ) : config.loading && !config.data ? (
        <Loading />
      ) : config.error ? (
        <Notice>{config.error}</Notice>
      ) : (
        <SSOCard data={config.data} onSaved={config.reload} />
      )}
    </>
  );
}

function SSOCard({
  data,
  onSaved,
}: {
  data: OIDCConfig | undefined;
  onSaved: () => void;
}) {
  const [preset, setPreset] = useState<(typeof PRESETS)[number]["id"]>(
    data?.provider && data.provider !== "generic" ? data.provider : "generic",
  );
  const [issuer, setIssuer] = useState(data?.issuer ?? "");
  const [clientID, setClientID] = useState(data?.client_id ?? "");
  const [clientSecret, setClientSecret] = useState("");
  const [domains, setDomains] = useState(
    (data?.allowed_domains ?? []).join(", "),
  );
  const [provision, setProvision] = useState(data?.provision_users ?? false);
  const [role, setRole] = useState(data?.default_role || "analyst");
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState<
    { text: string; tone?: "warning" } | undefined
  >();

  // Reset the form to what the server actually has whenever it answers --
  // the same reason WorkingHoursCard does, and doubly important for a
  // secret: this page must never show a client secret typed a moment ago as
  // though it were saved.
  useEffect(() => {
    if (!data) return;
    setIssuer(data.issuer);
    setClientID(data.client_id);
    setDomains(data.allowed_domains.join(", "));
    setProvision(data.provision_users);
    setRole(data.default_role || "analyst");
    if (data.provider && data.provider !== "generic") setPreset(data.provider);
  }, [data]);

  const applyPreset = (id: (typeof PRESETS)[number]["id"]) => {
    setPreset(id);
    const found = PRESETS.find((p) => p.id === id);
    if (found?.issuer) setIssuer(found.issuer);
  };

  const activePreset = PRESETS.find((p) => p.id === preset) ?? PRESETS[3];

  const save = async () => {
    setSaving(true);
    setNote(undefined);
    try {
      if (!issuer.trim().startsWith("https://")) {
        setNote({
          text: "The issuer must be an https:// URL.",
          tone: "warning",
        });
        return;
      }
      if (!clientID.trim() || !clientSecret) {
        setNote({
          text: data?.secret_set
            ? "Client ID and a client secret are required to change the configuration — paste the secret again to update it."
            : "Client ID and client secret are required.",
          tone: "warning",
        });
        return;
      }
      await api.putOIDCConfig({
        issuer: issuer.trim(),
        client_id: clientID.trim(),
        client_secret: clientSecret,
        allowed_domains: domains
          .split(",")
          .map((d) => d.trim())
          .filter(Boolean),
        provision_users: provision,
        default_role: role,
      });
      setClientSecret("");
      setNote({ text: "Saved. Sign-in now uses this identity provider." });
      onSaved();
    } catch (err) {
      setNote({
        text: err instanceof Error ? err.message : "Could not save",
        tone: "warning",
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="card">
      <h2 className="card-title">
        <KeyRound size={16} strokeWidth={2} />
        Single sign-on
      </h2>
      <p className="tile-note" style={{ marginTop: -6, marginBottom: 16 }}>
        Each organisation on this platform brings its own identity provider —
        there is no Dataspace-wide Google or Microsoft account. Register this
        deployment as an OIDC application with your provider first (the redirect
        URI it needs is shown on the sign-in page once this is saved), then fill
        in what it gives you back.
      </p>

      {data?.secret_set ? (
        <Notice>
          Single sign-on is configured
          {data.provider && data.provider !== "generic"
            ? ` for ${PRESETS.find((p) => p.id === data.provider)?.label}`
            : ""}
          . Changing it below replaces the current configuration.
        </Notice>
      ) : null}

      <div className="provider-picker">
        {PRESETS.map((p) => (
          <button
            key={p.id}
            type="button"
            className={
              preset === p.id
                ? "provider-option provider-option-active"
                : "provider-option"
            }
            onClick={() => applyPreset(p.id)}
          >
            <ProviderIcon provider={p.id} size={18} />
            {p.label}
          </button>
        ))}
      </div>

      <div className="field">
        <label htmlFor="sso-issuer">Issuer URL</label>
        <input
          id="sso-issuer"
          className="input"
          value={issuer}
          onChange={(e) => setIssuer(e.target.value)}
          placeholder={activePreset.placeholder}
          autoComplete="off"
        />
      </div>

      <div className="inline-form">
        <div className="field" style={{ margin: 0, flex: 1 }}>
          <label htmlFor="sso-client-id">Client ID</label>
          <input
            id="sso-client-id"
            className="input"
            value={clientID}
            onChange={(e) => setClientID(e.target.value)}
            autoComplete="off"
          />
        </div>
        <div className="field" style={{ margin: 0, flex: 1 }}>
          <label htmlFor="sso-client-secret">
            Client secret{" "}
            {data?.secret_set ? (
              <span className="tile-note" style={{ display: "inline" }}>
                (already set — leave blank to keep it, unless changing it)
              </span>
            ) : null}
          </label>
          <input
            id="sso-client-secret"
            type="password"
            className="input"
            value={clientSecret}
            onChange={(e) => setClientSecret(e.target.value)}
            autoComplete="new-password"
            placeholder={data?.secret_set ? "••••••••" : ""}
          />
        </div>
      </div>

      <div className="field">
        <label htmlFor="sso-domains">
          Allowed email domains <span className="tile-note">(optional)</span>
        </label>
        <input
          id="sso-domains"
          className="input"
          value={domains}
          onChange={(e) => setDomains(e.target.value)}
          placeholder="alpha-bank.example, alpha-bank.co.in"
        />
        <p className="tile-note">
          Comma-separated. Left empty, your identity provider's own judgement is
          enough — useful when the directory it authenticates is already scoped
          to your staff. Set this if the same provider also authenticates
          contractors or a wider population than should reach this console.
        </p>
      </div>

      <label
        className="field"
        style={{
          display: "flex",
          flexDirection: "row",
          alignItems: "center",
          gap: 8,
        }}
      >
        <input
          type="checkbox"
          checked={provision}
          onChange={(e) => setProvision(e.target.checked)}
        />
        Create an account automatically the first time someone signs in
      </label>

      {provision ? (
        <div className="field">
          <label htmlFor="sso-role">Role for new accounts</label>
          <select
            id="sso-role"
            className="select"
            value={role}
            onChange={(e) => setRole(e.target.value)}
          >
            <option value="analyst">Analyst</option>
            <option value="auditor">Auditor</option>
            <option value="admin">Admin</option>
          </select>
        </div>
      ) : null}

      {note ? <Notice tone={note.tone}>{note.text}</Notice> : null}

      <button
        className="button button-primary"
        onClick={save}
        disabled={saving}
        style={{ marginTop: 8 }}
      >
        {saving ? "Saving…" : "Save"}
      </button>
    </div>
  );
}
