import { useEffect, useState, type FormEvent } from "react";
import { Bot, KeyRound, Monitor, Users as UsersIcon } from "lucide-react";
import {
  api,
  type CreatedServiceAccountToken,
  type OIDCConfig,
  type ServiceAccount,
  type ServiceAccountToken,
  type SessionInfo,
  type SessionListEntry,
  type Tenant,
} from "../lib/api";
import { Link } from "react-router-dom";
import { absoluteTime, describeUserAgent, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  ConfirmButton,
  EmptyState,
  Loading,
  Notice,
  PageHead,
  ProviderIcon,
  Segmented,
} from "../components/ui";
import { PlanNotice } from "../components/PlanNotice";
import { heldAccountMessage, heldPartMessage } from "../lib/api-p8";
import { TwoStepCard } from "../components/TwoStep";
import { SamlCard } from "../components/SamlCard";
import { InfoTooltip } from "../components/InfoTooltip";
import { GoogleSignInCard } from "../components/GoogleSignInCard";
import { SupportAccessCard } from "../components/SupportAccess";
import { identityApi, type WorkspaceSession } from "../lib/identity";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";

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
  // The workspace's sign-in (OIDC and SAML) is the owner's: the server
  // refuses an admin's save or removal (403), so an admin is shown what is
  // configured, not a form they would fill in only to be refused.
  const isOwner = session.role === "owner";
  const config = useAsync(() => api.oidcConfig(), [], { onUnauthenticated });
  const tenant = useAsync(() => api.tenant(), [], { onUnauthenticated });

  return (
    <>
      <PageHead
        title="Sign-in settings"
        subtitle="Single sign-on for this organisation — who it trusts, and who it lets in — and your own second factors and sessions."
      />
      <PlanNotice feature="sso" />

      <div className="split-layout split-layout-wide-aside">
        <div className="split-main">
          {!isAdmin ? (
            <Notice tone="warning">
              Only the workspace owner can change sign-in.
            </Notice>
          ) : config.loading && !config.data ? (
            <Loading />
          ) : config.error ? (
            <Notice>{config.error}</Notice>
          ) : isOwner ? (
            <SSOCard data={config.data} onSaved={config.reload} />
          ) : (
            <OwnerOnlySignIn data={config.data} />
          )}
          {isOwner ? <SamlCard onUnauthenticated={onUnauthenticated} /> : null}
          {isAdmin ? <GoogleSignInCard onUnauthenticated={onUnauthenticated} /> : null}
        </div>

        <div className="split-aside">
          <TwoStepCard onUnauthenticated={onUnauthenticated} />

          <UsersCard
            tenant={tenant.data}
            onUnauthenticated={onUnauthenticated}
          />

          <SessionsCard
            isAdmin={isAdmin}
            onUnauthenticated={onUnauthenticated}
          />

          <SupportAccessCard
            isOwner={isOwner}
            onUnauthenticated={onUnauthenticated}
          />

          <ServiceAccountsCard
            isAdmin={isAdmin}
            onUnauthenticated={onUnauthenticated}
          />
        </div>
      </div>
    </>
  );
}

/**
 * Who has a console account lives on its own page now -- Members, where
 * roles are changed, people invited, suspended and removed. This card is
 * the signpost: a count and a link, so the Settings page keeps the one
 * fact it used to show without duplicating a table that has an editor
 * elsewhere.
 */
function UsersCard({
  tenant,
  onUnauthenticated,
}: {
  tenant: Tenant | undefined;
  onUnauthenticated: () => void;
}) {
  const users = useAsync(() => api.users(), [], { onUnauthenticated });
  const rows = users.data ?? [];

  return (
    <div className="card" style={{ marginTop: 20 }}>
      <h2 className="card-title">
        <UsersIcon size={16} strokeWidth={2} />
        Members
        {tenant ? (
          <span className="muted" style={{ fontWeight: 400, fontSize: 13 }}>
            · {tenant.name} (
            {tenant.edition === "private" ? "private edition" : "SaaS"})
          </span>
        ) : null}
      </h2>
      <p className="tile-note" style={{ marginTop: -6, marginBottom: 12 }}>
        {users.loading && !users.data
          ? "Counting…"
          : users.error
            ? users.error
            : `${rows.length} human account${rows.length === 1 ? "" : "s"} on this tenant. Roles, invitations, suspensions and removals are managed on the Members page.`}
      </p>
      <Link className={buttonVariants({ variant: "outline", size: "sm" })} to="/members">
        Manage members →
      </Link>
    </div>
  );
}

/**
 * Every sign-in the caller's own account currently has open -- what
 * sessions_user_idx (tenant_id, user_id, created_at desc) existed to answer
 * and nothing read until now. Self-service and role-gate-free like
 * MyActivity: a user managing their own sessions is reading their own
 * history, not anyone else's, and there is no id here worth hiding from the
 * account it belongs to.
 */
function SessionsCard({
  isAdmin,
  onUnauthenticated,
}: {
  isAdmin: boolean;
  onUnauthenticated: () => void;
}) {
  // Owners and admins can also see -- and end -- everyone's sessions, for
  // the laptop left signed in or the account under suspicion.
  const [scope, setScope] = useState<"mine" | "all">("mine");
  const sessions = useAsync(() => api.sessions(), [], { onUnauthenticated });
  const [error, setError] = useState<string | undefined>();
  const [revoking, setRevoking] = useState<string | undefined>();

  const revoke = async (id: string) => {
    setError(undefined);
    setRevoking(id);
    try {
      await api.revokeSession(id);
      sessions.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not end that session",
      );
    } finally {
      setRevoking(undefined);
    }
  };

  const [endingOthers, setEndingOthers] = useState(false);
  const [endedNote, setEndedNote] = useState<string | undefined>();
  const revokeOthers = async () => {
    setError(undefined);
    setEndedNote(undefined);
    setEndingOthers(true);
    try {
      const r = await api.revokeOtherSessions();
      setEndedNote(
        `Signed out ${r.sessions_ended} other ${r.sessions_ended === 1 ? "session" : "sessions"}. This one stays signed in. Written to the audit log.`,
      );
      sessions.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not sign out the other sessions",
      );
    } finally {
      setEndingOthers(false);
    }
  };

  const rows = sessions.data ?? [];
  const others = rows.filter((r) => !r.current).length;

  return (
    <div className="card" style={{ marginTop: 20 }}>
      <h2 className="card-title">
        <Monitor size={16} strokeWidth={2} />
        Active sessions
      </h2>
      <p className="tile-note" style={{ marginTop: -6, marginBottom: 16 }}>
        {scope === "all"
          ? "Every live sign-in in this workspace. Ending one signs that browser out at its next request."
          : "Everywhere your own account is currently signed in. If you see one you do not recognise, end it here -- the sign-in it came from cannot be undone, but the session itself can."}
      </p>

      {isAdmin ? (
        <div style={{ marginBottom: 12 }}>
          <Segmented<"mine" | "all">
            kind="tabs"
            label="Whose sessions"
            value={scope}
            onChange={setScope}
            options={[
              { value: "mine", label: "Yours" },
              { value: "all", label: "Everyone in this workspace" },
            ]}
          />
        </div>
      ) : null}

      {error ? <Notice>{error}</Notice> : null}
      {endedNote && scope === "mine" ? <Notice tone="success">{endedNote}</Notice> : null}

      {scope === "mine" && others > 0 ? (
        <div style={{ marginBottom: 12, display: "flex", justifyContent: "flex-end" }}>
          <InfoTooltip
            text={`Ends your ${others} other ${others === 1 ? "session" : "sessions"} at once; this browser stays signed in.`}
          >
            <span>
              <ConfirmButton
                label="Sign out all other sessions"
                armedLabel={`Sign out ${others} ${others === 1 ? "session" : "sessions"}`}
                disabled={endingOthers}
                onConfirm={() => void revokeOthers()}
              />
            </span>
          </InfoTooltip>
        </div>
      ) : null}

      {scope === "all" ? (
        <WorkspaceSessions onUnauthenticated={onUnauthenticated} />
      ) : sessions.loading && !sessions.data ? (
        <Loading />
      ) : sessions.error ? (
        <Notice>{sessions.error}</Notice>
      ) : rows.length === 0 ? (
        <EmptyState>No active sessions.</EmptyState>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Device / browser</th>
              <th>IP address</th>
              <th>Last active</th>
              <th>Signed in</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.map((entry: SessionListEntry) => (
              <tr key={entry.id}>
                <td title={entry.user_agent}>
                  {entry.user_agent ? describeUserAgent(entry.user_agent) : "—"}
                  {entry.current ? (
                    <div className="tile-note" style={{ margin: 0 }}>
                      this session
                    </div>
                  ) : null}
                </td>
                <td className="muted">{entry.ip || "—"}</td>
                <td className="muted" title={absoluteTime(entry.last_seen_at)}>
                  {relativeTime(entry.last_seen_at)}
                </td>
                <td className="muted" title={absoluteTime(entry.created_at)}>
                  {relativeTime(entry.created_at)}
                </td>
                <td>
                  {entry.current ? null : (
                    <button
                      className={buttonVariants({ variant: "outline", size: "sm" })}
                      onClick={() => revoke(entry.id)}
                      disabled={revoking === entry.id}
                    >
                      {revoking === entry.id ? "Ending…" : "End session"}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

/** Every live session in the workspace, for an owner or admin. */
function WorkspaceSessions({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const sessions = useAsync(() => identityApi.allSessions(), [], {
    onUnauthenticated,
  });
  const [error, setError] = useState<string | undefined>();
  const [revoking, setRevoking] = useState<string | undefined>();

  const revoke = async (id: string) => {
    setError(undefined);
    setRevoking(id);
    try {
      await api.revokeSession(id);
      sessions.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not end that session",
      );
    } finally {
      setRevoking(undefined);
    }
  };

  const rows = sessions.data ?? [];
  if (sessions.loading && !sessions.data) return <Loading />;
  if (sessions.error && !sessions.data)
    return <Notice>{sessions.error}</Notice>;
  if (rows.length === 0) return <EmptyState>No active sessions.</EmptyState>;

  return (
    <>
      {error ? <Notice>{error}</Notice> : null}
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Person</th>
              <th>Device / browser</th>
              <th>IP address</th>
              <th>Last active</th>
              <th>Signed in</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.map((entry: WorkspaceSession) => (
              <tr key={entry.id}>
                <td>
                  {entry.email}
                  {entry.current ? (
                    <div className="tile-note" style={{ margin: 0 }}>
                      this session
                    </div>
                  ) : null}
                </td>
                <td className="muted" title={entry.user_agent}>
                  {entry.user_agent ? describeUserAgent(entry.user_agent) : "—"}
                </td>
                <td className="muted">{entry.ip || "—"}</td>
                <td className="muted" title={absoluteTime(entry.last_seen_at)}>
                  {relativeTime(entry.last_seen_at)}
                </td>
                <td className="muted" title={absoluteTime(entry.created_at)}>
                  {relativeTime(entry.created_at)}
                </td>
                <td>
                  {entry.current ? null : (
                    <ConfirmButton
                      className={buttonVariants({ variant: "outline", size: "sm" })}
                      label={revoking === entry.id ? "Ending…" : "Revoke"}
                      armedLabel="Confirm revoke"
                      disabled={revoking === entry.id}
                      onConfirm={() => void revoke(entry.id)}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

/**
 * What an admin sees in place of the sign-in forms: whether single sign-on is
 * configured, and who can change it. Read-only -- no fields, no Save -- because
 * the server accepts a sign-in save or removal from the owner alone.
 */
function OwnerOnlySignIn({ data }: { data: OIDCConfig | undefined }) {
  const provider =
    data?.provider && data.provider !== "generic"
      ? PRESETS.find((p) => p.id === data.provider)?.label
      : undefined;
  return (
    <section className="card" aria-labelledby="sso-readonly-title">
      <h2 className="card-title" id="sso-readonly-title">
        Single sign-on
      </h2>
      <p className="muted">
        {data?.secret_set
          ? `Single sign-on is configured${provider ? ` for ${provider}` : ""}${data.issuer ? ` (${data.issuer})` : ""}.`
          : "Single sign-on is not configured."}
      </p>
      <Tooltip>
        <TooltipTrigger asChild>
          <p className="tile-note" tabIndex={0}>
            Only the workspace owner can change sign-in.
          </p>
        </TooltipTrigger>
        <TooltipContent>
          Changing or removing the identity provider decides who can sign in as
          anyone, the owner included, so the server accepts it from the owner
          alone.
        </TooltipContent>
      </Tooltip>
    </section>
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
  // The break-glass recovery code the server mints on every save. Shown
  // once, here, and never readable again -- the same handling an
  // enrollment token's plaintext gets.
  const [recoveryCode, setRecoveryCode] = useState<string | undefined>();

  // Reset the form to what the server actually has whenever it answers --
  // the same reason WorkingHoursCard does, and doubly important for a
  // secret: this page must never show a client secret typed a moment ago as
  // though it were saved.
  useEffect(() => {
    if (!data) return;
    setIssuer(data.issuer);
    setClientID(data.client_id);
    setDomains((data.allowed_domains ?? []).join(", "));
    setProvision(data.provision_users);
    setRole(data.default_role || "analyst");
    if (data.provider && data.provider !== "generic") setPreset(data.provider);
  }, [data]);

  const applyPreset = (id: (typeof PRESETS)[number]["id"]) => {
    setPreset(id);
    const found = PRESETS.find((p) => p.id === id);
    if (found?.issuer) setIssuer(found.issuer);
    // A preset with no issuer (generic OIDC) clears the one the previous
    // preset filled in; an issuer the owner typed themselves stays.
    else if (PRESETS.some((p) => p.issuer && p.issuer === issuer.trim()))
      setIssuer("");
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
      const saved = (await api.putOIDCConfig({
        issuer: issuer.trim(),
        client_id: clientID.trim(),
        client_secret: clientSecret,
        allowed_domains: domains
          .split(",")
          .map((d) => d.trim())
          .filter(Boolean),
        provision_users: provision,
        default_role: role,
      })) as { configured: true; recovery_code?: string; pending_approval?: unknown };
      setClientSecret("");
      setRecoveryCode(saved.recovery_code);
      // M1: an Owner or Admin default role waits for a second person; the
      // rest of the save applied.
      const held = heldPartMessage(saved);
      setNote(
        held
          ? { text: held, tone: "warning" }
          : { text: "Saved. Sign-in now uses this identity provider." },
      );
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

  const remove = async () => {
    setNote(undefined);
    try {
      await api.deleteOIDCConfig();
      setRecoveryCode(undefined);
      setNote({ text: "Single sign-on was removed. People sign in with email codes, passkeys or SAML." });
      onSaved();
    } catch (err) {
      setNote({
        text: err instanceof Error ? err.message : "Could not remove",
        tone: "warning",
      });
    }
  };

  return (
    <div className="card">
      <h2 className="card-title">
        <KeyRound size={16} strokeWidth={2} />
        Single sign-on
      </h2>
      <p className="tile-note" style={{ marginTop: -6, marginBottom: 16 }}>
        Your organisation brings its own identity provider here. The only
        Dataspace-wide option is the shared Sign in with Google button (its
        card is below), when this deployment offers it and the workspace turns
        it on; there is no Dataspace-wide Microsoft account. Register this
        deployment as an OIDC application with your provider first (the redirect
        URI it needs is shown on the sign-in page once this is saved), then fill
        in what it gives you back.
      </p>

      {recoveryCode ? (
        <div className="notice notice-warning account-recovery-code">
          <strong>Owner recovery code — shown once.</strong> If this identity
          provider ever stops signing people in, an owner can use it at
          &ldquo;Can&rsquo;t sign in with SSO?&rdquo; on the sign-in page for a
          60-minute break-glass session. Store it with your other break-glass
          secrets; saving this form again replaces it. Your previous recovery
          code no longer works.
          <code className="secret">{recoveryCode}</code>
          <button
            type="button"
            className={buttonVariants({ variant: "outline", size: "sm" })}
            onClick={() => setRecoveryCode(undefined)}
          >
            I have stored it
          </button>
        </div>
      ) : null}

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
        <Input
          id="sso-issuer"
          value={issuer}
          onChange={(e) => setIssuer(e.target.value)}
          placeholder={activePreset.placeholder}
          autoComplete="off"
        />
      </div>

      <div className="inline-form">
        <div className="field" style={{ margin: 0, flex: 1 }}>
          <label htmlFor="sso-client-id">Client ID</label>
          <Input
            id="sso-client-id"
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
          <Input
            id="sso-client-secret"
            type="password"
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
        <Input
          id="sso-domains"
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
          <Select
            value={role}
            onValueChange={(v) => setRole(v)}
          >
            <SelectTrigger id="sso-role">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="analyst">
                Analyst
              </SelectItem>
              <SelectItem value="auditor">
                Auditor
              </SelectItem>
              <SelectItem value="admin">
                Admin
              </SelectItem>
              <SelectItem value="employee">
                Employee (My activity only)
              </SelectItem>
            </SelectContent>
          </Select>
        </div>
      ) : null}

      {note ? <Notice tone={note.tone}>{note.text}</Notice> : null}

      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 8 }}>
        <button
          className={buttonVariants({ variant: "default" })}
          onClick={save}
          disabled={saving}
        >
          {saving ? "Saving…" : "Save"}
        </button>
        {data?.issuer ? (
          <InfoTooltip text="Takes this identity provider off sign-in after you confirm it's you; it is recorded in the Audit log.">
            <span>
              <ConfirmButton
                className={buttonVariants({ variant: "outline" })}
                label="Remove single sign-on"
                armedLabel="Confirm remove"
                onConfirm={() => void remove()}
              />
            </span>
          </InfoTooltip>
        ) : null}
      </div>
    </div>
  );
}

/**
 * Service accounts: a scoped, rotatable identity for a script or integration
 * to authenticate as -- what closed the gap that
 * cmd/dssone-server/main.go's buildVerifier left, where a production deployment
 * with no dev token configured had nothing a bearer credential could ever
 * verify against.
 *
 * One account can hold more than one token at once, so each row expands into
 * its own token list rather than the account and its credential being the
 * same thing the way an enrollment token is.
 */
function ServiceAccountsCard({
  isAdmin,
  onUnauthenticated,
}: {
  isAdmin: boolean;
  onUnauthenticated: () => void;
}) {
  const accounts = useAsync(() => api.serviceAccounts(), [], {
    onUnauthenticated,
  });
  const [error, setError] = useState<string | undefined>();
  const [creating, setCreating] = useState(false);
  const [expanded, setExpanded] = useState<string | undefined>();

  const create = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (creating) return;
    const element = event.currentTarget;
    const form = new FormData(element);

    setCreating(true);
    setError(undefined);
    try {
      const sa = await api.createServiceAccount({
        email: String(form.get("email") ?? ""),
        display_name: String(form.get("display_name") ?? ""),
        role: String(form.get("role") ?? "analyst"),
      });
      element.reset();
      // M1: an Owner or Admin service account waits for a second person.
      const held = heldAccountMessage(sa);
      if (held) {
        setError(held);
        return;
      }
      accounts.reload();
      setExpanded(sa.id);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not create service account",
      );
    } finally {
      setCreating(false);
    }
  };

  const disable = async (id: string) => {
    setError(undefined);
    try {
      await api.disableServiceAccount(id);
      accounts.reload();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Could not disable service account",
      );
    }
  };

  const rows = accounts.data ?? [];

  return (
    <div className="card" style={{ marginTop: 20 }}>
      <h2 className="card-title">
        <Bot size={16} strokeWidth={2} />
        Service accounts
      </h2>
      <p className="tile-note" style={{ marginTop: -6, marginBottom: 16 }}>
        A scoped, rotatable identity for a script or integration to authenticate
        as — not a human, and not the development token. An account can hold
        more than one token: mint the replacement before revoking the one it
        replaces, so rotation never leaves a gap.
      </p>

      {error ? <Notice tone="warning">{error}</Notice> : null}

      {isAdmin ? (
        <form onSubmit={create} style={{ marginBottom: 16 }}>
          {/* One column on a phone; the four-up row from sm up. */}
          <div
            data-slot="sa-form-grid"
            className="grid grid-cols-1 items-end gap-3 sm:grid-cols-[2fr_2fr_1fr_auto]"
          >
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="sa-email">Identifier</label>
              <Input
                id="sa-email"
                name="email"
                placeholder="ci-integration@service.internal"
                required
              />
            </div>
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="sa-name">Display name</label>
              <Input
                id="sa-name"
                name="display_name"
                placeholder="CI pipeline"
              />
            </div>
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="sa-role">Role</label>
              <select
                id="sa-role"
                name="role"
                className="select"
                defaultValue="analyst"
              >
                <option value="analyst">Analyst</option>
                <option value="auditor">Auditor</option>
                <option value="admin">Admin</option>
              </select>
            </div>
            <button
              className={buttonVariants({ variant: "default" })}
              type="submit"
              disabled={creating}
            >
              {creating ? "Creating…" : "Create"}
            </button>
          </div>
        </form>
      ) : null}

      {accounts.loading && !accounts.data ? (
        <Loading />
      ) : accounts.error ? (
        <Notice>{accounts.error}</Notice>
      ) : rows.length === 0 ? (
        <EmptyState>No service accounts.</EmptyState>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Identifier</th>
                <th>Role</th>
                <th>Status</th>
                {isAdmin ? <th /> : null}
              </tr>
            </thead>
            <tbody>
              {rows.map((sa) => (
                <ServiceAccountRow
                  key={sa.id}
                  account={sa}
                  isAdmin={isAdmin}
                  expanded={expanded === sa.id}
                  onToggle={() =>
                    setExpanded(expanded === sa.id ? undefined : sa.id)
                  }
                  onDisable={() => disable(sa.id)}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function ServiceAccountRow({
  account,
  isAdmin,
  expanded,
  onToggle,
  onDisable,
}: {
  account: ServiceAccount;
  isAdmin: boolean;
  expanded: boolean;
  onToggle: () => void;
  onDisable: () => void;
}) {
  return (
    <>
      <tr>
        <td>
          <button
            type="button"
            className={buttonVariants({ variant: "outline", size: "sm" })}
            onClick={onToggle}
            style={{ marginRight: 8 }}
          >
            {expanded ? "Hide tokens" : "Tokens"}
          </button>
          {account.email}
          {account.display_name ? (
            <span className="muted"> · {account.display_name}</span>
          ) : null}
        </td>
        <td className="muted">{account.role}</td>
        <td>
          {account.disabled ? (
            <span className="muted">disabled</span>
          ) : (
            "active"
          )}
        </td>
        {isAdmin ? (
          <td>
            {account.disabled ? null : (
              <ConfirmButton
                className={buttonVariants({ variant: "outline", size: "sm" })}
                label="Disable"
                armedLabel="Confirm disable"
                onConfirm={onDisable}
              />
            )}
          </td>
        ) : null}
      </tr>
      {expanded ? (
        <tr>
          <td colSpan={isAdmin ? 4 : 3}>
            <TokenManager accountID={account.id} isAdmin={isAdmin} />
          </td>
        </tr>
      ) : null}
    </>
  );
}

function TokenManager({
  accountID,
  isAdmin,
}: {
  accountID: string;
  isAdmin: boolean;
}) {
  const tokens = useAsync(
    () => api.serviceAccountTokens(accountID),
    [accountID],
  );
  const [created, setCreated] = useState<
    CreatedServiceAccountToken | undefined
  >();
  const [error, setError] = useState<string | undefined>();
  const [minting, setMinting] = useState(false);

  const mint = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (minting) return;
    const element = event.currentTarget;
    const form = new FormData(element);

    setMinting(true);
    setError(undefined);
    try {
      const token = await api.createServiceAccountToken(accountID, {
        label: String(form.get("label") ?? ""),
        expires_in_days: Number(form.get("expires_in_days") ?? 90),
      });
      setCreated(token);
      element.reset();
      tokens.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not mint token");
    } finally {
      setMinting(false);
    }
  };

  const revoke = async (tokenID: string) => {
    setError(undefined);
    try {
      await api.revokeServiceAccountToken(accountID, tokenID);
      tokens.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not revoke token");
    }
  };

  const rows = tokens.data ?? [];

  return (
    <div style={{ padding: "8px 0" }}>
      {error ? <Notice tone="warning">{error}</Notice> : null}

      {created ? (
        <Notice tone="success">
          <strong>Copy this now — it will not be shown again.</strong>
          <div className="secret">{created.token}</div>
        </Notice>
      ) : null}

      {isAdmin ? (
        <form
          onSubmit={mint}
          style={{
            display: "grid",
            gridTemplateColumns: "2fr 1fr auto",
            gap: 12,
            alignItems: "end",
            marginBottom: 12,
          }}
        >
          <div className="field" style={{ margin: 0 }}>
            <label htmlFor={`token-label-${accountID}`}>Label</label>
            <Input
              id={`token-label-${accountID}`}
              name="label"
              placeholder="prod ci runner"
            />
          </div>
          <div className="field" style={{ margin: 0 }}>
            <label htmlFor={`token-expires-${accountID}`}>
              Expires in (days)
            </label>
            <Input
              id={`token-expires-${accountID}`}
              name="expires_in_days"
              type="number"
              min={1}
              max={400}
              defaultValue={90}
            />
          </div>
          <button
            className={buttonVariants({ variant: "outline", size: "sm" })}
            type="submit"
            disabled={minting}
          >
            {minting ? "Minting…" : "New token"}
          </button>
        </form>
      ) : null}

      {tokens.loading && !tokens.data ? (
        <Loading />
      ) : tokens.error ? (
        <Notice>{tokens.error}</Notice>
      ) : rows.length === 0 ? (
        <EmptyState>No tokens.</EmptyState>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Label</th>
              <th>Status</th>
              <th>Last used</th>
              <th>Expires</th>
              {isAdmin ? <th /> : null}
            </tr>
          </thead>
          <tbody>
            {rows.map((token: ServiceAccountToken) => (
              <tr key={token.id}>
                <td>
                  {token.label || <span className="muted">unlabelled</span>}
                </td>
                <td>
                  {token.revoked_at ? (
                    <span className="muted">revoked</span>
                  ) : token.usable ? (
                    "usable"
                  ) : (
                    <span className="muted">expired</span>
                  )}
                </td>
                <td className="muted" title={absoluteTime(token.last_used_at)}>
                  {token.last_used_at
                    ? relativeTime(token.last_used_at)
                    : "never"}
                </td>
                <td className="muted" title={absoluteTime(token.expires_at)}>
                  {relativeTime(token.expires_at)}
                </td>
                {isAdmin ? (
                  <td>
                    {token.revoked_at ? null : (
                      <ConfirmButton
                        className={buttonVariants({ variant: "outline", size: "sm" })}
                        label="Revoke"
                        armedLabel="Confirm revoke"
                        onConfirm={() => revoke(token.id)}
                      />
                    )}
                  </td>
                ) : null}
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
