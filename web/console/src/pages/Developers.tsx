import { useState, type FormEvent } from "react";
import { Check, Copy, Plus } from "lucide-react";
import { api, type APIKey, type SessionInfo } from "../lib/api";
import { WebhooksSection } from "./Webhooks";
import {
  API_KEY_SCOPES,
  scimBaseUrl,
  DEFAULT_SCOPES,
  EXPIRY_OPTIONS,
  canCreate,
  expiryState,
  keyPrefixDisplay,
  scopesLabel,
  toggleScope,
} from "../lib/apiKeys";
import { relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice, PageHead } from "../components/ui";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";

/**
 * Developers: programmatic access to this workspace.
 *
 * Left column: scoped API keys and the request limit they run under. The
 * right column is the webhooks half of the board, built separately as
 * `Webhooks.tsx` and mounted here for owners and admins; other roles see
 * why not rather than an empty column.
 *
 * No "API reference" button: the board links one, and the server has no
 * /docs route to point it at yet. A dead link is worse than no button.
 */
export function Developers({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [msg, setMsg] = useState<
    { tone: "success" | "warning" | "error"; text: string } | undefined
  >();
  // Webhook endpoints receive every event the workspace emits, so the
  // column is an owner-or-admin control, as the server's routes are.
  const isAdmin = session.role === "owner" || session.role === "admin";

  return (
    <>
      <PageHead
        title="Developers"
        subtitle="Programmatic access to this workspace: scoped API keys for scripts and SIEM pulls, signed webhooks for everything that happens."
      />

      {msg ? <Notice tone={msg.tone}>{msg.text}</Notice> : null}

      <div className="dev-layout">
        <div className="dev-column">
          <APIKeysCard
            session={session}
            onUnauthenticated={onUnauthenticated}
            onMessage={setMsg}
          />
          <LimitsCard onUnauthenticated={onUnauthenticated} />
        </div>
        <div className="dev-column">
          {isAdmin ? (
            <WebhooksSection onUnauthenticated={onUnauthenticated} />
          ) : (
            <p className="tile-note attention">
              Webhook endpoints are managed by owners and admins.
            </p>
          )}
        </div>
      </div>
    </>
  );
}

function APIKeysCard({
  session,
  onUnauthenticated,
  onMessage,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
  onMessage: (
    msg: { tone: "success" | "warning" | "error"; text: string } | undefined,
  ) => void;
}) {
  const keys = useAsync(() => api.apiKeys(), [], { onUnauthenticated });
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  const [days, setDays] = useState(90);
  const [scopes, setScopes] = useState<string[]>([...DEFAULT_SCOPES]);
  const [busy, setBusy] = useState(false);
  const [secret, setSecret] = useState<string | undefined>();
  const [confirm, setConfirm] = useState<string | undefined>();

  const isOwner = session.role === "owner";

  const create = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (busy || !canCreate(name, scopes)) return;
    setBusy(true);
    onMessage(undefined);
    try {
      const created = await api.createAPIKey({
        name: name.trim(),
        scopes,
        expires_in_days: days,
      });
      setSecret(created.token);
      setCreating(false);
      setName("");
      keys.reload();
    } catch (err) {
      onMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not create key",
      });
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (key: APIKey) => {
    setConfirm(undefined);
    onMessage(undefined);
    try {
      await api.revokeAPIKey(key.id);
      onMessage({
        tone: "warning",
        text: `Revoked ${key.name}. Written to the audit log.`,
      });
      keys.reload();
    } catch (err) {
      onMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not revoke key",
      });
    }
  };

  const rows = keys.data?.keys ?? [];

  return (
    <section className="card dev-card-flush">
      <div className="dev-card-head">
        <h2 className="card-title">API keys</h2>
        <button
          type="button"
          className={buttonVariants({ variant: "default", size: "sm" })}
          aria-expanded={creating}
          onClick={() => {
            setCreating(!creating);
            setSecret(undefined);
          }}
        >
          <Plus size={14} strokeWidth={2.25} /> New key
        </button>
      </div>

      {creating ? (
        <form className="dev-create" onSubmit={create}>
          <div className="dev-create-row">
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="k-name">Name</label>
              <Input
                id="k-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="splunk-pull"
                maxLength={64}
                autoFocus
              />
            </div>
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="k-exp">Expires</label>
              <select
                id="k-exp"
                className="select"
                value={days}
                onChange={(e) => setDays(Number(e.target.value))}
              >
                {EXPIRY_OPTIONS.map((o) => (
                  <option
                    key={o.days}
                    value={o.days}
                    disabled={o.days === 0 && !isOwner}
                  >
                    {o.label}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <fieldset className="dev-scopes">
            <legend className="eyebrow">Scopes</legend>
            <div className="dev-scopes-grid">
              {API_KEY_SCOPES.map((sc) => (
                <label key={sc.name} className="checkbox" style={{ margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={scopes.includes(sc.name)}
                    onChange={() => setScopes(toggleScope(scopes, sc.name))}
                  />
                  <span className="mono">{sc.name}</span>
                  {sc.note ? <span className="muted">{sc.note}</span> : null}
                </label>
              ))}
            </div>
            {scopes.includes("scim") ? (
              <p className="muted dev-scim-hint">
                In Okta or Entra ID, set the SCIM base URL (Entra: Tenant URL)
                to{" "}
                <span className="mono">
                  {scimBaseUrl(window.location.origin)}
                </span>{" "}
                and use this key as the bearer token. Users it creates sign in
                with an emailed code or SSO; owners are still made here.
              </p>
            ) : null}
          </fieldset>
          <div className="dev-create-actions">
            <button
              type="submit"
              className={buttonVariants({ variant: "default" })}
              disabled={busy || !canCreate(name, scopes)}
            >
              {busy ? "Creating…" : "Create key"}
            </button>
            <button
              type="button"
              className={buttonVariants({ variant: "outline" })}
              onClick={() => setCreating(false)}
              disabled={busy}
            >
              Cancel
            </button>
          </div>
        </form>
      ) : null}

      {secret ? (
        <SecretPanel secret={secret} onDone={() => setSecret(undefined)} />
      ) : null}

      {keys.loading && !keys.data ? (
        <Loading />
      ) : keys.error ? (
        <div className="dev-pad">
          <Notice>{keys.error}</Notice>
        </div>
      ) : rows.length === 0 ? (
        <EmptyState>No API keys yet.</EmptyState>
      ) : (
        <div className="table-wrap dev-table">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Key</th>
                <th>Scopes</th>
                <th>Last used</th>
                <th>Expires</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rows.map((k) => {
                const exp = expiryState(k);
                const revoked = k.revoked_at !== null;
                return (
                  <tr key={k.id}>
                    <td style={{ fontWeight: 600 }}>
                      {k.name}
                      {revoked ? (
                        <span className="muted" style={{ fontWeight: 400 }}>
                          {" "}
                          · revoked
                        </span>
                      ) : null}
                    </td>
                    <td className="mono muted">{keyPrefixDisplay(k.prefix)}</td>
                    <td>
                      <span className="mono dev-scope-list">
                        {scopesLabel(k.scopes, k.role)}
                      </span>
                    </td>
                    <td className="muted">{relativeTime(k.last_used_at)}</td>
                    <td>
                      <Badge className="badge" data-tone={exp.tone}>
                        <span className="badge-dot" aria-hidden="true" />
                        {exp.label}
                      </Badge>
                    </td>
                    <td style={{ textAlign: "right" }}>
                      {confirm === k.id ? (
                        <span className="dev-confirm">
                          <span className="dev-confirm-text">
                            Scripts using it fail at once.
                          </span>
                          <button
                            type="button"
                            className={buttonVariants({ variant: "destructive", size: "sm" })}
                            onClick={() => revoke(k)}
                          >
                            Revoke
                          </button>
                          <button
                            type="button"
                            className={buttonVariants({ variant: "outline", size: "sm" })}
                            onClick={() => setConfirm(undefined)}
                          >
                            Keep
                          </button>
                        </span>
                      ) : !revoked ? (
                        <button
                          type="button"
                          className={buttonVariants({ variant: "outline", size: "sm" })}
                          onClick={() => setConfirm(k.id)}
                        >
                          Revoke…
                        </button>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

/**
 * The one-time reveal. Copy goes through the clipboard API; when a browser
 * refuses it (an http origin, a denied permission) the key is still on
 * screen to select by hand, and the button says it could not copy rather
 * than claiming it did.
 */
function SecretPanel({
  secret,
  onDone,
}: {
  secret: string;
  onDone: () => void;
}) {
  const [copied, setCopied] = useState<"idle" | "copied" | "failed">("idle");

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(secret);
      setCopied("copied");
    } catch {
      setCopied("failed");
    }
  };

  return (
    <div className="dev-secret">
      <strong>Copy it now. This is the only time the full key is shown.</strong>
      <div className="dev-secret-row">
        <code className="secret dev-secret-code">{secret}</code>
        <button
          type="button"
          className={buttonVariants({ variant: "outline", size: "sm" })}
          onClick={() => void copy()}
        >
          {copied === "copied" ? (
            <Check size={14} strokeWidth={2.25} />
          ) : (
            <Copy size={14} strokeWidth={2.25} />
          )}{" "}
          {copied === "copied"
            ? "Copied"
            : copied === "failed"
              ? "Could not copy"
              : "Copy"}
        </button>
        <button type="button" className={buttonVariants({ variant: "outline", size: "sm" })} onClick={onDone}>
          Done
        </button>
      </div>
    </div>
  );
}

/**
 * The request budget every authenticated call draws on. One tile, not the
 * board's three: the server keeps no concurrent-cursor count and no 429
 * tally, and a tile with an invented number is worse than none.
 */
function LimitsCard({ onUnauthenticated }: { onUnauthenticated: () => void }) {
  const limits = useAsync(() => api.apiKeyLimits(), [], { onUnauthenticated });
  const req = limits.data?.requests;

  return (
    <section className="card dev-limits">
      <div className="dev-card-head" style={{ padding: 0, border: 0 }}>
        <h2 className="card-title">Limits</h2>
        <span className="muted" style={{ fontSize: 12 }}>
          per key, rolling {req ? `${req.window_seconds}s` : "minute"}
        </span>
      </div>
      {limits.loading && !limits.data ? (
        <Loading />
      ) : limits.error ? (
        <Notice>{limits.error}</Notice>
      ) : req ? (
        <div className="dev-limits-grid">
          <div className="tile dev-tile">
            <span className="tile-label">Requests</span>
            <span className="tile-value" style={{ fontSize: 22 }}>
              {req.observed ?? "—"}
              <span className="dev-tile-max">/{req.limit}</span>
            </span>
            <span className="tile-note">
              {req.observed === null
                ? "this window · live count not kept"
                : "this window"}
            </span>
          </div>
        </div>
      ) : null}
      {req?.note ? (
        <p className="tile-note" style={{ margin: 0 }}>
          {req.note}
        </p>
      ) : null}
    </section>
  );
}
