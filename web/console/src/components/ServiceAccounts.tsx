import { useState, type FormEvent } from "react";
import { Bot } from "lucide-react";
import {
  api,
  type CreatedServiceAccountToken,
  type ServiceAccount,
  type ServiceAccountToken,
} from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { heldAccountMessage } from "../lib/api-p8";
import { ConfirmButton, EmptyState, Loading, Notice } from "./ui";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { buttonVariants } from "@/components/ui/button";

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
export function ServiceAccountsCard({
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
              <Select name="role" defaultValue="analyst">
                <SelectTrigger id="sa-role" className="w-[140px]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="analyst">Analyst</SelectItem>
                  <SelectItem value="auditor">Auditor</SelectItem>
                  <SelectItem value="admin">Admin</SelectItem>
                </SelectContent>
              </Select>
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
                        className={buttonVariants({
                          variant: "outline",
                          size: "sm",
                        })}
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
