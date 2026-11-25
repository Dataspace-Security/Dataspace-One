import { useMemo, useState, type FormEvent } from "react";
import { Plus } from "lucide-react";
import { absoluteTime, relativeTime } from "../../lib/format";
import { useAsync } from "../../lib/useAsync";
import { platformApi } from "../../lib/platformApi";
import {
  effectivePerDevice,
  money,
  tenantStatus,
  type PlatformTenant,
} from "../../lib/platform";
import { EmptyState, LoadError, Loading, Notice } from "../../components/ui";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import { TenantSheet } from "./TenantSheet";

/** Every workspace on the deployment, and the way into each one's controls. */
export function Tenants({ onSignedOut }: { onSignedOut: () => void }) {
  const tenants = useAsync(() => platformApi.tenants(), [], {
    onUnauthenticated: onSignedOut,
  });
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState<string | undefined>();
  const [creating, setCreating] = useState(false);

  const rows = tenants.data?.tenants ?? [];
  const plans = tenants.data?.plans ?? [];
  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return rows;
    return rows.filter(
      (t) =>
        t.slug.toLowerCase().includes(q) || t.name.toLowerCase().includes(q),
    );
  }, [rows, query]);

  // The list price for a workspace's plan is not on the list response, so the
  // price column shows what is known: the negotiated price, else the plan.
  const planPrice = (t: PlatformTenant) => {
    const eff = effectivePerDevice(t, plans);
    if (!eff) return "—";
    return `${money(eff.paise)}${eff.negotiated ? " · negotiated" : ""}`;
  };

  return (
    <section className="platform-section" aria-label="Workspaces">
      <div className="platform-toolbar">
        <Input
          className="input platform-search"
          type="search"
          placeholder="Search by name or identifier"
          aria-label="Search workspaces"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <span className="muted">
          {rows.length} workspace{rows.length === 1 ? "" : "s"}
        </span>
        <span className="status-bar-grow" />
        <button
          type="button"
          className={buttonVariants({ variant: "default", size: "sm" })}
          onClick={() => setCreating((c) => !c)}
        >
          <Plus size={14} strokeWidth={2.25} aria-hidden="true" /> New workspace
        </button>
      </div>

      {creating ? (
        <NewWorkspace
          onCreated={(slug) => {
            setCreating(false);
            tenants.reload();
            setOpen(slug);
          }}
          onCancel={() => setCreating(false)}
        />
      ) : null}

      {tenants.error ? (
        <LoadError
          message={tenants.error}
          onRetry={tenants.reload}
          stale={rows.length > 0}
        />
      ) : null}

      {tenants.loading && !tenants.data ? (
        <Loading />
      ) : visible.length === 0 ? (
        <EmptyState>
          {rows.length === 0
            ? "No workspaces yet."
            : "No workspace matches that search."}
        </EmptyState>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Workspace</th>
                <th>Plan</th>
                <th>Devices</th>
                <th>Members</th>
                <th>Per device / month</th>
                <th>Status</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((t) => {
                const status = tenantStatus(t);
                return (
                  <tr
                    key={t.id}
                    className="clickable"
                    aria-selected={open === t.slug}
                    onClick={() => setOpen(t.slug)}
                  >
                    <td>
                      <button
                        type="button"
                        className="platform-rowlink"
                        onClick={(e) => {
                          e.stopPropagation();
                          setOpen(t.slug);
                        }}
                      >
                        {t.name}
                      </button>
                      <div className="mono muted platform-slug">{t.slug}</div>
                    </td>
                    <td>
                      {t.plan} · {t.cycle}
                    </td>
                    <td>
                      {t.devices} / {t.seat_limit}
                    </td>
                    <td>{t.users}</td>
                    <td>{planPrice(t)}</td>
                    <td>
                      <Badge
                        className="badge"
                        data-tone={
                          status.tone === "bad"
                            ? "critical"
                            : status.tone === "warn"
                              ? "warning"
                              : status.tone
                        }
                      >
                        <span className="badge-dot" aria-hidden="true" />
                        {status.label}
                      </Badge>
                    </td>
                    <td className="muted" title={absoluteTime(t.created_at)}>
                      {relativeTime(t.created_at)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {open ? (
        <TenantSheet
          slug={open}
          onClose={() => setOpen(undefined)}
          onChanged={tenants.reload}
          onSignedOut={onSignedOut}
        />
      ) : null}
    </section>
  );
}

function NewWorkspace({
  onCreated,
  onCancel,
}: {
  onCreated: (slug: string) => void;
  onCancel: () => void;
}) {
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const valid = /^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$/.test(slug) && name.trim();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!valid || busy) return;
    setBusy(true);
    setError(undefined);
    try {
      await platformApi.createTenant(slug, name.trim());
      onCreated(slug);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create it");
      setBusy(false);
    }
  };

  return (
    <form className="card platform-new" onSubmit={submit}>
      <h2 className="card-title">New workspace</h2>
      <p className="muted">
        Creates an empty workspace on a trial. Invite its first owner from the
        workspace itself, or enter it to do so.
      </p>
      {error ? <Notice>{error}</Notice> : null}
      <div className="platform-form-row">
        <div className="field">
          <label htmlFor="new-name">Name</label>
          <Input
            id="new-name"
            autoFocus
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="new-slug">Identifier</label>
          <Input
            id="new-slug"
            className="input mono"
            value={slug}
            onChange={(e) => setSlug(e.target.value.toLowerCase())}
            placeholder="acme-bank"
            aria-describedby="new-slug-hint"
          />
          <span id="new-slug-hint" className="tile-note">
            Lowercase letters, digits and hyphens; what members type to sign in.
          </span>
        </div>
      </div>
      <div className="platform-actions">
        <button
          type="submit"
          className={buttonVariants({ variant: "default", size: "sm" })}
          disabled={!valid || busy}
        >
          {busy ? "Creating…" : "Create workspace"}
        </button>
        <button
          type="button"
          className={buttonVariants({ variant: "outline", size: "sm" })}
          onClick={onCancel}
          disabled={busy}
        >
          Cancel
        </button>
      </div>
    </form>
  );
}
