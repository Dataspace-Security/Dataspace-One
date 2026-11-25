import { useState } from "react";
import { Link } from "react-router-dom";
import { Plus } from "lucide-react";
import { api, type WorkspaceRow } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { Badge } from "@/components/ui/badge";
import { buttonVariants } from "@/components/ui/button";
import {
  WORKSPACE_TABS,
  enforcementBadge,
  filterByTab,
  hueOf,
  incidentBadge,
  initials,
  nearCap,
  seatLabel,
  seatPercent,
  tabCounts,
  totals,
  type WorkspaceTab,
} from "../lib/workspaces";
import {
  EmptyState,
  Loading,
  Notice,
  PageHead,
  Segmented,
  StatTile,
} from "../components/ui";

/**
 * Every tenant the signed-in person belongs to, one row each.
 *
 * No nav item: the switcher in the top bar is how this page is reached, and
 * a person with one workspace has no reason to come here. Opening a row is a
 * real switch -- a new session in that tenant, the current one ended -- so
 * the whole app reloads afterwards rather than trying to swap state under
 * every page at once.
 */
export function Workspaces({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const [tab, setTab] = useState<WorkspaceTab>("all");
  const [switching, setSwitching] = useState<WorkspaceRow | null>(null);
  const [error, setError] = useState<string | undefined>();

  // Polled: the copy in the table header promises it.
  const list = useAsync(() => api.workspaces(), [], {
    refreshMs: 60_000,
    onUnauthenticated,
  });

  const open = async (w: WorkspaceRow) => {
    setSwitching(w);
    setError(undefined);
    try {
      await api.switchWorkspace(w.slug);
      // The session this page was loaded under no longer exists. Start over
      // at the overview of the workspace just joined.
      window.location.assign(import.meta.env.BASE_URL);
    } catch (err) {
      setSwitching(null);
      setError(err instanceof Error ? err.message : "Could not switch");
    }
  };

  const rows = list.data?.workspaces ?? [];
  const t = totals(rows);
  const counts = tabCounts(rows);
  const visible = filterByTab(rows, tab);

  return (
    <>
      <PageHead
        title="All workspaces"
        subtitle="Every tenant you belong to, one row each. For partners and MSPs this is the home page; everyone else lands on Overview and reaches this from the switcher."
        actions={
          <Link className={buttonVariants({ variant: "default" })} to="/signup">
            <Plus size={14} strokeWidth={2.25} /> Create a workspace
          </Link>
        }
      />

      {error ? <Notice tone="error">{error}</Notice> : null}
      {list.error ? <Notice tone="error">{list.error}</Notice> : null}
      {switching ? (
        <Notice tone="success">
          Switching to {switching.name}. Every page will show that workspace.
        </Notice>
      ) : null}

      {list.loading && !list.data ? (
        <Loading />
      ) : (
        <>
          <div className="tile-row">
            <StatTile
              label="Workspaces"
              value={t.workspaces}
              note={`${t.owned} as owner`}
            />
            <StatTile
              label="Open incidents, all"
              value={t.openIncidents}
              note={`${t.overdueIncidents} overdue`}
              attention={t.overdueIncidents > 0}
            />
            <StatTile
              label="Devices, all"
              value={t.devices.toLocaleString("en-IN")}
              note={`${t.notReporting} not reporting`}
            />
            <StatTile
              label="Seats near cap"
              value={t.nearCap}
              note="within 10 of the plan limit"
              attention={t.nearCap > 0}
            />
          </div>

          <div className="table-wrap">
            <div className="ws-table-head">
              <Segmented
                kind="tabs"
                label="Filter"
                value={tab}
                onChange={setTab}
                options={WORKSPACE_TABS.map((o) => ({
                  value: o.value,
                  label: o.label,
                  count: counts[o.value],
                }))}
              />
              <span className="ws-table-note">
                Counts refresh every 60 s · {t.devices.toLocaleString("en-IN")}{" "}
                devices across {t.workspaces} workspaces
              </span>
            </div>
            {visible.length === 0 ? (
              <EmptyState>
                {rows.length === 0
                  ? "You do not belong to any workspace."
                  : tab === "owner"
                    ? "You own none of these workspaces."
                    : "Nothing needs attention."}
              </EmptyState>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th>Workspace</th>
                    <th>Plan · seats</th>
                    <th>Region</th>
                    <th>Open incidents</th>
                    <th>Fleet</th>
                    <th>Fleet mode</th>
                    <th>Your role</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {visible.map((w) => (
                    <WorkspaceLine
                      key={w.id}
                      w={w}
                      busy={switching !== null}
                      onOpen={() => void open(w)}
                    />
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </>
      )}
    </>
  );
}

function WorkspaceLine({
  w,
  busy,
  onOpen,
}: {
  w: WorkspaceRow;
  busy: boolean;
  onOpen: () => void;
}) {
  const inc = incidentBadge(w);
  const enf = enforcementBadge(w);
  const pct = seatPercent(w);
  const plan = w.plan ? w.plan.charAt(0).toUpperCase() + w.plan.slice(1) : "";
  return (
    <tr aria-selected={w.current}>
      <td>
        <div className="ws-name">
          <WorkspaceMark name={w.name} slug={w.slug} />
          <span className="ws-name-text">
            <strong>{w.name}</strong>
            <span className="ws-host">{w.slug}</span>
          </span>
        </div>
      </td>
      <td>
        <span className="ws-seats">
          <span>
            {plan} · <span className="mono">{seatLabel(w)}</span>
          </span>
          {pct !== null ? (
            <span
              className="ws-bar"
              data-tone={nearCap(w) ? "warn" : "neutral"}
              role="img"
              aria-label={`${seatLabel(w)} seats used`}
            >
              <span style={{ width: `${pct}%` }} />
            </span>
          ) : null}
        </span>
      </td>
      <td className="ws-region">{w.region}</td>
      <td>
        <Badge className="badge" data-tone={inc.tone}>
          <span className="badge-dot" aria-hidden="true" />
          {inc.label}
        </Badge>
      </td>
      <td className="ws-fleet">
        {w.reporting}
        <span className="muted"> / {w.seats.used} reporting</span>
      </td>
      <td>
        <Badge className="badge" data-tone={enf.tone} title={enf.title}>
          <span className="badge-dot" aria-hidden="true" />
          {enf.label}
        </Badge>
      </td>
      <td className="ws-role">{w.role}</td>
      <td className="ws-action">
        {w.current ? (
          <Link className={buttonVariants({ variant: "outline", size: "sm" })} to="/">
            Current
          </Link>
        ) : (
          <button
            type="button"
            className={buttonVariants({ variant: "outline", size: "sm" })}
            disabled={busy}
            onClick={onOpen}
          >
            Open
          </button>
        )}
      </td>
    </tr>
  );
}

/** Two letters on a hue chosen by slug, shared with the switcher. */
export function WorkspaceMark({
  name,
  slug,
  size,
}: {
  name: string;
  slug: string;
  size?: "small" | "chip";
}) {
  return (
    <span
      className="ws-avatar"
      data-hue={hueOf(slug)}
      data-size={size}
      aria-hidden="true"
    >
      {initials(name)}
    </span>
  );
}
