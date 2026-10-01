import { Link } from "react-router-dom";
import { api } from "../lib/api";
import {
  relativeTime,
  absoluteTime,
  pluralize,
  shortPath,
} from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  EmptyState,
  Loading,
  Notice,
  PageHead,
  RiskBadge,
  RiskDistribution,
  StatTile,
} from "../components/ui";

export function Dashboard({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  // A dashboard is the page people leave open, so it refreshes itself -- but
  // only while the tab is visible (see useAsync).
  const summary = useAsync(() => api.summary(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  const incidents = useAsync(() => api.incidents("new"), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  // Whether anything in the fleet can block at all. While every device is in
  // monitor mode a "blocked" count is a count of verdicts nobody enforced, and
  // the tile should say so rather than imply data was stopped.
  const enforcement = useAsync(() => api.enforcementCapability(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });

  if (summary.loading && !summary.data) return <Loading />;
  if (summary.error) return <Notice>{summary.error}</Notice>;
  if (!summary.data) return null;

  const s = summary.data;
  const monitorOnly =
    enforcement.data !== undefined && enforcement.data.in_enforce === 0;
  const top = (incidents.data ?? []).slice(0, 8);
  const staleFleet = s.devices > 0 && s.devices_seen_today < s.devices;

  return (
    <>
      <PageHead
        title="Overview"
        subtitle={`${s.devices} ${pluralize(s.devices, "device")} enrolled · policy bundle v${s.bundle_version}`}
      />

      <div className="tile-row">
        <StatTile
          label="Open incidents"
          value={s.incidents_open}
          note={
            s.incidents_investigating > 0
              ? `${s.incidents_investigating} under investigation`
              : undefined
          }
        />
        <StatTile
          label={monitorOnly ? "Would block today" : "Blocked today"}
          value={s.events_block_day}
          note={
            `of ${s.events_day} ${pluralize(s.events_day, "event")}` +
            (monitorOnly ? " · monitor mode" : "")
          }
        />
        <StatTile
          label="Overdue"
          value={s.incidents_overdue}
          note={s.incidents_overdue > 0 ? "past SLA, still open" : "none"}
          attention={s.incidents_overdue > 0}
        />
        <StatTile
          label="Devices reporting"
          value={`${s.devices_seen_today}/${s.devices}`}
          note={
            staleFleet ? "some have not checked in" : "all checked in today"
          }
          attention={staleFleet}
        />
        <StatTile
          label="Quarantined"
          value={s.devices_quarantined}
          note={s.devices_quarantined > 0 ? "no contact for 60 days" : "none"}
          attention={s.devices_quarantined > 0}
        />
      </div>

      <div className="grid-2">
        <RiskDistribution counts={s.risk_bands} />

        <div className="card">
          <h2 className="card-title">Protection</h2>
          <dl style={{ margin: 0, display: "grid", gap: 10 }}>
            <Row label="Enabled policies" value={String(s.policies_enabled)} />
            <Row
              label="Distributed bundle"
              value={
                s.bundle_version > 0 ? `v${s.bundle_version}` : "none published"
              }
            />
            <Row
              label="Resolved this week"
              value={String(s.incidents_resolved_week)}
            />
          </dl>
          {s.policies_enabled === 0 ? (
            <p className="tile-note" style={{ marginTop: 14 }}>
              No policies are enabled, so agents are reporting but nothing is
              being evaluated. <Link to="/policies">Publish a bundle</Link>.
            </p>
          ) : null}
        </div>
      </div>

      <div className="card" style={{ padding: 0 }}>
        <div style={{ padding: "16px 18px 12px" }}>
          <h2 className="card-title" style={{ margin: 0 }}>
            Newest open incidents
          </h2>
        </div>

        {top.length === 0 ? (
          <EmptyState>
            Nothing open. Either the fleet is quiet or nothing is being detected
            — check that a bundle is published.
          </EmptyState>
        ) : (
          <table className="table-cards">
            <thead>
              <tr>
                <th>Risk</th>
                <th>User</th>
                <th>Channel</th>
                <th className="num">Events</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {top.map((incident) => (
                <tr key={incident.id}>
                  <td data-label="Risk">
                    <RiskBadge score={incident.risk_score} />
                  </td>
                  <td data-label="User">
                    <span className="path">
                      {shortPath(incident.user_ref, 28)}
                    </span>
                  </td>
                  <td data-label="Channel" className="muted">
                    {incident.channel ?? "—"}
                  </td>
                  <td data-label="Events" className="num">
                    {incident.event_count}
                  </td>
                  <td
                    data-label="Last seen"
                    className="muted"
                    title={absoluteTime(incident.last_seen)}
                  >
                    {relativeTime(incident.last_seen)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        {top.length > 0 ? (
          <div style={{ padding: "12px 18px" }}>
            <Link to="/incidents">All incidents →</Link>
          </div>
        ) : null}
      </div>
    </>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div style={{ display: "flex", justifyContent: "space-between", gap: 12 }}>
      <dt style={{ color: "var(--text-secondary)" }}>{label}</dt>
      <dd
        style={{
          margin: 0,
          fontWeight: 550,
          fontVariantNumeric: "tabular-nums",
        }}
      >
        {value}
      </dd>
    </div>
  );
}
