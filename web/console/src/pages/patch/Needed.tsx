import { Fragment, useMemo, useState } from "react";
import { api } from "../../lib/api";
import { relativeTime } from "../../lib/format";
import {
  SEVERITIES,
  filterEndpoints,
  gapSummary,
  noGapsMessage,
  severityCounts,
  severityLabel,
  severityTone,
} from "../../lib/patchNeeded";
import { useAsync } from "../../lib/useAsync";
import {
  EmptyState,
  LoadError,
  Loading,
  PageHead,
  Segmented,
  StatTile,
} from "../../components/ui";
import { ToneBadge, type PatchPageProps } from "./shared";

/**
 * Patches · Needed.
 *
 * Every live endpoint measured against the approved catalogue: which approved
 * packages it does not show in its reported inventory. Readable by every role,
 * like the rest of the compliance picture; acting on it is on Approve and
 * Deploy. An endpoint that has never reported an inventory is listed with its
 * gaps marked unconfirmed, because nothing can be said about it either way.
 */
export function PatchesNeeded({ onUnauthenticated }: PatchPageProps) {
  const needed = useAsync(() => api.patchNeeded(), [], { onUnauthenticated });
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [open, setOpen] = useState<string | undefined>();

  const data = needed.data;
  const endpoints = data?.needed ?? [];
  const counts = useMemo(() => severityCounts(endpoints), [endpoints]);
  const shown = useMemo(
    () => filterEndpoints(endpoints, search, severity),
    [endpoints, search, severity],
  );

  const head = (
    <PageHead
      title="Patches needed"
      subtitle="Updates the fleet is missing, by endpoint and severity."
    />
  );

  if (needed.loading && !data) return <Loading />;
  if (needed.error && !data) {
    return (
      <>
        {head}
        <LoadError message={needed.error} onRetry={needed.reload} />
      </>
    );
  }
  if (!data) return null;

  const upToDate = data.total_endpoints - data.total_needed;

  return (
    <>
      {needed.error ? (
        <LoadError message={needed.error} onRetry={needed.reload} stale />
      ) : null}
      <PageHead
        title="Patches needed"
        subtitle={
          data.total_needed > 0
            ? gapSummary(data)
            : "Updates the fleet is missing, by endpoint and severity."
        }
      />

      <div className="tile-row">
        <StatTile
          label="Endpoints up to date"
          value={`${upToDate}/${data.total_endpoints}`}
        />
        <StatTile
          label="Endpoints with gaps"
          value={data.total_needed}
          attention={data.total_needed > 0}
        />
        <StatTile label="Approved packages" value={data.total_approved} />
        {SEVERITIES.map((s) =>
          counts[s] ? (
            <StatTile
              key={s}
              label={`${severityLabel(s)} gaps`}
              value={counts[s] ?? 0}
              attention={s === "critical"}
            />
          ) : null,
        )}
      </div>

      {data.total_needed === 0 ? (
        <EmptyState>{noGapsMessage(data)}</EmptyState>
      ) : (
        <>
          <div className="filters" style={{ marginBottom: 12 }}>
            <input
              className="input"
              type="search"
              aria-label="Search endpoints"
              placeholder="Search by hostname, OS, site or group"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <Segmented
              kind="tabs"
              label="Severity"
              value={severity}
              onChange={setSeverity}
              options={[
                { value: "", label: "All" },
                ...SEVERITIES.filter((s) => counts[s]).map((s) => ({
                  value: s,
                  label: severityLabel(s),
                  count: counts[s],
                })),
              ]}
            />
          </div>

          {shown.length === 0 ? (
            <EmptyState>No endpoint matches that filter.</EmptyState>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Endpoint</th>
                    <th>System</th>
                    <th>Missing</th>
                    <th>Inventory</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {shown.map((ep) => {
                    const isOpen = open === ep.endpoint_id;
                    return (
                      <Fragment key={ep.endpoint_id}>
                        <tr>
                          <td>
                            <strong>{ep.hostname}</strong>
                            {ep.site || ep.groups.length ? (
                              <div className="muted">
                                {[ep.site, ...ep.groups]
                                  .filter(Boolean)
                                  .join(" · ")}
                              </div>
                            ) : null}
                          </td>
                          <td className="muted">
                            {ep.os_version || ep.os} · {ep.arch}
                          </td>
                          <td>
                            {ep.packages.length}{" "}
                            {ep.packages.length === 1 ? "patch" : "patches"}
                          </td>
                          <td className="muted">
                            {ep.inventory_at
                              ? relativeTime(ep.inventory_at)
                              : "never reported"}
                          </td>
                          <td>
                            <button
                              type="button"
                              className="button button-small"
                              aria-expanded={isOpen}
                              onClick={() =>
                                setOpen(isOpen ? undefined : ep.endpoint_id)
                              }
                            >
                              {isOpen ? "Hide" : "Details"}
                            </button>
                          </td>
                        </tr>
                        {isOpen ? (
                          <tr>
                            <td colSpan={5}>
                              <table>
                                <thead>
                                  <tr>
                                    <th>Severity</th>
                                    <th>Package</th>
                                    <th>KB</th>
                                    <th>Version</th>
                                    <th>Why</th>
                                  </tr>
                                </thead>
                                <tbody>
                                  {ep.packages.map((p) => (
                                    <tr key={p.package_id}>
                                      <td>
                                        <ToneBadge
                                          tone={severityTone(p.severity)}
                                        >
                                          {severityLabel(p.severity)}
                                        </ToneBadge>
                                      </td>
                                      <td>
                                        <strong>{p.title}</strong>
                                        <div className="muted">{p.vendor}</div>
                                      </td>
                                      <td className="muted">{p.kb || "—"}</td>
                                      <td className="muted">{p.version}</td>
                                      <td>
                                        {p.reason}
                                        {p.superseded_by ? (
                                          <div className="muted">
                                            Superseded by {p.superseded_by}
                                          </div>
                                        ) : null}
                                      </td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                              <div className="muted" style={{ marginTop: 6 }}>
                                Agent {ep.agent_version || "unknown"}
                              </div>
                            </td>
                          </tr>
                        ) : null}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </>
  );
}
