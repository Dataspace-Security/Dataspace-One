import { api } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice, PageHead } from "../components/ui";

export function Devices({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const devices = useAsync(() => api.devices(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  const quarantined = useAsync(() => api.quarantinedDevices(), [], {
    onUnauthenticated,
  });

  if (devices.loading && !devices.data) return <Loading />;
  if (devices.error) return <Notice>{devices.error}</Notice>;

  const rows = devices.data ?? [];
  const quarantinedIds = new Set((quarantined.data ?? []).map((d) => d.ID));

  return (
    <>
      <PageHead
        title="Devices"
        subtitle={`${rows.length} enrolled${quarantinedIds.size > 0 ? ` · ${quarantinedIds.size} quarantined` : ""}`}
        actions={
          <button className="button button-small" onClick={devices.reload}>
            Refresh
          </button>
        }
      />

      {quarantinedIds.size > 0 ? (
        <Notice tone="warning">
          {quarantinedIds.size} device
          {quarantinedIds.size === 1 ? " has" : "s have"} not checked in for 60
          days. They keep enforcing the policy they last received — quarantine
          is an alert, not an enforcement action.
        </Notice>
      ) : null}

      <div className="table-wrap">
        {rows.length === 0 ? (
          <EmptyState>
            No devices yet. Create an enrollment token to add one.
          </EmptyState>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Hostname</th>
                <th>OS</th>
                <th>Agent</th>
                <th>Mode</th>
                <th className="num">Bundle</th>
                <th>Last seen</th>
                <th>Enrolled</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((device) => (
                <tr key={device.ID}>
                  <td>
                    {device.Hostname}
                    {quarantinedIds.has(device.ID) ? (
                      <div className="tile-note attention">quarantined</div>
                    ) : null}
                  </td>
                  <td className="muted">
                    {device.OS}
                    {device.OSVersion ? ` ${device.OSVersion}` : ""}
                  </td>
                  <td className="muted">{device.AgentVersion || "—"}</td>
                  <td>{device.Mode}</td>
                  <td className="num">
                    {device.BundleVersion > 0
                      ? `v${device.BundleVersion}`
                      : "—"}
                  </td>
                  <td className="muted" title={absoluteTime(device.LastSeenAt)}>
                    {relativeTime(device.LastSeenAt)}
                  </td>
                  <td className="muted" title={absoluteTime(device.EnrolledAt)}>
                    {relativeTime(device.EnrolledAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}
