import { useState } from "react";
import {
  api,
  policyApi,
  type DeviceGroup,
  type PublishResult,
  type SessionInfo,
  type SimulationResult,
} from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice, PageHead } from "../components/ui";

export function Bundles({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const bundles = useAsync(() => api.bundles(), [], { onUnauthenticated });
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });
  const [published, setPublished] = useState<PublishResult | undefined>();
  const [preview, setPreview] = useState<SimulationResult | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState<"publish" | "preview" | undefined>();
  const [groupID, setGroupID] = useState("");

  const isAdmin = session.role === "owner" || session.role === "admin";
  const groupName = (id?: string) =>
    (groups.data ?? []).find((g) => g.ID === id)?.Name;

  const previewEffect = async () => {
    setBusy("preview");
    setError(undefined);
    setPublished(undefined);
    try {
      setPreview(await policyApi.simulateBundle());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not simulate");
    } finally {
      setBusy(undefined);
    }
  };

  const publish = async () => {
    setBusy("publish");
    setError(undefined);
    try {
      setPublished(await api.publishBundle(groupID || undefined));
      setPreview(undefined);
      bundles.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not publish");
    } finally {
      setBusy(undefined);
    }
  };

  const rows = bundles.data ?? [];

  return (
    <>
      <PageHead
        title="Policy bundles"
        subtitle="Compiled from enabled policies, signed, and long-polled by every agent."
        actions={
          isAdmin ? (
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              {(groups.data ?? []).length > 0 ? (
                <select
                  className="input"
                  aria-label="Publish scope"
                  value={groupID}
                  onChange={(e) => setGroupID(e.target.value)}
                  style={{ width: 180 }}
                >
                  <option value="">Tenant-wide</option>
                  {(groups.data ?? []).map((g: DeviceGroup) => (
                    <option key={g.ID} value={g.ID}>
                      {g.Name}
                    </option>
                  ))}
                </select>
              ) : null}
              <button
                className="button"
                onClick={previewEffect}
                disabled={busy !== undefined}
              >
                {busy === "preview" ? "Simulating…" : "Preview effect"}
              </button>
              <button
                className="button button-primary"
                onClick={publish}
                disabled={busy !== undefined}
              >
                {busy === "publish" ? "Publishing…" : "Publish bundle"}
              </button>
            </div>
          ) : null
        }
      />

      {error ? <Notice>{error}</Notice> : null}

      {published ? (
        <Notice tone="success">
          Published <strong>v{published.version}</strong> with{" "}
          {published.policy_count}{" "}
          {published.policy_count === 1 ? "policy" : "policies"} (
          {Math.round(published.size_bytes / 102.4) / 10} KB) to{" "}
          <strong>{groupName(groupID) ?? "the whole tenant"}</strong>. Waiting
          agents receive it within seconds; the rest on their next poll.
        </Notice>
      ) : null}

      {/* Publishing changes what every endpoint enforces, so the whole enabled
          set can be replayed before committing to it — not only one rule at a
          time in the editor. */}
      {preview ? (
        <div className="card" style={{ marginBottom: 20 }}>
          <h2 className="card-title">If this bundle were in force</h2>
          <p className="tile-note" style={{ marginTop: -6 }}>
            Against {preview.evaluated.toLocaleString()} recent events, with the
            strictest matching policy applied across every enabled policy.
          </p>
          <div className="tile-row" style={{ marginBottom: 0 }}>
            <div className="tile">
              <div className="tile-label">Would act on</div>
              <div className="tile-value">
                {preview.matched.toLocaleString()}
              </div>
            </div>
            <div className="tile">
              <div className="tile-label">Newly blocked</div>
              <div className="tile-value">
                {preview.newly_blocked.toLocaleString()}
              </div>
              <div
                className={
                  preview.newly_blocked > 0
                    ? "tile-note attention"
                    : "tile-note"
                }
              >
                {preview.newly_blocked > 0
                  ? "permitted today"
                  : "nothing new stopped"}
              </div>
            </div>
            <div className="tile">
              <div className="tile-label">People affected</div>
              <div className="tile-value">{preview.affected_users}</div>
              <div className="tile-note">
                on {preview.affected_devices}{" "}
                {preview.affected_devices === 1 ? "device" : "devices"}
              </div>
            </div>
          </div>
        </div>
      ) : null}

      {!isAdmin ? (
        <Notice tone="warning">
          Publishing requires an admin role. It changes what every endpoint in
          the group enforces.
        </Notice>
      ) : null}

      {bundles.loading && !bundles.data ? (
        <Loading />
      ) : bundles.error ? (
        <Notice>{bundles.error}</Notice>
      ) : (
        <div className="table-wrap">
          {rows.length === 0 ? (
            <EmptyState>
              Nothing published yet. Agents are reporting but no policy is being
              evaluated on them.
            </EmptyState>
          ) : (
            <table>
              <thead>
                <tr>
                  <th className="num">Version</th>
                  <th>Scope</th>
                  <th className="num">Policies</th>
                  <th>Compiled</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((bundle) => (
                  <tr key={bundle.id}>
                    <td className="num">v{bundle.version}</td>
                    <td className="muted">
                      {bundle.device_group_id
                        ? (groupName(bundle.device_group_id) ?? "device group")
                        : "tenant-wide"}
                    </td>
                    <td className="num">{bundle.policy_count}</td>
                    <td
                      className="muted"
                      title={absoluteTime(bundle.compiled_at)}
                    >
                      {relativeTime(bundle.compiled_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      <p className="tile-note" style={{ marginTop: 16 }}>
        Versions are monotonic per tenant. Agents refuse any bundle that is not
        strictly newer than the one they hold, so an older bundle cannot be
        replayed at them to restore a permissive policy set.
      </p>
    </>
  );
}
