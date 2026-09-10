import { useState } from "react";
import { api, type PublishResult, type SessionInfo } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice, PageHead } from "../components/ui";

export function Policies({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const bundles = useAsync(() => api.bundles(), [], { onUnauthenticated });
  const [published, setPublished] = useState<PublishResult | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);

  const isAdmin = session.role === "owner" || session.role === "admin";

  const publish = async () => {
    if (busy) return;
    setBusy(true);
    setError(undefined);
    try {
      setPublished(await api.publishBundle());
      bundles.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not publish");
    } finally {
      setBusy(false);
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
            <button
              className="button button-primary"
              onClick={publish}
              disabled={busy}
            >
              {busy ? "Publishing…" : "Publish bundle"}
            </button>
          ) : null
        }
      />

      {error ? <Notice>{error}</Notice> : null}

      {published ? (
        <Notice tone="success">
          Published <strong>v{published.version}</strong> with{" "}
          {published.policy_count}{" "}
          {published.policy_count === 1 ? "policy" : "policies"} (
          {Math.round(published.size_bytes / 102.4) / 10} KB). Waiting agents
          receive it within seconds; the rest on their next poll.
        </Notice>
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
                      {bundle.device_group_id ? "device group" : "tenant-wide"}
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
