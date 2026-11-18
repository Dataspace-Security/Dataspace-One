import { absoluteTime, relativeTime } from "../../lib/format";
import { useAsync } from "../../lib/useAsync";
import { platformApi } from "../../lib/platformApi";
import { auditActionLabel, auditContext } from "../../lib/platform";
import { EmptyState, LoadError, Loading } from "../../components/ui";

/**
 * The platform audit log: every act an operator or the platform token made, in
 * order, each naming who. Separate from any workspace's own audit log -- the
 * people it records are not members of those workspaces.
 */
export function AuditLog({ onSignedOut }: { onSignedOut: () => void }) {
  const audit = useAsync(() => platformApi.audit(), [], {
    onUnauthenticated: onSignedOut,
  });
  const rows = audit.data ?? [];
  return (
    <section className="platform-section" aria-label="Audit log">
      {audit.error ? (
        <LoadError
          message={audit.error}
          onRetry={audit.reload}
          stale={rows.length > 0}
        />
      ) : null}
      {audit.loading && !audit.data ? (
        <Loading />
      ) : rows.length === 0 ? (
        <EmptyState>Nothing has been done on the platform yet.</EmptyState>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>When</th>
                <th>Who</th>
                <th>What</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((e) => (
                <tr key={e.id}>
                  <td className="muted" title={absoluteTime(e.occurred_at)}>
                    {relativeTime(e.occurred_at)}
                  </td>
                  <td className="mono">{e.actor}</td>
                  <td>{auditActionLabel(e.action)}</td>
                  <td className="muted">{auditContext(e)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
