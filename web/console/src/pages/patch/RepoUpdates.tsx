import { patchLiveApi } from "../../lib/patchLive";
import { useAsync } from "../../lib/useAsync";
import { Notice } from "../../components/ui";

/**
 * What the Linux machines' own package repositories offer (apt, dnf, yum,
 * zypper, apk, pacman), read by each agent from its local cache. Nothing is
 * installed from there: an update is deployed once its package is in the
 * internal repository.
 */
export function RepoUpdatesPanel({ onUnauthenticated }: { onUnauthenticated: () => void }) {
  const list = useAsync(() => patchLiveApi.repoUpdates(), [], { onUnauthenticated });
  const rows = list.data?.updates ?? [];
  return (
    <section aria-label="Repository updates" className="flex flex-col gap-2">
      <h3 className="text-sm font-semibold">Updates the machines' repositories offer</h3>
      <p className="text-xs text-muted-foreground">
        Read from each Linux machine's package cache. Import a package into the internal repository to
        deploy it.
      </p>
      {list.error && !list.data ? <Notice>{list.error}</Notice> : null}
      {list.data && rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">No Linux machine reports a pending repository update.</p>
      ) : null}
      {rows.length > 0 ? (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left">
              <th>Package</th>
              <th>From</th>
              <th>Installed</th>
              <th>Offered</th>
              <th className="text-right">Machines</th>
              <th>Internal repository</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((u) => (
              <tr key={`${u.manager}/${u.package}/${u.candidate}`} className="border-t">
                <td className="font-mono text-xs">{u.package}</td>
                <td>{u.manager}</td>
                <td>{u.installed || "—"}</td>
                <td>{u.candidate}</td>
                <td className="text-right" title={u.hostnames.join(", ")}>
                  {u.devices}
                </td>
                <td>{u.in_catalog ? "Has it" : "Not imported"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
    </section>
  );
}
