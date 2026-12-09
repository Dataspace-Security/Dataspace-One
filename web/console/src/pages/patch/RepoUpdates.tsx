import { patchLiveApi } from "../../lib/patchLive";
import { useAsync } from "../../lib/useAsync";
import { Notice } from "../../components/ui";

/**
 * What the machines' own update sources offer: the Linux package
 * repositories (apt, dnf, yum, zypper, apk, pacman), Windows Update and
 * macOS softwareupdate, each read by the agent from its last local scan. Nothing is
 * installed from there: an update is deployed once its package is in the
 * internal repository.
 */
/** The source as people know it. */
export function managerLabel(m: string): string {
  if (m === "windows_update") return "Windows Update";
  if (m === "softwareupdate") return "macOS Software Update";
  return m;
}

export function RepoUpdatesPanel({ onUnauthenticated }: { onUnauthenticated: () => void }) {
  const list = useAsync(() => patchLiveApi.repoUpdates(), [], { onUnauthenticated });
  const rows = list.data?.updates ?? [];
  return (
    <section aria-label="Repository updates" className="flex flex-col gap-2">
      <h3 className="text-sm font-semibold">Updates the machines' repositories offer</h3>
      <p className="text-xs text-muted-foreground">
        Read from each machine's last local scan: Linux package caches, Windows Update and macOS
        softwareupdate. Nothing installs from those sources; import a package into the internal
        repository to deploy it.
      </p>
      {list.error && !list.data ? <Notice>{list.error}</Notice> : null}
      {list.data && rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">No machine reports a pending update from its own sources.</p>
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
                <td>{managerLabel(u.manager)}</td>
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
