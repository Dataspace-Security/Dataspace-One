import { useState } from "react";
import {
  NATIVE_SOURCES,
  nativeFromRepoUpdate,
  patchLiveApi,
  type NativePackageInput,
  type RepoUpdate,
} from "../../lib/patchLive";
import { useAsync } from "../../lib/useAsync";
import { Notice } from "../../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

/**
 * What the machines' own update sources offer: the Linux package
 * repositories (apt, dnf, yum, zypper, apk, pacman), Windows Update (WSUS or
 * Microsoft Update), fwupd firmware and macOS softwareupdate, each read by
 * the agent from its last local scan.
 *
 * An administrator can bring an offer in as a native package: the endpoint
 * then installs it from that same source with its own tool, pinned to the
 * offered version, once the package is approved and deployed like any
 * other. The server downloads nothing.
 */
/** The source as people know it. */
export function managerLabel(m: string): string {
  if (m === "windows_update") return "Windows Update";
  if (m === "softwareupdate") return "macOS Software Update";
  if (m === "fwupd") return "fwupd firmware";
  return m;
}

export function RepoUpdatesPanel({
  onUnauthenticated,
  canIntake = false,
}: {
  onUnauthenticated: () => void;
  /** Owners and admins may bring an offer in as a native package. */
  canIntake?: boolean;
}) {
  const list = useAsync(() => patchLiveApi.repoUpdates(), [], {
    onUnauthenticated,
  });
  const [busy, setBusy] = useState<string | undefined>();
  const [message, setMessage] = useState<
    { ok: boolean; text: string } | undefined
  >();
  const rows = list.data?.updates ?? [];

  const bringIn = (key: string, n: NativePackageInput) => {
    setBusy(key);
    setMessage(undefined);
    patchLiveApi
      .createNative(n)
      .then((p) => {
        setMessage({
          ok: true,
          text: `Added "${p.title}" to the catalogue, quarantined. Approve it and deploy it like any package; each machine installs it from its own source.`,
        });
        list.reload();
      })
      .catch((err) =>
        setMessage({
          ok: false,
          text: err instanceof Error ? err.message : "Could not add it",
        }),
      )
      .finally(() => setBusy(undefined));
  };

  return (
    <section aria-label="Repository updates" className="flex flex-col gap-2">
      <h3 className="text-sm font-semibold">
        Updates the machines' own sources offer
      </h3>
      <p className="text-xs text-muted-foreground">
        Read from each machine's last local scan: Linux package caches, Windows
        Update (WSUS or Microsoft Update), fwupd and macOS softwareupdate. Bring
        one in as a native package and the machines install it from that source
        themselves, pinned to this version; the version they report afterwards
        is the check.
      </p>
      {list.error && !list.data ? <Notice>{list.error}</Notice> : null}
      {message ? (
        <Notice tone={message.ok ? "success" : undefined}>
          {message.text}
        </Notice>
      ) : null}
      {list.data && rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          No machine reports a pending update from its own sources.
        </p>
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
              <th>Catalogue</th>
              {canIntake ? (
                <th>
                  <span className="sr-only">Actions</span>
                </th>
              ) : null}
            </tr>
          </thead>
          <tbody>
            {rows.map((u: RepoUpdate) => {
              const key = `${u.manager}/${u.package}/${u.candidate}`;
              const native = nativeFromRepoUpdate(u);
              return (
                <tr key={key} className="border-t">
                  <td className="font-mono text-xs">
                    {u.name ? (
                      <>
                        <span className="font-sans">{u.name}</span>{" "}
                      </>
                    ) : null}
                    {u.package}
                  </td>
                  <td>{managerLabel(u.manager)}</td>
                  <td>{u.installed || "—"}</td>
                  <td>{u.candidate}</td>
                  <td className="text-right" title={u.hostnames.join(", ")}>
                    {u.devices}
                  </td>
                  <td>{u.in_catalog ? "Has it" : "Not imported"}</td>
                  {canIntake ? (
                    <td>
                      {native && !u.in_catalog ? (
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={busy !== undefined}
                          aria-label={`Bring in ${u.package} ${u.candidate} as a native package`}
                          onClick={() => bringIn(key, native)}
                        >
                          {busy === key ? "Adding…" : "Bring in"}
                        </Button>
                      ) : null}
                    </td>
                  ) : null}
                </tr>
              );
            })}
          </tbody>
        </table>
      ) : null}
      {canIntake ? (
        <NativePinForm
          busy={busy !== undefined}
          onSubmit={(n) => bringIn("form", n)}
        />
      ) : null}
    </section>
  );
}

/** A native package typed in: a snap revision, a flatpak commit, or any source's pin. */
function NativePinForm({
  busy,
  onSubmit,
}: {
  busy: boolean;
  onSubmit: (n: NativePackageInput) => void;
}) {
  const [source, setSource] = useState<string>("snap");
  const [name, setName] = useState("");
  const [version, setVersion] = useState("");
  const [kb, setKb] = useState("");
  const [recovery, setRecovery] = useState(false);
  const versionLabel: Record<string, string> = {
    snap: "Revision",
    flatpak: "Commit (64 characters)",
    fwupd: "Firmware version",
    windows_update: "KB",
  };
  const nameLabel: Record<string, string> = {
    flatpak: "Application id",
    windows_update: "Update id",
    fwupd: "Device id",
  };
  return (
    <form
      aria-label="Add a native package"
      className="mt-2 flex flex-wrap items-end gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        const n: NativePackageInput = {
          source,
          name: name.trim(),
          severity: "moderate",
        };
        if (source === "windows_update") n.kb = kb.trim();
        else n.version = version.trim();
        if (source === "fwupd") n.vendor_recovery = recovery;
        onSubmit(n);
      }}
    >
      <div className="field mb-0">
        <label htmlFor="np-source">Source</label>
        <Select value={source} onValueChange={setSource}>
          <SelectTrigger id="np-source">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {NATIVE_SOURCES.map((s) => (
              <SelectItem key={s} value={s}>
                {managerLabel(s)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <div className="field mb-0">
        <label htmlFor="np-name">{nameLabel[source] ?? "Package"}</label>
        <Input
          id="np-name"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </div>
      {source === "windows_update" ? (
        <div className="field mb-0">
          <label htmlFor="np-kb">KB</label>
          <Input
            id="np-kb"
            value={kb}
            onChange={(e) => setKb(e.target.value)}
            placeholder="KB5043080"
          />
        </div>
      ) : (
        <div className="field mb-0">
          <label htmlFor="np-version">
            {versionLabel[source] ?? "Exact version"}
          </label>
          <Input
            id="np-version"
            value={version}
            onChange={(e) => setVersion(e.target.value)}
          />
        </div>
      )}
      {source === "fwupd" ? (
        <label className="flex items-center gap-1.5 text-sm">
          <input
            type="checkbox"
            checked={recovery}
            onChange={(e) => setRecovery(e.target.checked)}
          />
          The vendor documents a recovery for a failed flash
        </label>
      ) : null}
      <Button type="submit" size="sm" disabled={busy || name.trim() === ""}>
        Add native package
      </Button>
    </form>
  );
}
