/**
 * gaps-p10 (G7): the agent's packaged installers, as this server lists them.
 *
 * `/downloads/agent/installers.json` is written by the release build
 * (cmd/dssone-installer-manifest) and served, after the server has checked
 * it against the files and SHA256SUMS, beside the agent binaries. It is a
 * fact about the deployment, not the tenant, and public like SHA256SUMS, so
 * it is read the way the Add devices page already reads SHA256SUMS: a plain
 * GET from the console's origin with no credentials, not through `request`
 * (which is for the authenticated /api/v1 surface).
 *
 * "signed" is true only when the build's own verification step checked those
 * exact bytes; the server refuses to start on a manifest that claims a
 * signature without the scheme and the check. Everything the console says
 * about signing comes from here.
 */

export type InstallerKind =
  "msi" | "exe" | "pkg" | "dmg" | "zip" | "deb" | "rpm";
export type InstallerOs = "windows" | "macos" | "linux";

export interface InstallerSignature {
  signed: boolean;
  /** authenticode | developer-id | developer-id+notarized | gpg | apt-repository */
  scheme?: string;
  notarized?: boolean;
  /** The check the build ran on these bytes, e.g. "rpm -K". */
  verified_by?: string;
}

export interface AgentInstaller {
  file: string;
  kind: InstallerKind;
  os: InstallerOs;
  /** amd64 | arm64 | universal */
  arch: string;
  version: string;
  size: number;
  sha256: string;
  signature: InstallerSignature;
}

export interface InstallerRepository {
  kind: "apt" | "yum";
  files: string[];
  /** The public key file to import, present only when the metadata is signed. */
  key?: string;
  signature: InstallerSignature;
}

export interface InstallersManifest {
  schema: number;
  version: string;
  installers: AgentInstaller[];
  repositories?: InstallerRepository[];
}

/** Where the manifest and every installer it names are served. */
export const AGENT_DOWNLOADS = "/downloads/agent/";

/**
 * This server's installers manifest. A current server with no installers
 * serves an empty one; undefined is an older server's 404 (its agent folder
 * holds only the raw binaries, which keep working).
 */
export async function agentInstallers(
  fetcher: typeof fetch = fetch,
): Promise<InstallersManifest | undefined> {
  const r = await fetcher(`${AGENT_DOWNLOADS}installers.json`, {
    credentials: "omit",
  });
  if (r.status === 404) return undefined;
  if (!r.ok) throw new Error(`Couldn't read the installer list (${r.status})`);
  const m = (await r.json()) as InstallersManifest;
  if (!m || m.schema !== 1 || !Array.isArray(m.installers)) {
    throw new Error(
      "This server's installer list is in a format this console can't read",
    );
  }
  return m;
}

/** The download URL for one file the manifest names. */
export function installerUrl(file: string): string {
  return `${AGENT_DOWNLOADS}${file.split("/").map(encodeURIComponent).join("/")}`;
}
