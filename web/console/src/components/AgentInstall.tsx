import { Download } from "lucide-react";
import type { CreatedToken } from "../lib/api";
import {
  enrolmentUnavailable,
  fleetInstallCommand,
  installCommands,
  installerFiles,
  manualInstallCommand,
  type InstallerFile,
} from "../lib/format";
import { zipOneFile } from "../lib/zip";
import { Button } from "@/components/ui/button";

/** Saves one installer: the script, or for macOS the script zipped executable. */
export function downloadInstaller(file: InstallerFile): void {
  const bytes = new TextEncoder().encode(file.script);
  const blob = file.inner
    ? new Blob([zipOneFile(file.inner, bytes, 0o755)], {
        type: "application/zip",
      })
    : new Blob([bytes], { type: "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = file.filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  // Revoked after the click has handed the blob to the download.
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/**
 * What to do with a freshly minted token: three commands, one per system, each
 * downloading, verifying, installing and enrolling; three installer files with
 * the code baked in; and the MSI for IT behind a disclosure.
 *
 * The code is shown once and stored only as a hash, so the files are built here,
 * in the browser, at mint time.
 */
export function AgentInstall({
  token,
  groupName,
}: {
  token: CreatedToken;
  groupName?: string;
}) {
  const unavailable = enrolmentUnavailable(token);
  if (unavailable) return <div className="text-xs text-muted-foreground mt-1.5">{unavailable}</div>;

  const manual = manualInstallCommand(token);
  if (manual) {
    return (
      <div className="agent-install">
        <div className="text-xs text-muted-foreground mt-1.5">
          This server does not host the agent. Install it from your release
          bundle, then run as administrator (or with sudo):
        </div>
        <div className="secret command">{manual}</div>
      </div>
    );
  }

  const commands = installCommands(token);
  const files = installerFiles(token);
  const fleet = fleetInstallCommand(token);

  return (
    <div className="agent-install">
      <div className="text-xs text-muted-foreground mt-1.5">
        Run one of these on the device. It downloads the agent, checks it,
        installs it and enrols the device
        {groupName ? (
          <>
            {" "}
            into the <strong>{groupName}</strong> device group
          </>
        ) : null}
        .
      </div>
      {commands.map((c) => (
        <div key={c.platform} className="agent-install-command">
          <span className="text-xs text-muted-foreground mt-1.5">{c.platform}</span>
          <div className="secret command">{c.command}</div>
        </div>
      ))}
      <div className="text-xs text-muted-foreground mt-1.5">
        Run PowerShell as administrator, or keep <code>sudo</code>, to protect
        the whole machine. Without it the agent installs for the signed-in user
        only.
      </div>

      <span className="eyebrow agent-install-eyebrow">
        Or download an installer
      </span>
      <div className="agent-install-files">
        {files.map((f) => (
          <div key={f.platform} className="agent-install-file">
            <Button variant="outline"
              type="button"
              onClick={() => downloadInstaller(f)}
            >
              <Download size={15} aria-hidden="true" />
              {f.platform}
            </Button>
            <span className="text-xs text-muted-foreground mt-1.5">{f.howTo}</span>
          </div>
        ))}
      </div>
      <div className="text-xs text-muted-foreground mt-1.5">
        The files contain this token: delete them once the device shows up.
      </div>

      {fleet ? (
        <details className="agent-install-fleet">
          <summary>
            Fleet deployment (Intune / Configuration Manager / Group Policy)
          </summary>
          <div className="secret command">{fleet}</div>
          {fleet.includes("EXTENSION_UPDATE_URL") ? (
            <div className="text-xs text-muted-foreground mt-1.5">
              EXTENSION_UPDATE_URL also installs the DSS ONE browser extension
              in Chrome and Edge. They honour it only on machines joined to a
              domain or Entra ID, or enrolled in Intune.
            </div>
          ) : null}
        </details>
      ) : null}
    </div>
  );
}
