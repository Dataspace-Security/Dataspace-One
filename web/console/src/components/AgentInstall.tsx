import type { ReactNode } from "react";
import { CloudOff, Download } from "lucide-react";
import type { CreatedToken } from "../lib/api";
import {
  enrolmentUnavailable,
  fleetInstallCommand,
  fleetScriptCommand,
  installCommands,
  installerFiles,
  manualInstallCommand,
  type InstallerFile,
} from "../lib/format";
import { fleetRecipes, NO_MSI_NOTE } from "../lib/agentInstall";
import { zipOneFile } from "../lib/zip";
import { Button } from "@/components/ui/button";
import { CodeBlock } from "@/components/ui/code-block";
import { NoticeCard } from "@/components/ui/notice-card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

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
 * The deployment's own word that it serves no agent (`agent_distribution_enabled`
 * false on /auth/methods): a command that downloads from an origin with
 * nothing to download is a broken install on every machine it is run on, so
 * the download commands and files give way to this card and the pointer to
 * the operator. `children` is what still works: the manual enroll command,
 * because the agent listener is a separate setting.
 */
export function DownloadsOffNotice({ children }: { children?: ReactNode }) {
  return (
    <NoticeCard
      icon={<CloudOff />}
      title="Agent downloads are not enabled on this deployment."
    >
      Ask the operator to start the server with the agent distribution settings
      — the directory of agent binaries and the console's public origin — so
      these installers have something to download.
      {children}
    </NoticeCard>
  );
}

/**
 * What to do with a freshly minted token: one command per system, each
 * downloading, verifying, installing and enrolling; three installer files with
 * the code baked in; and the MSI for IT behind a disclosure. Every command is a
 * CodeBlock with its own copy button.
 *
 * The code is shown once and stored only as a hash, so the files are built here,
 * in the browser, at mint time.
 *
 * `agentDistributionEnabled` is the deployment's own word (the console's
 * /auth/methods): when it is false no download links or installer files are
 * offered at all, because this server cannot serve the agent, and the one-line
 * enroll command stays — the agent listener is a separate setting and may well
 * be reachable even when the binaries are not.
 *
 * `msiHosted` is whether this server's SHA256SUMS lists the Windows MSI (see
 * sumsListMsi). When it is false the fleet disclosure offers no MSI command,
 * which would download a 404, and gives FleetInstall's note and the
 * windows.ps1 one-liner instead. Left out, the disclosure keeps its MSI
 * command, as for a caller that has not read the list.
 */
export function AgentInstall({
  token,
  groupName,
  agentDistributionEnabled,
  msiHosted,
}: {
  token: CreatedToken;
  groupName?: string;
  agentDistributionEnabled?: boolean;
  msiHosted?: boolean;
}) {
  const unavailable = enrolmentUnavailable(token);
  if (unavailable)
    return (
      <div className="mt-1.5 text-xs text-muted-foreground">{unavailable}</div>
    );

  if (agentDistributionEnabled === false) {
    const manual = manualInstallCommand(token);
    return (
      <div className="agent-install flex flex-col gap-2">
        <DownloadsOffNotice>
          {manual ? (
            <>
              <div className="mt-2 text-xs">
                Until then, put the agent on the device from your release bundle
                and enroll it — as administrator (or with sudo):
              </div>
              <CodeBlock
                className="mt-1.5"
                code={manual}
                label="Enroll command"
              />
            </>
          ) : null}
        </DownloadsOffNotice>
      </div>
    );
  }

  const manual = manualInstallCommand(token);
  if (manual) {
    return (
      <div className="agent-install flex flex-col gap-1.5">
        <div className="text-xs text-muted-foreground">
          This server does not host the agent. Install it from your release
          bundle, then run as administrator (or with sudo):
        </div>
        <CodeBlock code={manual} label="Enroll command" />
      </div>
    );
  }

  const commands = installCommands(token);
  const files = installerFiles(token);
  const fleet = fleetInstallCommand(token);
  const fleetScript = fleetScriptCommand(token);
  // Without the MSI on this server, the same Windows wording the fleet
  // recipes use when there is no MSI (Intune and Configuration Manager/GPO).
  const noMsi =
    msiHosted === false
      ? fleetRecipes(token, { msiHosted: false }).filter(
          (r) => r.id === "intune" || r.id === "gpo",
        )
      : [];

  return (
    <div className="agent-install flex min-w-0 flex-col gap-2">
      <div className="text-xs text-muted-foreground">
        Run one of these on the device. It downloads the agent, checks it,
        installs it and enrolls the device
        {groupName ? (
          <>
            {" "}
            into the <strong className="text-foreground">
              {groupName}
            </strong>{" "}
            device group
          </>
        ) : null}
        .
      </div>
      {commands.map((c) => (
        <div
          key={c.platform}
          className="agent-install-command flex min-w-0 flex-col gap-1"
        >
          <span className="text-xs font-medium text-foreground-secondary">
            {c.platform}
          </span>
          <CodeBlock code={c.command} label={`${c.platform} command`} />
        </div>
      ))}
      <div className="text-xs text-muted-foreground">
        Run PowerShell as administrator, or keep <code>sudo</code>, to protect
        the whole machine. Without it the agent installs for the signed-in user
        only.
      </div>

      <span className="mt-2 text-xs font-medium text-foreground-secondary">
        Or download an installer
      </span>
      <div className="flex flex-col gap-2">
        {files.map((f) => (
          <div
            key={f.platform}
            className="flex flex-wrap items-center gap-x-3 gap-y-1"
          >
            <Button
              variant="outline"
              size="sm"
              type="button"
              onClick={() => downloadInstaller(f)}
            >
              <Download aria-hidden="true" />
              {f.platform}
            </Button>
            <span className="min-w-0 flex-1 basis-60 text-xs text-muted-foreground">
              {f.howTo}
            </span>
          </div>
        ))}
      </div>
      <div className="text-xs text-muted-foreground">
        The files contain this token: delete them once the device shows up.
      </div>

      {fleet && msiHosted !== false ? (
        <details className="agent-install-fleet mt-1 text-sm">
          <summary className="cursor-pointer text-foreground-secondary">
            Fleet deployment (Intune / Configuration Manager / Group Policy)
          </summary>
          <CodeBlock className="mt-2" code={fleet} label="MSI command" />
          {fleet.includes("EXTENSION_UPDATE_URL") ? <ExtensionNote /> : null}
        </details>
      ) : null}
      {msiHosted === false && fleetScript ? (
        <details className="agent-install-fleet mt-1 text-sm">
          <summary className="cursor-pointer text-foreground-secondary">
            Fleet deployment (Intune / Configuration Manager / Group Policy)
          </summary>
          <p
            role="note"
            className="m-0 mt-2 rounded-[10px] border border-tone-warning-dot/40 bg-tone-warning-bg px-3 py-2 text-xs text-tone-warning-fg"
          >
            {NO_MSI_NOTE}
          </p>
          <CodeBlock
            className="mt-2"
            code={fleetScript}
            label="PowerShell fleet command"
          />
          {noMsi.length > 0 ? (
            <p className="m-0 mt-1.5 text-xs text-muted-foreground">
              {noMsi.map((r, i) => (
                <span key={r.id}>
                  {i > 0 ? <br /> : null}
                  {r.label}: {r.howTo[0]}
                </span>
              ))}
              <br />
              {noMsi[0]!.howTo[1]}
            </p>
          ) : null}
        </details>
      ) : null}
    </div>
  );
}

function ExtensionNote() {
  return (
    <div className="mt-1.5 text-xs text-muted-foreground">
      EXTENSION_UPDATE_URL also installs the DSS ONE browser extension in Chrome
      and Edge. They honour it only on machines joined to a domain or Entra ID,
      or enrolled in Intune.
    </div>
  );
}

/**
 * A fleet token's commands, one tab per management tool: Intune,
 * Configuration Manager/GPO, Jamf, Linux and golden images. Each tab is a
 * CodeBlock and two lines on where it goes. Where the server hosts no agent
 * there is nothing to push, and this falls back to AgentInstall's notice and
 * manual enroll command.
 */
export function FleetInstall({
  token,
  groupName,
  agentDistributionEnabled,
  msiHosted = false,
}: {
  token: CreatedToken;
  groupName?: string;
  agentDistributionEnabled?: boolean;
  /** This server's SHA256SUMS lists the Windows MSI (see sumsListMsi). */
  msiHosted?: boolean;
}) {
  const recipes =
    agentDistributionEnabled === false
      ? []
      : fleetRecipes(token, { msiHosted });
  if (recipes.length === 0) {
    return (
      <AgentInstall
        token={token}
        groupName={groupName}
        agentDistributionEnabled={agentDistributionEnabled}
        msiHosted={msiHosted}
      />
    );
  }
  return (
    <Tabs defaultValue={recipes[0]!.id} className="min-w-0">
      {/* Five tabs do not fit a phone: the list scrolls sideways inside
          itself, never the page. */}
      <div className="max-w-full overflow-x-auto">
        <TabsList className="bg-muted">
          {recipes.map((r) => (
            <TabsTrigger key={r.id} value={r.id} className="flex-none">
              {r.label}
            </TabsTrigger>
          ))}
        </TabsList>
      </div>
      {recipes.map((r) => (
        <TabsContent
          key={r.id}
          value={r.id}
          className="flex min-w-0 flex-col gap-2"
        >
          {r.note ? (
            <p
              role="note"
              className="m-0 rounded-[10px] border border-tone-warning-dot/40 bg-tone-warning-bg px-3 py-2 text-xs text-tone-warning-fg"
            >
              {r.note}
            </p>
          ) : null}
          <CodeBlock code={r.code} label={`${r.label} command`} />
          <p className="m-0 text-xs text-muted-foreground">
            {r.howTo[0]}
            <br />
            {r.howTo[1]}
          </p>
          {r.extensionNote ? <ExtensionNote /> : null}
        </TabsContent>
      ))}
    </Tabs>
  );
}
