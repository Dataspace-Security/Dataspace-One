import { useState } from "react";
import { BadgeCheck, Check, Copy, Download, ShieldAlert } from "lucide-react";
import { toast } from "sonner";
import {
  installerUrl,
  type AgentInstaller,
  type InstallerOs,
  type InstallersManifest,
} from "../lib/api-p10";
import {
  fileTrust,
  installerMeta,
  installersFor,
  repoLines,
  shortSha,
  type TrustChip,
} from "../lib/installers";
import { formatBytes } from "../lib/format";
import { OsMark } from "./OsMark";
import { cn } from "@/lib/utils";
import { buttonVariants } from "@/components/ui/button";
import { CodeBlock, COPIED_MS } from "@/components/ui/code-block";
import { Hint } from "@/components/ui/hint";
import { IconTile } from "@/components/ui/icon-tile";
import { StatusChip } from "@/components/ui/status-chip";

/**
 * gaps-p10 (G7): the packaged installers on Add devices, from this server's
 * installers.json. Every signed/unsigned word comes from the manifest.
 */

/** add-devices.html's trust chip: tinted, 18 px, rosette icon when signed. */
export function TrustBadge({
  trust,
  className,
  plain,
}: {
  trust: TrustChip;
  className?: string;
  /** Inside another control (an OS card): no focusable tooltip trigger of
   *  its own; the control carries the sentence. */
  plain?: boolean;
}) {
  const chip = (
    <StatusChip
      tone={trust.tone}
      variant="tint"
      className={cn(
        "h-[18px] gap-1 px-1.5 text-[11px] [&_svg]:size-3",
        plain && className,
      )}
      data-testid="trust-chip"
    >
      {trust.tone === "success" ? (
        <BadgeCheck aria-hidden="true" />
      ) : (
        <ShieldAlert aria-hidden="true" />
      )}
      {trust.label}
    </StatusChip>
  );
  if (plain) return chip;
  return (
    <Hint text={trust.hint}>
      <span
        tabIndex={0}
        className={cn(
          "inline-flex shrink-0 rounded-[6px] outline-none focus-visible:ring-2 focus-visible:ring-ring",
          className,
        )}
      >
        {chip}
      </span>
    </Hint>
  );
}

/** Copies an installer's full SHA-256; shows the first 12 digits. */
export function CopySha({
  installer,
  compact,
}: {
  installer: AgentInstaller;
  compact?: boolean;
}) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(installer.sha256);
      setCopied(true);
      toast("Copied", { description: `SHA-256 of ${installer.file}` });
      setTimeout(() => setCopied(false), COPIED_MS);
    } catch {
      toast("Couldn't copy the checksum");
    }
  };
  return (
    <Hint text="Copy this file's SHA-256, to check a download with sha256sum, shasum -a 256 or Get-FileHash.">
      <button
        type="button"
        onClick={() => void copy()}
        aria-label={`Copy SHA-256 of ${installer.file}`}
        className="inline-flex items-center gap-1 rounded-[6px] px-1 font-mono text-[11.5px] text-foreground-secondary outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring"
      >
        {compact ? null : <span>SHA-256 {shortSha(installer.sha256)}…</span>}
        {copied ? (
          <Check className="size-3.5" aria-hidden="true" />
        ) : (
          <Copy className="size-3.5" aria-hidden="true" />
        )}
      </button>
    </Hint>
  );
}

function downloadExt(i: AgentInstaller): string {
  return `.${i.kind}`;
}

/**
 * One device, step 2: the system's installer package under the command, with
 * its size, version, signed state and checksum. The code is not inside the
 * package; the line says how it gets in.
 */
export function PackageLine({
  installer,
  howToEnrol,
}: {
  installer: AgentInstaller;
  howToEnrol: string;
}) {
  return (
    <div
      className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-[10px] border border-border px-3 py-2.5"
      data-testid="package-line"
    >
      <IconTile tone={installer.os} className="size-8 max-sm:size-8">
        <OsMark os={installer.os} />
      </IconTile>
      <div className="min-w-0 flex-1 basis-56">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-semibold [overflow-wrap:anywhere]">
            {installer.file}
          </span>
          <TrustBadge trust={fileTrust(installer)} />
        </div>
        <div className="text-xs text-muted-foreground">
          {installerMeta(installer)} · {howToEnrol}
        </div>
        <CopySha installer={installer} />
      </div>
      <a
        className={buttonVariants({ intent: "neutral", size: "sm" })}
        href={installerUrl(installer.file)}
        download={installer.file}
      >
        <Download aria-hidden="true" />
        Download {downloadExt(installer)}
      </a>
    </div>
  );
}

const CARD: Record<InstallerOs, { tools: string; hint: string }> = {
  windows: {
    tools: "Intune · ConfigMgr · GPO",
    hint: "The Windows installer package for Intune (Win32 app), Configuration Manager or Group Policy; pass the code as TOKEN=.",
  },
  macos: {
    tools: "Jamf · Intune · Kandji",
    hint: "The macOS installer package; write TOKEN= to /etc/dssone/agent.env first, and deploy the profiles in deploy/macos/profiles beside it.",
  },
  linux: {
    tools: "apt · dnf · Ansible",
    hint: "The .deb and .rpm packages; write TOKEN= to /etc/dssone/agent.env before installing, or install from this server's repository.",
  },
};

const OS_ORDER: InstallerOs[] = ["windows", "macos", "linux"];

/**
 * Many devices, step 2: add-devices.html's three package cards (MSI, PKG,
 * .deb/.rpm), each with its real file, size, version, signed state and a
 * download; then every file with its checksum, and the repository lines.
 */
export function PackageCards({
  manifest,
  origin,
}: {
  manifest: InstallersManifest;
  origin: string;
}) {
  const repos = repoLines(manifest, origin);
  return (
    <div className="flex min-w-0 flex-col gap-3" data-testid="package-cards">
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        {OS_ORDER.map((os) => {
          const list = installersFor(manifest, os);
          const primary =
            list.find((i) => i.arch === "amd64" || i.arch === "universal") ??
            list[0];
          const title =
            os === "linux"
              ? list.length > 0
                ? (["deb", "rpm"] as const)
                    .filter((k) => list.some((i) => i.kind === k))
                    .map((k) => `.${k}`)
                    .join(" / ")
                : ".deb / .rpm"
              : (primary?.file ??
                (os === "windows" ? "Windows MSI" : "macOS .pkg"));
          return (
            <div
              key={os}
              data-os={os}
              className="flex min-w-0 items-start gap-3 rounded-[10px] border border-border bg-card px-3.5 py-3"
            >
              <IconTile tone={list.length ? os : "neutral"}>
                <OsMark os={os} />
              </IconTile>
              <div className="min-w-0 flex-1">
                <Hint text={CARD[os].hint}>
                  <span
                    tabIndex={0}
                    className="block truncate text-sm font-semibold outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    {title}
                  </span>
                </Hint>
                <div className="text-xs text-muted-foreground">
                  {CARD[os].tools}
                </div>
                {primary ? (
                  <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-foreground-secondary">
                    <span>
                      {formatBytes(primary.size)} · v{primary.version}
                    </span>
                    <TrustBadge trust={fileTrust(primary)} />
                  </div>
                ) : (
                  <div className="mt-1 text-xs text-foreground-secondary">
                    Not published on this server. The{" "}
                    {os === "macos"
                      ? ".pkg needs a Mac to build; the release workflow attaches it"
                      : "release build makes it"}
                    ; use the commands below meanwhile.
                  </div>
                )}
              </div>
              {primary ? (
                <Hint
                  text={`Download ${primary.file} (${formatBytes(primary.size)}).`}
                >
                  <a
                    className={buttonVariants({
                      intent: "export",
                      size: "icon-sm",
                    })}
                    href={installerUrl(primary.file)}
                    download={primary.file}
                    aria-label={`Download ${primary.file}`}
                  >
                    <Download aria-hidden="true" />
                  </a>
                </Hint>
              ) : null}
            </div>
          );
        })}
      </div>

      <details className="text-sm" data-testid="installer-files">
        <summary className="cursor-pointer text-xs text-foreground-secondary">
          All installer files and checksums ({manifest.installers.length})
        </summary>
        <div className="table-wrap mt-2 overflow-hidden rounded-lg border border-border">
          <table className="table-cards text-xs">
            <thead>
              <tr>
                <th>File</th>
                <th>Size</th>
                <th>Version</th>
                <th>Signature</th>
                <th>SHA-256</th>
                <th>
                  <span className="sr-only">Download</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {manifest.installers.map((i) => (
                <tr key={i.file}>
                  <td
                    data-label="File"
                    data-wide
                    className="font-medium [overflow-wrap:anywhere]"
                  >
                    {i.file}
                  </td>
                  <td data-label="Size" className="whitespace-nowrap">
                    {formatBytes(i.size)}
                  </td>
                  <td data-label="Version">v{i.version}</td>
                  <td data-label="Signature">
                    <TrustBadge trust={fileTrust(i)} />
                  </td>
                  <td data-label="SHA-256">
                    <CopySha installer={i} />
                  </td>
                  <td>
                    <a
                      className="inline-flex items-center gap-1 text-link hover:underline"
                      href={installerUrl(i.file)}
                      download={i.file}
                      aria-label={`Download ${i.file}`}
                    >
                      <Download className="size-3.5" aria-hidden="true" />
                      Download
                    </a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="m-0 mt-1.5 text-xs text-muted-foreground">
          Every file is also in this server's SHA256SUMS, which the install
          scripts check downloads against.
        </p>
        {repos.length > 0 ? (
          <div className="mt-3 flex flex-col gap-1.5" data-testid="repo-lines">
            <span className="text-xs font-medium text-foreground-secondary">
              Install from this server as a repository
            </span>
            {repos.map((r) => (
              <div key={r.kind} className="flex min-w-0 flex-col gap-1">
                <span className="text-xs text-muted-foreground">
                  {r.kind === "apt"
                    ? "apt sources line"
                    : "dnf / yum repository"}
                  {r.signed
                    ? ""
                    : " (metadata unsigned: trust is turned off, so don't keep this in production)"}
                </span>
                <CodeBlock code={r.line} label={`${r.kind} repository line`} />
              </div>
            ))}
          </div>
        ) : null}
      </details>
    </div>
  );
}
