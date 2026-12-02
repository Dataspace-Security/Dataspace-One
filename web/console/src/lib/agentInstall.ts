/**
 * What the Add devices page needs to decide, kept out of the components so it
 * can be tested on its own: which system the visitor is on, which systems this
 * server actually has an agent for, the one command for one device, the
 * fleet recipes, a token's status, and which device is the one that just
 * joined.
 *
 * The commands themselves still come from lib/format.ts (`installCommands`,
 * `fleetInstallCommand`, `manualInstallCommand`): nothing here invents a
 * command those do not already produce, apart from the bare `msiexec` line
 * Intune's install-command field takes, which is the second half of the one
 * `fleetInstallCommand` runs.
 */
import type { CreatedToken, Device, EnrollmentToken } from "./api";
import type { StatusTone } from "@/components/ui/status-chip";
import {
  enrolmentUnavailable,
  fleetInstallCommand,
  fleetScriptCommand,
  installCommands,
  manualInstallCommand,
} from "./format";

export type OsId = "windows" | "macos" | "linux";

export interface OsChoice {
  id: OsId;
  name: string;
  /** What runs the command, after "Run this on the device". */
  hint: string;
  /** Where the agent runs, before the architectures in the tile caption. */
  versions?: string;
}

export const OS_CHOICES: readonly OsChoice[] = [
  {
    id: "windows",
    name: "Windows",
    hint: "as administrator, in PowerShell",
    versions: "10, 11",
  },
  { id: "macos", name: "macOS", hint: "in Terminal" },
  {
    id: "linux",
    name: "Linux",
    hint: "in a terminal, with sudo",
    versions: "systemd",
  },
];

/** The system this browser runs on, or Windows when it cannot tell. */
export function detectOS(
  nav: {
    userAgent?: string;
    userAgentData?: { platform?: string };
  } = (typeof navigator === "undefined" ? {} : navigator) as {
    userAgent?: string;
    userAgentData?: { platform?: string };
  },
): OsId {
  const platform = nav.userAgentData?.platform ?? "";
  const ua = nav.userAgent ?? "";
  const probe = `${platform} ${ua}`;
  // A phone is not where the agent goes; fall through to the default.
  if (/Android|iPhone|iPad|CrOS/i.test(ua)) return "windows";
  if (/mac/i.test(probe)) return "macos";
  if (/linux|x11/i.test(probe)) return "linux";
  return "windows";
}

const ARCH_LABEL: Record<OsId, Record<string, string>> = {
  windows: { amd64: "x64", arm64: "arm64", "386": "x86" },
  macos: { arm64: "Apple silicon", amd64: "Intel" },
  linux: { amd64: "x64", arm64: "arm64", "386": "x86" },
};

/** The Windows MSI the fleet recipes push, as the agent folder names it. */
export const AGENT_MSI = "DataspaceOneAgent-x64.msi";

/**
 * Whether a server's /downloads/agent/SHA256SUMS lists the Windows MSI. The
 * fleet recipes that download or wrap it are offered only then: without it
 * /downloads/agent/DataspaceOneAgent-x64.msi is a 404.
 */
export function sumsListMsi(text: string): boolean {
  return text
    .split("\n")
    .some(
      (line) =>
        (line.trim().split(/\s+/)[1]?.replace(/^\*/, "") ?? "") === AGENT_MSI,
    );
}

/** What the release build publishes, for when the server's list is unknown. */
export const DEFAULT_ARCHES: Record<OsId, string[]> = {
  windows: ["x64", "arm64"],
  macos: ["Apple silicon", "Intel"],
  linux: ["x64", "arm64"],
};

/**
 * The agent architectures a server's /downloads/agent/SHA256SUMS lists, per
 * system. A system with an empty list has no agent on this server, and the
 * install script for it would stop with "No agent is published".
 */
export function parseAgentSums(text: string): Record<OsId, string[]> {
  const out: Record<OsId, string[]> = { windows: [], macos: [], linux: [] };
  const goos: Record<string, OsId> = {
    windows: "windows",
    darwin: "macos",
    linux: "linux",
  };
  for (const line of text.split("\n")) {
    const name = line.trim().split(/\s+/)[1]?.replace(/^\*/, "") ?? "";
    const m =
      /^dssone-agent-(windows|darwin|linux)-(amd64|arm64|386)(\.exe)?$/.exec(
        name,
      );
    if (!m) continue;
    const os = goos[m[1]!]!;
    const label = ARCH_LABEL[os][m[2]!]!;
    if (!out[os].includes(label)) out[os].push(label);
  }
  // A stable order: the order the release lists them in.
  for (const os of Object.keys(out) as OsId[]) {
    const order = Object.values(ARCH_LABEL[os]);
    out[os].sort((a, b) => order.indexOf(a) - order.indexOf(b));
  }
  return out;
}

/** The tile caption: versions, then architectures. */
export function osCaption(choice: OsChoice, arches: string[]): string {
  return [choice.versions, arches.join(", ")].filter(Boolean).join(" · ");
}

/** The single-use code's lifetimes. The server takes whole days. */
export const EXPIRY_CHOICES = [
  { days: 1, label: "24 h" },
  { days: 3, label: "3 days" },
  { days: 7, label: "7 days" },
] as const;

/** The placeholder a command shows until the code exists. */
export const CODE_PLACEHOLDER = "dsone1.…";

/**
 * The command the page shows for `os` before any code exists: the real shape,
 * with the code elided. `origin` is where this console is served from, which is
 * the origin the installer scripts come from on a deployment that hosts them.
 */
export function previewCommand(
  os: OsId,
  downloadsOff: boolean,
  origin: string,
): string {
  if (downloadsOff) return `dssone-agent install ${CODE_PLACEHOLDER}`;
  const fake = "dsone1.PLACEHOLDER";
  const cmd = commandFor(
    installCommands({ enrolment_code: fake, installer_url: origin }),
    os,
  );
  return cmd
    ? cmd.replace(fake, CODE_PLACEHOLDER)
    : `dssone-agent install ${CODE_PLACEHOLDER}`;
}

function commandFor(
  commands: { platform: string; command: string }[],
  os: OsId,
): string | undefined {
  const prefix = OS_CHOICES.find((c) => c.id === os)!.name;
  return commands.find((c) => c.platform.startsWith(prefix))?.command;
}

/** What Step 2 offers once the code exists. */
export type OneDeviceCommand =
  | { kind: "install"; command: string }
  | { kind: "manual"; command: string }
  | { kind: "unavailable"; reason: string };

export function oneDeviceCommand(
  token: CreatedToken,
  os: OsId,
): OneDeviceCommand {
  const unavailable = enrolmentUnavailable(token);
  if (unavailable) return { kind: "unavailable", reason: unavailable };
  const command = commandFor(installCommands(token), os);
  if (command) return { kind: "install", command };
  const manual = manualInstallCommand(token);
  if (manual) return { kind: "manual", command: manual };
  return { kind: "unavailable", reason: unavailable ?? "" };
}

/** The `msiexec` line Intune's install-command field takes. */
export function msiInstallLine(token: CreatedToken): string | undefined {
  const fleet = fleetInstallCommand(token);
  if (!fleet) return undefined;
  const at = fleet.indexOf("msiexec ");
  return at < 0 ? undefined : fleet.slice(at);
}

/** One tab of the fleet recipes. */
export interface FleetRecipe {
  id: "intune" | "gpo" | "jamf" | "linux" | "image";
  label: string;
  code: string;
  /** Two short lines: where it goes, and what it does. */
  howTo: [string, string];
  /** The EXTENSION_UPDATE_URL note: Intune and Configuration Manager/GPO only. */
  extensionNote?: boolean;
  /** A note shown above the command (the Windows tabs when there is no MSI). */
  note?: string;
}

/** The Windows tabs' note on a server whose agent folder has no MSI. */
export const NO_MSI_NOTE =
  "This server doesn't host the Windows MSI; use the PowerShell one-liner (windows.ps1) or ask your admin to add the MSI to the agent folder.";

/**
 * The commands for pushing the agent with a management tool, from a freshly
 * minted token. Empty when the server hosts no agent (the page then shows
 * the manual enroll command) or there is no code.
 */
export function fleetRecipes(
  token: CreatedToken,
  { msiHosted = false }: { msiHosted?: boolean } = {},
): FleetRecipe[] {
  const commands = installCommands(token);
  const fleet = fleetInstallCommand(token);
  const msi = msiInstallLine(token);
  const script = fleetScriptCommand(token);
  const mac = commandFor(commands, "macos");
  const linux = commandFor(commands, "linux");
  const code = token.enrolment_code;
  if (!fleet || !msi || !script || !mac || !linux || !code) return [];
  const extension = fleet.includes("EXTENSION_UPDATE_URL");
  // Without the MSI on this server, the Windows tabs push the windows.ps1
  // one-liner instead: never a command that downloads a 404.
  const windows: FleetRecipe[] = msiHosted
    ? [
        {
          id: "intune",
          label: "Intune",
          code: msi,
          howTo: [
            "Wrap DataspaceOneAgent-x64.msi (from this server's /downloads/agent/) as a Win32 app and use this as its install command, install behaviour System.",
            "It installs the agent as a service on Windows 10 and 11 x64 and enrolls the device.",
          ],
          extensionNote: extension,
        },
        {
          id: "gpo",
          label: "Configuration Manager / GPO",
          code: fleet,
          howTo: [
            "Run it as SYSTEM from a Configuration Manager package or a Group Policy computer startup script.",
            "It downloads the MSI from this server and installs it silently.",
          ],
          extensionNote: extension,
        },
      ]
    : [
        {
          id: "intune",
          label: "Intune",
          code: script,
          note: NO_MSI_NOTE,
          howTo: [
            "Add it to Intune as a Windows PowerShell platform script, run with system credentials (not the signed-in user's) in 64-bit PowerShell.",
            "It downloads the agent from this server, checks its SHA-256 and installs it as a service; DSSONE_REQUIRE_SYSTEM makes a run without administrator rights fail instead of installing for one user.",
          ],
        },
        {
          id: "gpo",
          label: "Configuration Manager / GPO",
          code: script,
          note: NO_MSI_NOTE,
          howTo: [
            "Run it as SYSTEM from a Configuration Manager package or a Group Policy computer startup script.",
            "It downloads the agent from this server, checks its SHA-256 and installs it as a service.",
          ],
        },
      ];
  return [
    ...windows,
    {
      id: "jamf",
      label: "Jamf",
      code: mac,
      howTo: [
        "Add it to a Jamf Pro policy as a script; Jamf runs scripts as root, so the agent installs for the whole Mac.",
        "The browser extension needs the dssone-extension profile from deploy/macos/profiles.",
      ],
    },
    {
      id: "linux",
      label: "Linux",
      code: linux,
      howTo: [
        "Run it as root from Ansible, Puppet, Salt or cloud-init on machines with systemd.",
        "For the .deb or .rpm packages instead, write TOKEN=<this code> to /etc/dssone/agent.env before installing them.",
      ],
    },
    {
      id: "image",
      label: "Golden image",
      code: `sudo dssone-agent install '${code}'`,
      howTo: [
        "Build the image with the agent installed but not enrolled, then run this on each clone's first boot (cloud-init or a startup task).",
        "Keep the code out of the image itself; unlimited Max uses is meant for this.",
      ],
    },
  ];
}

/** How a token in the list reads, and its chip tone. */
export function tokenStatus(
  token: Pick<
    EnrollmentToken,
    "revoked_at" | "usable" | "max_uses" | "uses" | "expires_at"
  >,
  now: number = Date.now(),
): {
  label: "Active" | "Unlimited" | "Spent" | "Expired" | "Revoked";
  tone: StatusTone;
} {
  if (token.revoked_at) return { label: "Revoked", tone: "danger" };
  if (token.usable) {
    return token.max_uses === 0
      ? { label: "Unlimited", tone: "info" }
      : { label: "Active", tone: "success" };
  }
  if (new Date(token.expires_at).getTime() <= now) {
    return { label: "Expired", tone: "neutral" };
  }
  return { label: "Spent", tone: "neutral" };
}

/** A token minted on this page for one device. */
export function isSingleUse(token: Pick<EnrollmentToken, "max_uses">): boolean {
  return token.max_uses === 1;
}

// The device's EnrolledAt comes from the server's clock and the mint time from
// this browser's; allow for the two disagreeing.
const CLOCK_SKEW_MS = 2 * 60_000;

/**
 * The device that enrolled with the code minted at `mintedAt` into `groupId`
 * (undefined for tenant-wide): the newest one in that group enrolled since.
 */
export function findJoinedDevice(
  devices: Device[],
  groupId: string | undefined,
  mintedAt: number,
): Device | undefined {
  return devices
    .filter(
      (d) =>
        (d.DeviceGroupID ?? undefined) === (groupId || undefined) &&
        new Date(d.EnrolledAt).getTime() >= mintedAt - CLOCK_SKEW_MS,
    )
    .sort(
      (a, b) =>
        new Date(b.EnrolledAt).getTime() - new Date(a.EnrolledAt).getTime(),
    )[0];
}

/** A device's mode as the joined tile and the device table say it. */
export function modeLabel(mode: string): string {
  if (mode === "monitor") return "Monitoring";
  if (mode === "enforce") return "Enforcing";
  return mode ? mode[0]!.toUpperCase() + mode.slice(1) : "Unknown";
}

/**
 * A device's system, readable: "Windows 11" from "windows 10.0.22631", the
 * macOS release from the Darwin kernel version, and "Linux" with the kernel
 * left for the detail. `tone` is the IconTile for it, when it is one of three.
 */
export function osDisplay(
  os: string,
  version?: string,
): { name: string; detail: string; tone?: "windows" | "macos" | "linux" } {
  const v = (version ?? "").trim();
  switch (os.toLowerCase()) {
    case "windows": {
      const m = /^(\d+)\.(\d+)\.(\d+)/.exec(v);
      if (m && m[1] === "10") {
        const build = Number(m[3]);
        return {
          name: build >= 22000 ? "Windows 11" : "Windows 10",
          detail: `build ${build}`,
          tone: "windows",
        };
      }
      return { name: "Windows", detail: v, tone: "windows" };
    }
    case "darwin":
    case "macos": {
      // Darwin 20 is macOS 11, … 24 is macOS 15; Darwin 25 is macOS 26.
      const major = Number(/^(\d+)\./.exec(v)?.[1] ?? NaN);
      const release =
        major >= 20 && major <= 24 ? major - 9 : major === 25 ? 26 : undefined;
      return {
        name: release ? `macOS ${release}` : "macOS",
        detail: v ? `Darwin ${v}` : "",
        tone: "macos",
      };
    }
    case "linux":
      return { name: "Linux", detail: v, tone: "linux" };
    default:
      return { name: os || "Unknown", detail: v };
  }
}
