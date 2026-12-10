/**
 * What the Add devices page says about the packaged installers, derived only
 * from this server's installers.json (lib/api-p10.ts). Nothing here says
 * "signed", "notarized" or "signed repo" unless the manifest does.
 */
import type { StatusTone } from "@/components/ui/status-chip";
import type {
  AgentInstaller,
  InstallerOs,
  InstallerRepository,
  InstallersManifest,
} from "./api-p10";
import { formatBytes } from "./format";

/** The trust chip on an OS card: its words, tone and the sentence behind it. */
export interface TrustChip {
  label: string;
  tone: StatusTone;
  hint: string;
}

export function installersFor(
  m: InstallersManifest | undefined,
  os: InstallerOs,
): AgentInstaller[] {
  return (m?.installers ?? []).filter((i) => i.os === os);
}

function repos(m: InstallersManifest | undefined): InstallerRepository[] {
  return m?.repositories ?? [];
}

/** A manifest with nothing in it: what a server with no installers.json
 *  publishes (no signed installers). */
export const EMPTY_MANIFEST: InstallersManifest = {
  schema: 1,
  version: "",
  installers: [],
};

const OS_NAMES: Record<InstallerOs, string> = {
  windows: "Windows",
  macos: "macOS",
  linux: "Linux",
};

/** Who vouches for a signed file, in the manifest's own scheme names. */
const SIGNED_WITH: Record<string, string> = {
  authenticode: "an Authenticode code-signing certificate",
  "developer-id": "an Apple Developer ID",
  "developer-id+notarized": "an Apple Developer ID and notarized by Apple",
  gpg: "this release's GPG key",
  "apt-repository": "this server's signed apt repository",
};

/** "Signed with X; the build verified it with Y.", from the manifest. */
export function signedBy(sig: {
  scheme?: string;
  verified_by?: string;
}): string {
  const by = SIGNED_WITH[sig.scheme ?? ""] ?? "a signing key";
  return sig.verified_by
    ? `Signed with ${by}; the build verified the signature with ${sig.verified_by} before publishing it.`
    : `Signed with ${by}.`;
}

/**
 * The OS card's chip (add-devices.html: Signed / Notarized / Signed repo),
 * or the truth when there is nothing signed: Unsigned for a package built
 * without a certificate, Not published when this server lists no package
 * for the system. Undefined only while the manifest is unknown (loading,
 * downloads off, unreadable), so a card never carries a guess.
 *
 * rawMsi: the server serves the Windows MSI by its old name with no
 * manifest entry, so nothing records whether it is signed.
 */
export function osTrust(
  m: InstallersManifest | undefined,
  os: InstallerOs,
  rawMsi = false,
): TrustChip | undefined {
  if (!m) return undefined;
  const list = installersFor(m, os);
  if (list.length === 0) {
    if (os === "windows" && rawMsi) {
      return {
        label: "Unverified",
        tone: "warning",
        hint: "This server serves DataspaceOneAgent-x64.msi with no installer manifest, so nothing records whether it is signed; treat it as unsigned.",
      };
    }
    return {
      label: "Not published",
      tone: "neutral",
      hint: `This server publishes no signed ${OS_NAMES[os]} installer package; the download below is a script this page writes, and it is not code-signed.`,
    };
  }
  const unsigned: TrustChip = {
    label: "Unsigned",
    tone: "warning",
    hint: "This server's installers for this system were built without a signing certificate; the operating system may warn before running them.",
  };
  if (os === "windows") {
    return list.every((i) => i.signature.signed)
      ? {
          label: "Signed",
          tone: "success",
          hint: `${list[0]!.file}: ${signedBy(list[0]!.signature)}`,
        }
      : unsigned;
  }
  if (os === "macos") {
    if (list.every((i) => i.signature.notarized)) {
      return {
        label: "Notarized",
        tone: "success",
        hint: `${signedBy(list[0]!.signature)} The notarization ticket is stapled.`,
      };
    }
    if (list.every((i) => i.signature.signed)) {
      return {
        label: "Signed",
        tone: "success",
        hint: `${signedBy(list[0]!.signature)} It is not notarized, so Gatekeeper may still warn on a downloaded copy.`,
      };
    }
    return unsigned;
  }
  // Linux: apt checks the repository's signature, not the .deb's.
  const signedRepos = repos(m).filter((r) => r.signature.signed);
  if (signedRepos.length > 0 && signedRepos.length === repos(m).length) {
    return {
      label: "Signed repo",
      tone: "success",
      hint: `This server's ${signedRepos.map((r) => r.kind).join(" and ")} repository metadata is signed with this release's GPG key, and the build verified it${signedRepos[0]!.signature.verified_by ? ` with ${signedRepos[0]!.signature.verified_by}` : ""}.`,
    };
  }
  if (list.every((i) => i.signature.signed)) {
    return {
      label: "Signed",
      tone: "success",
      hint: `Every package: ${signedBy(list[0]!.signature)}`,
    };
  }
  return unsigned;
}

/** The stat band's fourth cell (mockup: "Signed · installers verified"). */
export function trustSummary(m: InstallersManifest): {
  value: string;
  label: string;
  hint: string;
  allSigned: boolean;
} {
  const n = m.installers.length;
  const signed = m.installers.filter((i) => i.signature.signed).length;
  if (n === 0) {
    return {
      value: "Unsigned",
      label: "no signed installers published",
      hint: "This server publishes no installer packages, so every install runs a script this page writes, and those scripts are not code-signed; SmartScreen, Gatekeeper or an EDR may warn.",
      allSigned: false,
    };
  }
  if (signed === n) {
    return {
      value: "Signed",
      label: "installers verified",
      hint: "Every installer package on this server was signed, and the build verified each signature before publishing it.",
      allSigned: true,
    };
  }
  if (signed === 0) {
    return {
      value: "Unsigned",
      label: `${n} installer${n === 1 ? "" : "s"}, none signed yet`,
      hint: "This server's installer packages were built without signing certificates; they install, but Windows and macOS may warn first.",
      allSigned: false,
    };
  }
  return {
    value: `${signed} of ${n}`,
    label: "installers signed",
    hint: "Some installer packages on this server are signed and verified; the rest were built without a certificate.",
    allSigned: false,
  };
}

/**
 * The chip beside the One device download: the file this page writes with
 * the code built in. It is a script, and never code-signed.
 */
export const SCRIPT_TRUST: Record<InstallerOs, TrustChip> = {
  windows: {
    label: "Unsigned script",
    tone: "warning",
    hint: "Install-DSS-ONE.cmd is a batch file this page writes with your code in it; it is not code-signed, so SmartScreen or an EDR may stop it. Deploy a signed MSI where one is published.",
  },
  macos: {
    label: "Unsigned script",
    tone: "warning",
    hint: "The zip holds Install-DSS-ONE.command, a shell script this page writes; it is not signed or notarized, so macOS asks before opening it.",
  },
  linux: {
    label: "Unsigned script",
    tone: "warning",
    hint: "install-dss-one.sh is a shell script this page writes; it is not signed, and it checks the agent it downloads against this server's SHA256SUMS.",
  },
};

/** A per-file signature chip. */
export function fileTrust(i: AgentInstaller): TrustChip {
  if (i.signature.notarized)
    return { label: "Notarized", tone: "success", hint: signedBy(i.signature) };
  if (i.signature.scheme === "apt-repository")
    return {
      label: "Signed repo",
      tone: "success",
      hint: "Authenticated by this server's signed apt repository: its verified InRelease lists the package's SHA-256, which is what apt checks.",
    };
  if (i.signature.signed)
    return { label: "Signed", tone: "success", hint: signedBy(i.signature) };
  return {
    label: "Unsigned",
    tone: "warning",
    hint:
      i.kind === "deb"
        ? "This package carries no signature of its own; apt trusts it through the repository's signature, when that is signed."
        : "Built without a signing certificate.",
  };
}

const KIND_NAME: Record<AgentInstaller["kind"], string> = {
  msi: "Windows installer package",
  exe: "Windows setup (double-click)",
  pkg: "macOS installer package",
  dmg: "macOS disk image",
  zip: "macOS installer package (zip)",
  deb: "Debian / Ubuntu package",
  rpm: "RHEL / Rocky package",
};

const ARCH_NAME: Record<string, string> = {
  amd64: "x64",
  arm64: "arm64",
  universal: "Apple silicon and Intel",
};

/** "Windows installer package · x64 · 10.5 MB · v0.1.7" */
export function installerMeta(i: AgentInstaller): string {
  return [
    KIND_NAME[i.kind],
    ARCH_NAME[i.arch] ?? i.arch,
    formatBytes(i.size),
    `v${i.version}`,
  ].join(" · ");
}

/**
 * The installer the One device step offers for a system: the MSI on Windows,
 * the .pkg on macOS, the x64 (else first) .deb on Linux.
 */
export function primaryInstaller(
  m: InstallersManifest | undefined,
  os: InstallerOs,
): AgentInstaller | undefined {
  const list = installersFor(m, os);
  const pick = (kind: AgentInstaller["kind"]) =>
    list.find(
      (i) => i.kind === kind && (i.arch === "amd64" || i.arch === "universal"),
    ) ?? list.find((i) => i.kind === kind);
  if (os === "windows") return pick("msi");
  if (os === "macos") return pick("pkg");
  return pick("deb") ?? pick("rpm");
}

/**
 * The installer a person downloads and double-clicks for this system, with
 * the enrolment code carried in the download (/dl/<code>/<file>): the Windows
 * setup .exe, the macOS .dmg (or .pkg), the Linux .deb (then .rpm).
 */
export function personalInstallers(
  m: InstallersManifest | undefined,
  os: InstallerOs,
): AgentInstaller[] {
  const list = installersFor(m, os);
  const of = (kind: AgentInstaller["kind"]) =>
    list
      .filter((i) => i.kind === kind)
      .sort((a, b) =>
        a.arch === "amd64" || a.arch === "universal"
          ? -1
          : b.arch === "amd64"
            ? 1
            : 0,
      );
  if (os === "windows") return of("exe").slice(0, 1);
  if (os === "macos")
    return (of("dmg").length ? of("dmg") : of("pkg")).slice(0, 1);
  return [...of("deb").slice(0, 1), ...of("rpm").slice(0, 1)];
}

/** The download link for one installer with the code in it. */
export function personalLink(
  origin: string,
  code: string,
  file: string,
): string {
  return `${origin.replace(/\/+$/, "")}/dl/${encodeURIComponent(code)}/${encodeURIComponent(file)}`;
}

/** What a person sees the file called once downloaded. */
export function personalFileName(i: AgentInstaller): string {
  if (i.kind === "exe") return "DSSOneSetup.exe";
  return i.file;
}

/** The first 12 hex digits, for display; the full hash is what is copied. */
export function shortSha(sha: string): string {
  return sha.slice(0, 12);
}

/** The repository lines for the Linux card, from this origin. */
export function repoLines(
  m: InstallersManifest | undefined,
  origin: string,
): { kind: "apt" | "yum"; signed: boolean; line: string }[] {
  const base = `${origin}/downloads/agent`;
  return repos(m).map((r) =>
    r.kind === "apt"
      ? {
          kind: "apt",
          signed: r.signature.signed,
          line:
            r.signature.signed && r.key
              ? `deb [signed-by=/usr/share/keyrings/${r.key}] ${base} ./`
              : `deb [trusted=yes] ${base} ./`,
        }
      : {
          kind: "yum",
          signed: r.signature.signed,
          line:
            r.signature.signed && r.key
              ? `baseurl=${base}/  gpgcheck=1  repo_gpgcheck=1  gpgkey=${base}/${r.key}`
              : `baseurl=${base}/  gpgcheck=0`,
        },
  );
}
