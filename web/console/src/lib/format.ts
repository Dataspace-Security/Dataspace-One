import type { RiskBand } from "./api";

/**
 * Risk band thresholds. These mirror internal/server/risk.BandOf; the console
 * derives the band rather than being told it, so a score and its band can never
 * disagree on screen.
 */
export function bandOf(score: number): RiskBand {
  if (score <= 30) return "low";
  if (score <= 60) return "medium";
  if (score <= 80) return "high";
  return "critical";
}

/**
 * Status tone for a risk band.
 *
 * Bands and tones are separate on purpose: the band drives the ordinal ramp in
 * the distribution bar, the tone drives the status colour on a badge. Using one
 * palette for both would put four status hues adjacent in a bar, which fails
 * the colour separation checks.
 */
export function toneOf(
  band: RiskBand,
): "good" | "warning" | "serious" | "critical" {
  switch (band) {
    case "low":
      return "good";
    case "medium":
      return "warning";
    case "high":
      return "serious";
    case "critical":
      return "critical";
  }
}

export const BANDS: readonly RiskBand[] = ["low", "medium", "high", "critical"];

export function bandLabel(band: RiskBand): string {
  return band.charAt(0).toUpperCase() + band.slice(1);
}

/**
 * Compact relative time, past or future. Absolute time goes in the title.
 *
 * Both directions matter: "last seen" is in the past, "expires" is in the
 * future, and the same column component renders each. Treating a future
 * timestamp as zero made every enrollment token read "just now" when it had a
 * week left.
 */
export function relativeTime(iso: string | null | undefined): string {
  if (!iso) return "never";

  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return "unknown";

  const deltaSeconds = Math.round((Date.now() - then) / 1000);
  const future = deltaSeconds < 0;
  const seconds = Math.abs(deltaSeconds);

  const phrase = (value: number, unit: string) =>
    future ? `in ${value}${unit}` : `${value}${unit} ago`;

  if (seconds < 45) return future ? "in a moment" : "just now";
  if (seconds < 60) return phrase(seconds, "s");

  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return phrase(minutes, "m");

  const hours = Math.round(minutes / 60);
  if (hours < 48) return phrase(hours, "h");

  const days = Math.round(hours / 24);
  if (days < 60) return phrase(days, "d");

  return new Date(iso).toLocaleDateString();
}

export function absoluteTime(iso: string | null | undefined): string {
  if (!iso) return "";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleString();
}

/**
 * A path is shown tail-first when it is too long.
 *
 * The filename is the part an analyst recognises; the directory prefix is
 * context. Truncating from the left keeps the useful end visible.
 */
export function shortPath(path: string | undefined, max = 48): string {
  if (!path) return "";
  if (path.length <= max) return path;
  return "…" + path.slice(path.length - max + 1);
}

/**
 * Shortens prose for a table cell, keeping the start: a sentence is read from
 * its first word. Cuts at the last word boundary that fits, so "…" never lands
 * mid-word unless the text has no space to cut at. For a file path, which is
 * read from its tail, use shortPath.
 */
export function shortText(text: string | undefined, max = 72): string {
  if (!text) return "";
  if (text.length <= max) return text;
  const room = text.slice(0, max - 1);
  const space = room.lastIndexOf(" ");
  const kept = space > 0 ? room.slice(0, space) : room;
  return kept.trimEnd() + "…";
}

export function pluralize(
  count: number,
  singular: string,
  plural?: string,
): string {
  return count === 1 ? singular : (plural ?? `${singular}s`);
}

/** The destination fields an event carries. */
export interface DestinationFields {
  destination_kind?: string;
  destination_detail?: string;
  destination_vid?: string;
  destination_pid?: string;
}

/** Where the data went, split so a table can put it on two lines. */
export interface DestinationSummary {
  /** Kind and device model: "removable · 0781:5583", "personal". */
  device: string;
  /** The hostname, serial or path that goes with it, truncated for display. */
  detail: string;
}

/**
 * Where the data went — the first question anybody asks about a copy, and until
 * the server learned to return these columns the console could not answer it.
 *
 * Returned in two parts rather than as one string because a UNC path or a
 * twenty-digit serial beside a kind and a model is wider than any other column
 * in the event table, and one more wide column pushed the risk score off a
 * laptop screen. Stacking them costs nothing and keeps the table scannable.
 *
 * Three rules worth knowing about:
 *
 * A product id is only unique within a vendor, so one without a vendor is not
 * an identifier and is dropped rather than shown as though it were.
 *
 * Removable media with no identity at all says so. An analyst who sees a bare
 * "removable" cannot tell whether the device was anonymous or whether this
 * console is hiding something, and the first of those is itself a finding --
 * the cheap controllers that report no serial are exactly the ones nobody
 * bought through procurement.
 *
 * Nothing is invented when the event is silent: an all-empty result means the
 * caller shows a dash.
 */
export function describeDestination(e: DestinationFields): DestinationSummary {
  const kind = e.destination_kind ?? "";
  const vid = e.destination_vid ?? "";
  const pid = e.destination_pid ?? "";
  const detail = e.destination_detail ?? "";

  // A product id without a vendor is not an identifier; a vendor without a
  // product still names who made the device.
  const model = vid ? (pid ? `${vid}:${pid}` : vid) : "";

  if (!model && !detail && kind === "removable") {
    return { device: "removable · unidentified", detail: "" };
  }
  return {
    device: [kind, model].filter(Boolean).join(" · "),
    detail: detail ? shortPath(detail, 28) : "",
  };
}

/** Detector summary as a readable list: "aadhaar ×412, pan ×3". */
export function describeMatches(
  matches: Record<string, { count: number; confidence: number }> | undefined,
): string {
  if (!matches) return "";
  const parts = Object.entries(matches)
    .sort(([, a], [, b]) => b.count - a.count)
    .map(([name, m]) => `${name} ×${m.count}`);
  return parts.join(", ");
}

/**
 * What the device filter is currently narrowed to, or "".
 *
 * Its own function because it is the label for a filter that has no control:
 * the vendor and device filters are set by clicking a row, so nothing on the
 * form names them, and an active filter an analyst cannot see is one they
 * cannot reason about.
 */
export function deviceFilterLabel(q: {
  destination_vid?: string;
  destination_detail?: string;
}): string {
  if (q.destination_vid) return `vendor ${q.destination_vid}`;
  if (q.destination_detail) return q.destination_detail;
  return "";
}

/**
 * The one-line summary on the collapsed removable-media panel.
 *
 * The anonymous row is deliberately **not** counted as a vendor. Devices that
 * report no vendor id are not a manufacturer, and folding them into the count
 * would hide the one line most worth opening the panel for behind a number that
 * looks tidy — the cheap controllers that identify as nothing are exactly the
 * ones nobody bought through procurement.
 *
 * Extracted from the component and tested here because that distinction is a
 * decision rather than a detail, and the obvious "simplification" — one total —
 * is the bug.
 */
export function estateSummary(
  vendorCount: number,
  hasUnidentified: boolean,
): string {
  const parts = [`${vendorCount} ${pluralize(vendorCount, "vendor")}`];
  if (hasUnidentified) parts.push("unidentified media");
  return parts.join(" · ");
}

/**
 * Bytes at human scale: "9.4 MB", "812 KB".
 *
 * Decimal units, not binary. The number is read beside a disk quota an
 * administrator set in megabytes, and 1 MB meaning 1,048,576 here and 1,000,000
 * there is how a spool that looks under its cap turns out not to be.
 */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1000) return `${Math.round(bytes)} B`;

  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1000;
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000;
    unit++;
  }
  // One decimal below ten, none above: "9.4 MB" is worth the digit, "312.4 MB"
  // is not.
  return `${value < 10 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
}

/** One way to deploy the agent to an endpoint. */
export interface InstallCommand {
  platform: string;
  command: string;
}

/**
 * Said, in place of the install commands, when the service has no device
 * address configured. Commands built without one fail on every machine they are
 * run on, so none are shown. The sentence is short and plain: whoever is reading
 * it is enrolling devices, not running the server, and the flag that fixes it is
 * in the runbook rather than on this page.
 */
export const NO_AGENT_ADDRESS =
  "Install commands will appear here once device enrolment is switched on for this service. Your token stays valid.";

/** Why there are no install commands, or undefined when there are. */
export function enrolmentUnavailable(token: {
  enrolment_code?: string;
}): string | undefined {
  return token.enrolment_code ? undefined : NO_AGENT_ADDRESS;
}

/**
 * The commands that put an enrolment code on an endpoint. The code carries the
 * control plane's address with the token, so none of them names a server: that
 * is what lets a machine be enrolled by one pasted value.
 */
export function installCommands(token: {
  enrolment_code?: string;
}): InstallCommand[] {
  const code = token.enrolment_code ?? "";
  // No code, no commands: one without an address looks right, gets copied to a
  // fleet, and fails everywhere.
  if (!code) return [];

  return [
    {
      platform:
        "Windows (fleet rollout: Intune, Configuration Manager, Group Policy)",
      command: `msiexec /i DataspaceOneAgent-x64.msi TOKEN=${code} /quiet`,
    },
    {
      platform: "Windows (one machine, as administrator)",
      command: `dssone-agent.exe install ${code}`,
    },
    {
      // For machines where nobody can get administrator rights. The device
      // shows as "user mode": it runs only while that user is signed in.
      platform: "Windows (one machine, no administrator: this user only)",
      command: `dssone-agent.exe install ${code} -user`,
    },
    {
      platform: "macOS and Linux",
      command: `sudo dssone-agent install ${code}`,
    },
    {
      platform: "macOS and Linux (no sudo: this user only)",
      command: `dssone-agent install ${code} -user`,
    },
  ];
}

// What an installer origin must look like before it goes into a command: a bare
// http(s) origin, no path, no quote or space that could end the command early.
const INSTALLER_ORIGIN = /^https?:\/\/[A-Za-z0-9.-]+(:[0-9]{1,5})?$/;
// An enrolment code is base64url after a prefix; anything else would not paste
// safely inside quotes.
const ENROLMENT_CODE = /^dsone1\.[A-Za-z0-9_-]+$/;

/**
 * The one-line installs: each downloads the agent from the console's own origin,
 * checks it against the published checksum, installs it and enrols the machine
 * with the code. They exist only when the deployment hosts the agent
 * (`installer_url`) and there is a code; otherwise the list is empty and the
 * administrator gets the commands that assume the agent is already on the
 * machine (`installCommands`).
 */
export function oneLineInstallCommands(token: {
  enrolment_code?: string;
  installer_url?: string;
}): InstallCommand[] {
  const code = token.enrolment_code ?? "";
  const origin = (token.installer_url ?? "").replace(/\/+$/, "");
  if (!ENROLMENT_CODE.test(code) || !INSTALLER_ORIGIN.test(origin)) return [];

  // The scripts install a system service when run as administrator (or with
  // sudo), and otherwise install for the signed-in user only, which the console
  // then shows as "user mode".
  return [
    {
      platform:
        "Windows — downloads and installs (PowerShell; as administrator for the whole machine, otherwise for this user only)",
      command: `$env:DSSONE_CODE='${code}'; irm ${origin}/install/windows.ps1 | iex`,
    },
    {
      platform: "macOS and Linux — downloads and installs",
      command: `curl -fsSL ${origin}/install/unix.sh | sudo sh -s -- '${code}'`,
    },
    {
      platform: "macOS and Linux — without sudo, for this user only",
      command: `curl -fsSL ${origin}/install/unix.sh | sh -s -- '${code}'`,
    },
    {
      platform:
        "Windows fleet — downloads the MSI for Intune, Configuration Manager or Group Policy",
      command: `irm ${origin}/downloads/agent/DataspaceOneAgent-x64.msi -OutFile DataspaceOneAgent-x64.msi; msiexec /i DataspaceOneAgent-x64.msi TOKEN=${code} /quiet`,
    },
  ];
}

/** Channels as a person names them. The server's own ids stay in `title`. */
const CHANNEL_NAMES: Record<string, string> = {
  ai_prompt: "AI prompt",
  ai_response: "AI response",
  archive: "Archive",
  browser_upload: "Browser upload",
  clipboard: "Clipboard",
  cloud_sync: "Cloud sync",
  email: "Email",
  file: "File write",
  fim: "File integrity",
  network_share: "Network share",
  print: "Print",
  removable: "Removable media",
  screenshot: "Screenshot",
  usb: "USB",
};

/**
 * Turns a machine identifier into words: "secrets_openable" becomes "Secrets
 * openable". The fallback for anything without a hand-written label, so a new
 * id the server starts sending is readable rather than raw.
 */
export function humanize(id: string): string {
  const words = id.replace(/[_-]+/g, " ").trim();
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : id;
}

/** A channel id as a label: "browser_upload" is "Browser upload". */
export function channelLabel(channel: string | null | undefined): string {
  if (!channel) return "—";
  return CHANNEL_NAMES[channel] ?? humanize(channel);
}

/**
 * A server message as a sentence: first letter capitalised, a full stop at the
 * end. Several probes send Go error-style text ("no SIEM destination is
 * configured, so events stay in this console only"), which sat in a list beside
 * messages written as sentences.
 */
export function sentence(text: string | null | undefined): string {
  const t = (text ?? "").trim();
  if (!t) return "";
  const cased = t.charAt(0).toUpperCase() + t.slice(1);
  return /[.!?…]$/.test(cased) ? cased : `${cased}.`;
}

/**
 * A browser's user-agent string as "Chrome on Linux". The raw string is 150
 * characters of Mozilla/AppleWebKit history that told nobody which of their
 * sessions was which; the full string stays in the cell's `title`.
 */
export function describeUserAgent(ua: string | null | undefined): string {
  const s = ua ?? "";
  if (!s) return "";
  const browser = /Edg\//.test(s)
    ? "Edge"
    : /OPR\/|Opera/.test(s)
      ? "Opera"
      : /Firefox\//.test(s)
        ? "Firefox"
        : /Chrome\/|Chromium\//.test(s)
          ? "Chrome"
          : /Safari\//.test(s)
            ? "Safari"
            : undefined;
  const os = /Windows/.test(s)
    ? "Windows"
    : /Android/.test(s)
      ? "Android"
      : /iPhone|iPad|iOS/.test(s)
        ? "iOS"
        : /Mac OS X|Macintosh/.test(s)
          ? "macOS"
          : /CrOS/.test(s)
            ? "ChromeOS"
            : /Linux|X11/.test(s)
              ? "Linux"
              : undefined;
  if (browser && os) return `${browser} on ${os}`;
  return browser ?? os ?? (s.length > 40 ? `${s.slice(0, 40)}…` : s);
}
