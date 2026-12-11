import type { RiskBand } from "./api";

export type { RiskBand } from "./api";

/** Re-exported so the new S0/S2-era data libs (incidentQueue, overview) can
 *  take a band without reaching into lib/api.ts themselves. */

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
 * Badge tone for a risk band or a severity: the band itself. The badge styles
 * give each its severity colour (Low blue, Medium amber, High orange,
 * Critical red) and the badge always carries the word, so colour is never the
 * only signal.
 */
export function toneOf(band: RiskBand): RiskBand {
  return band;
}

/** A policy or finding severity as a badge tone; anything unknown is neutral. */
export function severityTone(severity: string): RiskBand | "neutral" {
  return severity === "low" ||
    severity === "medium" ||
    severity === "high" ||
    severity === "critical"
    ? severity
    : "neutral";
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

/**
 * A day the way the mockups write it in history tables: "Wed 25 Nov", with
 * the year added when it is not this year; "—" for no date. With `time`, the
 * clock time follows ("Fri 2 Oct 09:40"), and today reads "Today 12:24".
 */
export function dayLabel(
  iso: string | null | undefined,
  opts: { time?: boolean; now?: Date } = {},
): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  const now = opts.now ?? new Date();
  const clock = d.toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
  });
  if (opts.time && d.toDateString() === now.toDateString())
    return `Today ${clock}`;
  const day = d
    .toLocaleDateString("en-GB", {
      weekday: "short",
      day: "numeric",
      month: "short",
      ...(d.getFullYear() === now.getFullYear() ? {} : { year: "numeric" }),
    })
    .replace(",", "");
  return opts.time ? `${day} ${clock}` : day;
}

/** A clock time in the console's own 24-hour format, to the second
 *  ("16:02:11"), not the browser locale's "4:02:11 PM". "" for no date. */
export function clockTime(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

/** A full timestamp in the console's own day format, to the second:
 *  "Sat 28 Nov 2026, 19:22:28" -- not the browser locale's
 *  "11/28/2026, 7:22:28 PM". "" for no date. */
export function fullTime(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const day = d
    .toLocaleDateString("en-GB", {
      weekday: "short",
      day: "numeric",
      month: "short",
      year: "numeric",
    })
    .replace(",", "");
  const clock = d.toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
  return `${day}, ${clock}`;
}

/** An exact moment in the console's one time format ("Sun 29 Nov 2026,
 *  10:42:55"), never the browser's locale, so every page and tooltip reads
 *  times the same way. */
export function absoluteTime(iso: string | null | undefined): string {
  return fullTime(iso);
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

/** The short names a match list uses ("Aadhaar ×412"); a detector this
 *  console does not know is humanized ("vendor_pack" → "Vendor pack"). */
const DETECTOR_SHORT: Record<string, string> = {
  aadhaar: "Aadhaar",
  pan: "PAN",
  gstin: "GSTIN",
  ifsc: "IFSC",
  payment_card: "Card number",
  in_bank_account: "Bank account",
  bank_account: "Bank account",
  upi_vpa: "UPI ID",
  in_mobile: "Mobile number",
  email: "Email address",
  aws_access_key: "AWS key",
  private_key: "Private key",
  jwt: "JWT",
  in_passport: "Passport",
  in_voter_id: "Voter ID",
  in_driving_licence: "Driving licence",
  iban: "IBAN",
  swift_bic: "SWIFT/BIC",
  micr: "MICR",
  abha_number: "ABHA ID",
  medical_record_number: "MRN",
  icd10_code: "ICD-10 code",
  us_ssn: "US SSN",
  nhs_number: "NHS number",
  es_nif: "Spanish NIF",
  nl_bsn: "Dutch BSN",
  us_npi: "US NPI",
  us_dea: "US DEA",
  github_token: "GitHub token",
  google_api_key: "Google API key",
  slack_token: "Slack token",
  stripe_live_key: "Stripe key",
  azure_storage_key: "Azure key",
  db_connection_string: "DB password",
  macros_present: "Macros",
  encrypted_file: "Encrypted file",
};

/** A detector id as the short name a match list shows. */
export function detectorShort(id: string): string {
  return DETECTOR_SHORT[id] ?? humanize(id);
}

/** Detector summary as a readable list: "Aadhaar ×412, PAN ×3". */
export function describeMatches(
  matches: Record<string, { count: number; confidence: number }> | undefined,
): string {
  if (!matches) return "";
  const parts = Object.entries(matches)
    .sort(([, a], [, b]) => b.count - a.count)
    .map(([name, m]) => `${detectorShort(name)} ×${m.count}`);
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
  // "Vendor ID", not "vendor": the count is of USB vendor IDs, while an
  // event names a stick by what it calls itself ("SanDisk Ultra 64GB").
  // "0 vendors" beside rows naming SanDisk read as a contradiction (E3).
  if (vendorCount === 0 && hasUnidentified)
    return "no media reported a vendor ID";
  const parts = [`${vendorCount} ${pluralize(vendorCount, "vendor ID")}`];
  if (hasUnidentified) parts.push("some media without one");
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

// What an installer origin must look like before it goes into a command: a bare
// http(s) origin, no path, no quote or space that could end the command early.
const INSTALLER_ORIGIN = /^https?:\/\/[A-Za-z0-9.-]+(:[0-9]{1,5})?$/;
// An enrolment code is base64url after a prefix; anything else would not paste
// safely inside quotes, or inside a batch file's `set`.
const ENROLMENT_CODE = /^dsone1\.[A-Za-z0-9_-]+$/;

/** The code and origin, checked, or undefined when either is missing or unsafe. */
function installerParts(token: {
  enrolment_code?: string;
  installer_url?: string;
}): { code: string; origin: string } | undefined {
  const code = token.enrolment_code ?? "";
  const origin = (token.installer_url ?? "").replace(/\/+$/, "");
  if (!ENROLMENT_CODE.test(code) || !INSTALLER_ORIGIN.test(origin)) {
    return undefined;
  }
  return { code, origin };
}

/**
 * One command per system. Each downloads the agent from the console's own
 * origin, checks it against the published checksum, installs it and enrols the
 * machine with the code. The scripts behind them install a system service when
 * run as administrator (or with sudo) and otherwise install for the signed-in
 * user only, which the console then shows as "user mode": so one command per
 * system covers both, and nothing assumes the agent is already on the machine.
 *
 * Empty when the deployment does not host the agent (`installer_url`) or there
 * is no code: see `manualInstallCommand` and `enrolmentUnavailable`.
 */
export function installCommands(token: {
  enrolment_code?: string;
  installer_url?: string;
}): InstallCommand[] {
  const parts = installerParts(token);
  if (!parts) return [];
  const { code, origin } = parts;
  const unix = `curl -fsSL ${origin}/install/unix.sh | sudo sh -s -- '${code}'`;
  return [
    {
      platform: "Windows (PowerShell)",
      command: `$env:DSSONE_CODE='${code}'; irm ${origin}/install/windows.ps1 | iex`,
    },
    { platform: "macOS (Terminal)", command: unix },
    { platform: "Linux", command: unix },
  ];
}

/**
 * The MSI for IT pushing the agent to a fleet with Intune, Configuration Manager
 * or Group Policy. Undefined where `installCommands` is empty.
 *
 * With EXTENSION_UPDATE_URL when the deployment serves the browser extension,
 * so the install also writes Chrome and Edge's force-install policy. Only that
 * exact URL on the installer's own origin is used.
 */
export function fleetInstallCommand(token: {
  enrolment_code?: string;
  installer_url?: string;
  extension_update_url?: string;
}): string | undefined {
  const parts = installerParts(token);
  if (!parts) return undefined;
  const { code, origin } = parts;
  const ext =
    token.extension_update_url === `${origin}/downloads/extension/update.xml`
      ? ` EXTENSION_UPDATE_URL=${token.extension_update_url}`
      : "";
  return `irm ${origin}/downloads/agent/DataspaceOneAgent-x64.msi -OutFile DataspaceOneAgent-x64.msi; msiexec /i DataspaceOneAgent-x64.msi TOKEN=${code}${ext} /quiet`;
}

/**
 * The Windows install for a management tool when this server does not host the
 * MSI: the same windows.ps1 one-liner, with DSSONE_REQUIRE_SYSTEM so a run that
 * is not elevated fails instead of quietly installing for one user (see the
 * script's own header). Undefined where `installCommands` is empty.
 */
export function fleetScriptCommand(token: {
  enrolment_code?: string;
  installer_url?: string;
}): string | undefined {
  const parts = installerParts(token);
  if (!parts) return undefined;
  const { code, origin } = parts;
  return `$env:DSSONE_CODE='${code}'; $env:DSSONE_REQUIRE_SYSTEM='1'; irm ${origin}/install/windows.ps1 | iex`;
}

/**
 * For a deployment with an agent address but no hosted agent: the agent comes
 * from the release bundle, and this enrols it. Undefined otherwise.
 */
export function manualInstallCommand(token: {
  enrolment_code?: string;
  installer_url?: string;
}): string | undefined {
  const code = token.enrolment_code ?? "";
  if (!code || installerParts(token)) return undefined;
  return `dssone-agent install ${code}`;
}

/** An installer the console builds in the browser with the code inside. */
export interface InstallerFile {
  platform: "Windows" | "macOS" | "Linux";
  /** The name it downloads as. */
  filename: string;
  /** What to do with it once downloaded, in one sentence. */
  howTo: string;
  /** The script. For macOS it is zipped as `inner` before download. */
  script: string;
  /** Set when `script` downloads inside a zip under this name, executable. */
  inner?: string;
}

/**
 * The script the macOS and Linux files run: the same installer as the command,
 * fetched to a file first so a failed download stops it rather than piping an
 * error page into sh. It asks for sudo, and installs for this user alone when
 * that is refused or the account is not an administrator.
 */
function unixInstallerScript(
  code: string,
  origin: string,
  system: string,
): string {
  return [
    "#!/bin/sh",
    `# DSS ONE agent installer for ${system}, from ${origin}.`,
    "# It installs the agent on this computer and enrols it with the code below.",
    "# The code is as secret as an enrolment token: delete this file once the",
    "# device shows in the console.",
    `code='${code}'`,
    `script_url='${origin}/install/unix.sh'`,
    "",
    "tmp=$(mktemp) || exit 1",
    "trap 'rm -f \"$tmp\"' EXIT",
    'curl -fsSL "$script_url" -o "$tmp" || { echo "Could not download the installer from $script_url." >&2; exit 1; }',
    "",
    'echo "Installing the DSS ONE agent. Enter your password to install it for the whole machine."',
    "if sudo -v; then",
    '  sudo sh "$tmp" "$code"',
    "else",
    '  echo "No administrator rights: installing for this user only."',
    '  sh "$tmp" "$code"',
    "fi",
    "",
  ].join("\n");
}

/**
 * The Windows file: a batch file, so it runs on a double-click without an
 * execution policy in the way. It asks for administrator rights once (the UAC
 * prompt) and installs for this user alone if they are not granted. No
 * parenthesised blocks: a second download is saved as "Install-DSS-ONE (1).cmd",
 * and that ")" in %~f0 would end such a block early.
 */
function windowsInstallerScript(code: string, origin: string): string {
  return [
    "@echo off",
    `rem DSS ONE agent installer for Windows, from ${origin}.`,
    "rem It installs the agent on this computer and enrols it with the code below.",
    "rem The code is as secret as an enrolment token: delete this file once the",
    "rem device shows in the console.",
    "setlocal",
    `set "DSSONE_CODE=${code}"`,
    'if "%~1"=="elevated" goto install',
    "fltmc >nul 2>&1",
    "if not errorlevel 1 goto install",
    "powershell -NoProfile -Command \"try { Start-Process -FilePath '%~f0' -ArgumentList 'elevated' -Verb RunAs -ErrorAction Stop } catch { exit 1 }\"",
    "if not errorlevel 1 exit /b 0",
    "echo Administrator rights were not granted: installing for this user only.",
    ":install",
    `powershell -NoProfile -ExecutionPolicy Bypass -Command "irm '${origin}/install/windows.ps1' | iex"`,
    "echo.",
    "pause",
    "",
  ].join("\r\n");
}

/**
 * One file per system with the enrolment code baked in, built here at mint time
 * because the code is shown once and stored only as a hash. Empty where
 * `installCommands` is.
 *
 * Browsers drop the execute bit on a download, and macOS will not run a
 * `.command` file without it, so the macOS one is zipped with the bit set
 * (Archive Utility keeps it). Linux file managers do not run a script on a
 * double-click either way, so that one is run with `sh`.
 */
export function installerFiles(token: {
  enrolment_code?: string;
  installer_url?: string;
}): InstallerFile[] {
  const parts = installerParts(token);
  if (!parts) return [];
  const { code, origin } = parts;
  return [
    {
      platform: "Windows",
      filename: "Install-DSS-ONE.cmd",
      howTo:
        "Double-click it and allow the administrator prompt. If SmartScreen stops it: More info › Run anyway.",
      script: windowsInstallerScript(code, origin),
    },
    {
      platform: "macOS",
      filename: "Install-DSS-ONE.zip",
      inner: "Install-DSS-ONE.command",
      howTo:
        "Open the zip, then right-click Install-DSS-ONE.command › Open (macOS 15 and later: System Settings › Privacy & Security › Open Anyway).",
      script: unixInstallerScript(code, origin, "macOS"),
    },
    {
      platform: "Linux",
      filename: "install-dss-one.sh",
      howTo: "In a terminal: sh ~/Downloads/install-dss-one.sh",
      script: unixInstallerScript(code, origin, "Linux"),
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
  code_push: "Code push",
  email: "Email",
  file: "File write",
  fim: "File integrity",
  network_share: "Network share",
  print: "Print",
  removable: "Removable media",
  screenshot: "Screenshot",
  bluetooth: "Bluetooth",
  messaging: "Messaging app",
  rdp: "Remote Desktop",
  file_transfer: "File transfer (FTP/SFTP)",
  siem: "SIEM alert",
  usb: "USB",
  app_launch: "App launch",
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

/**
 * A risk factor's reason as stored, with a channel code put into words.
 * The server now writes "moved over browser upload", but events scored
 * before that kept "moved over browser_upload" (I-8 low).
 */
export function riskReasonText(reason: string): string {
  return reason.replace(
    /\b([Mm]oved over) ([a-z]+(?:_[a-z]+)*)\b/g,
    (whole, lead: string, code: string) => {
      const name = CHANNEL_NAMES[code];
      if (!name)
        return code.includes("_")
          ? `${lead} ${code.replace(/_/g, " ")}`
          : whole;
      // "Browser upload" reads "browser upload" mid-sentence; "USB" and "AI
      // prompt" keep their capitals.
      const mid = /^[A-Z][a-z]/.test(name)
        ? name.charAt(0).toLowerCase() + name.slice(1)
        : name;
      return `${lead} ${mid}`;
    },
  );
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
  const cased = leadsWithIdentifier(t)
    ? t
    : t.charAt(0).toUpperCase() + t.slice(1);
  return /[.!?…]$/.test(cased) ? cased : `${cased}.`;
}

/**
 * Whether a message starts with a hostname, address or identifier that must
 * keep its case -- "localhost", "qa.localhost:9", "10.0.0.5", "rbacRole",
 * "export_csv" (D9): "Localhost" and "Qa.localhost" misname them.
 */
export function leadsWithIdentifier(text: string): boolean {
  const word = (text.trim().split(/\s/, 1)[0] ?? "").replace(
    /[,;:.!?)"']+$/,
    "",
  );
  if (!word) return false;
  if (word.toLowerCase() === "localhost" || /[.:/_@[\]0-9]/.test(word))
    return true;
  // camelCase: an upper-case letter after the first.
  return /[A-Z]/.test(word.slice(1));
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

/** The channels that own a colour in the fixed channel palette
 *  (styles.css, --ch-*). Every other channel is drawn in --ch-other. */
export const PALETTE_CHANNELS: readonly string[] = [
  "browser_upload",
  "ai_prompt",
  "usb",
  "clipboard",
  "email",
  "print",
  "cloud_sync",
  "file",
];

/** The CSS colour for a channel: the same on every chart, legend and row. */
export function channelColor(channel: string | null | undefined): string {
  const c = channel === "removable" ? "usb" : (channel ?? "");
  return PALETTE_CHANNELS.includes(c) ? `var(--ch-${c})` : "var(--ch-other)";
}

/* --- An event as a sentence ------------------------------------------------ */

/** What the person did, by the agent's operation token. */
const OPERATION_VERBS: Record<string, string> = {
  create: "Saved",
  modify: "Changed",
  file_copy: "Copied",
  rename: "Renamed",
  delete: "Deleted",
  read: "Opened",
  upload: "Uploaded",
  clipboard_copy: "Copied to the clipboard",
  print_job: "Sent to a printer",
  volume_mount: "Mounted a drive",
  prompt: "Entered in an AI prompt",
  paste_out: "Pasted out",
  response: "Received in an AI response",
  integrity_changed: "Watched file changed",
  integrity_deleted: "Watched file deleted",
};

/**
 * An operation token as a word for a list line ("16:02 · Copied · 2.4 MB"),
 * never the raw "file_copy" (I-8 low). An unknown token is humanized.
 */
export function operationLabel(op: string | null | undefined): string {
  if (!op) return "—";
  return OPERATION_VERBS[op] ?? humanize(op);
}

/** What the endpoint did, done and would-do, by verdict. */
const VERDICT_OUTCOMES: Record<string, [string, string]> = {
  block: ["Blocked", "Would block"],
  quarantine: ["Quarantined", "Would quarantine"],
  warn: ["Warned", "Would warn"],
  justify: ["Asked a reason", "Would ask a reason"],
  approve: ["Asked for approval", "Would ask for approval"],
  encrypt: ["Encrypted", "Would encrypt"],
  pending: ["Held (pending)", "Would hold (pending)"],
  allow: ["Allowed", "Allowed"],
  log: ["Logged", "Logged"],
};

/**
 * A verdict as what happened: on a device that only monitors every verdict
 * is a "would", never a claim that it happened. When the enforcement channel
 * let the operation go on a fail-open timeout, it is "let through (timed
 * out)" -- the data moved even under a blocking verdict, which is different
 * from a monitor that never blocks by design. An unknown verdict is
 * humanized rather than printed raw.
 */
export function verdictOutcome(e: {
  verdict: string;
  enforced?: boolean;
  answered_by_timeout?: boolean;
}): string {
  const hit = VERDICT_OUTCOMES[e.verdict];
  if (!hit) return humanize(e.verdict || "—");
  if (e.answered_by_timeout && !e.enforced) return "Let through (timed out)";
  return e.enforced ? hit[0] : hit[1];
}

/** Where it went, by channel, for the verbs that move a file. */
const CHANNEL_PLACES: Record<string, string> = {
  usb: "to a USB drive",
  removable: "to removable media",
  cloud_sync: "into a cloud-sync folder",
  network_share: "to a network share",
  browser_upload: "in the browser",
  email: "in an email",
  code_push: "in a code push",
  archive: "into an archive",
};

/** Operations whose verb already says where (no place is added). */
const SELF_PLACED = new Set([
  "clipboard_copy",
  "print_job",
  "volume_mount",
  "prompt",
  "paste_out",
  "response",
  "integrity_changed",
  "integrity_deleted",
]);

/**
 * A timeline title in words, from the event's own operation and channel:
 * "Copied to a USB drive", "Uploaded in the browser". An operation without
 * a hand-written verb is humanized, never dropped; the raw token stays the
 * caller's to show as a title.
 */
export function eventHeadline(e: {
  operation: string;
  channel?: string | null;
}): string {
  const verb = OPERATION_VERBS[e.operation] ?? humanize(e.operation || "event");
  if (SELF_PLACED.has(e.operation)) return verb;
  const place = CHANNEL_PLACES[e.channel ?? ""];
  return place ? `${verb} ${place}` : verb;
}

/** The browser's IANA time zone ("Asia/Kolkata"), for an export the server
 *  names by the viewer's own clock; undefined when the browser cannot say. */
export function viewerTimeZone(): string | undefined {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || undefined;
  } catch {
    return undefined;
  }
}

/** `url` with `tz=<the viewer's zone>` added, so a CSV export's file is
 *  named by the viewer's date and time: a browser saves a download under the
 *  server's Content-Disposition name even when the link names its own. */
export function withViewerTimeZone(url: string, tz = viewerTimeZone()): string {
  if (!tz) return url;
  return `${url}${url.includes("?") ? "&" : "?"}tz=${encodeURIComponent(tz)}`;
}
