/**
 * What the endpoint can actually do on each channel, on each operating
 * system, today. One table, read by the policy editor (the notes under
 * "What happens"), the Channels view on Policies and the Device control
 * page, so they can never promise different things.
 *
 * Three facts per channel and system:
 *
 * - **sees**: something on that system reports the channel at all. Where
 *   nothing does, a rule on it is not available there: it never fires.
 * - **stops**: the endpoint can refuse the operation before it happens.
 *   Where it sees but cannot stop, a Block is recorded as "would have
 *   blocked" and the operation goes ahead.
 * - **asks**: the endpoint can put something in front of the person -- a
 *   warning, a reason prompt. Where it cannot, a Warn or a Justify is
 *   recorded and nobody is shown anything.
 *
 * The rows follow the agent as built (internal/agent): the browser extension
 * on every system; on Windows the file, removable-volume, share, clipboard
 * and print collectors, which record only until the signed driver ships; on
 * Linux the fanotify enforcer, which blocks opens on removable and network
 * mounts; no macOS agent. Email is the extension in webmail plus the
 * Outlook add-in; cloud sync is the file watcher on the sync clients'
 * folders; code push is the git pre-push hook. Channels nothing reports yet
 * (archive, screenshot) say so rather than look covered.
 */

export type OS = "windows" | "macos" | "linux";

export const OSES: readonly OS[] = ["windows", "macos", "linux"];

export const OS_LABELS: Record<OS, string> = {
  windows: "Windows",
  macos: "macOS",
  linux: "Linux",
};

/** What one system can do on one channel. */
export interface Reach {
  sees: boolean;
  stops: boolean;
  asks: boolean;
}

export interface ChannelEnforcement {
  /** A policy.Channel value. */
  channel: string;
  /** How the Device control page names the row. */
  what: string;
  windows: Reach;
  macos: Reach;
  linux: Reach;
  /** One line on how, or why not. */
  note: string;
}

const NONE: Reach = { sees: false, stops: false, asks: false };
const RECORDS: Reach = { sees: true, stops: false, asks: false };
const STOPS: Reach = { sees: true, stops: true, asks: false };
const EXTENSION: Reach = { sees: true, stops: true, asks: true };
const FLAGS: Reach = { sees: true, stops: false, asks: true };
const HOOK: Reach = { sees: true, stops: true, asks: true };

export const ENFORCEMENT: readonly ChannelEnforcement[] = [
  {
    channel: "browser_upload",
    what: "Upload or paste in the browser",
    windows: EXTENSION,
    macos: EXTENSION,
    linux: EXTENSION,
    note: "Through the DSS ONE browser extension: block, warn, ask for a reason, or redact.",
  },
  {
    channel: "ai_prompt",
    what: "AI assistant prompts",
    windows: EXTENSION,
    macos: EXTENSION,
    linux: EXTENSION,
    note: "Through the browser extension, in the assistants it watches: block, warn, ask for a reason, or redact.",
  },
  {
    channel: "ai_response",
    what: "AI assistant replies",
    windows: FLAGS,
    macos: FLAGS,
    linux: FLAGS,
    note: "The reply has already appeared when it is seen: it can be flagged to the person and recorded, never stopped.",
  },
  {
    channel: "usb",
    what: "Copy to USB storage",
    windows: RECORDS,
    macos: NONE,
    linux: STOPS,
    note: "Linux blocks through the kernel's own file-access hook. Windows records the copy; blocking needs the signed file-system driver.",
  },
  {
    channel: "network_share",
    what: "Copy to a network share",
    windows: RECORDS,
    macos: NONE,
    linux: STOPS,
    note: "Linux blocks opens on mounted network shares through the same hook as USB. Windows records.",
  },
  {
    channel: "print",
    what: "Print",
    windows: RECORDS,
    macos: NONE,
    linux: NONE,
    note: "Windows records the job: who printed, and the classification when one matched. The page is stamped only when a loaded print-path plugin ACKs; without that plugin the page is not stamped. A block is recorded and the job still prints. macOS and Linux do not see print jobs.",
  },
  {
    channel: "clipboard",
    what: "Clipboard",
    windows: STOPS,
    macos: STOPS,
    linux: STOPS,
    note: "A helper in each person's session checks every text copy; Block clears the clipboard (unless something newer was copied) and tells them why. A paste in the moment before the answer gets through, and is recorded. Linux needs xclip, xsel or wl-clipboard (the package recommends them). A copy in a desktop AI app is recorded as an AI prompt, except on a Wayland desktop with no X display, which does not say which app is in front. Pasting into a web page is also the browser extension, which can stop the paste itself.",
  },
  {
    channel: "file",
    what: "Save a file in watched folders",
    windows: RECORDS,
    macos: NONE,
    linux: RECORDS,
    note: "Files in the watched folders are scanned after they are written, so a rule here records; it cannot stop the write.",
  },
  {
    channel: "fim",
    what: "Changes to protected system files",
    windows: RECORDS,
    macos: NONE,
    linux: RECORDS,
    note: "A tripwire on the files you list: the change is recorded after it happens.",
  },
  {
    channel: "email",
    what: "Email: webmail and Outlook",
    windows: EXTENSION,
    macos: EXTENSION,
    linux: EXTENSION,
    note: "Gmail and Outlook on the web through the browser extension, desktop Outlook through the DSS ONE Outlook add-in: block, warn, or ask for a reason before it sends. Other mail clients are not seen.",
  },
  {
    channel: "cloud_sync",
    what: "Cloud-sync folders",
    windows: RECORDS,
    macos: RECORDS,
    linux: RECORDS,
    note: "Files saved into OneDrive, Google Drive, Dropbox or iCloud Drive folders are scanned after they are written, before the sync client uploads them: a rule here records, it cannot stop the write. Linux has Dropbox only.",
  },
  {
    channel: "code_push",
    what: "git push",
    windows: HOOK,
    macos: HOOK,
    linux: HOOK,
    note: "Through a system-wide git pre-push hook: block, warn in the terminal, or ask for a reason. A push with --no-verify, or from a repository that sets its own core.hooksPath, is not seen; nor is code sent to an AI tool outside the browser.",
  },
  {
    channel: "archive",
    what: "Archives",
    windows: NONE,
    macos: NONE,
    linux: NONE,
    note: "Nothing reports this channel yet.",
  },
  {
    channel: "screenshot",
    what: "Screenshots",
    windows: NONE,
    macos: NONE,
    linux: RECORDS,
    note: "On Linux, a screenshot a screenshot tool saves (GNOME, KDE Spectacle, Flameshot, grim and others) is read with OCR once saved; Block moves it into the device's quarantine vault. The capture itself is not prevented, and an image only copied to the clipboard is not seen. Runs when a policy names this channel.",
  },
  {
    channel: "bluetooth",
    what: "Bluetooth file transfer",
    windows: RECORDS,
    macos: RECORDS,
    linux: STOPS,
    note: "On Linux, a file a Bluetooth sender (obexd, the GNOME and blueman send dialogs) opens to send is checked before it is read; Block stops the transfer. On Windows (the Bluetooth File Transfer wizard) and macOS (Bluetooth File Exchange, AirDrop) the file the sender holds open is sampled every two seconds and recorded; a Block is recorded and the transfer goes ahead, and a very quick send can be missed. Runs when a policy names this channel.",
  },
  {
    channel: "messaging",
    what: "Messaging apps",
    windows: RECORDS,
    macos: RECORDS,
    linux: STOPS,
    note: "On Linux, a file Slack, Teams, Discord, Signal, Telegram, WhatsApp, Zoom and similar desktop apps open to upload is checked before it is read; Block stops the upload. On Windows and macOS the files those apps hold open are sampled every two seconds and recorded; a Block is recorded and the upload goes ahead, and a very quick read can be missed. Text typed or pasted into them is not seen. Runs when a policy names this channel.",
  },
  {
    channel: "rdp",
    what: "Remote Desktop",
    windows: RECORDS,
    macos: RECORDS,
    linux: STOPS,
    note: "A local file a Remote Desktop client (mstsc, the Windows App, FreeRDP, Remmina) reads for the remote session -- a redirected drive or a pasted file -- is checked before it is read on Linux, where Block stops it, and sampled and recorded on Windows and macOS. On a Windows host, a copy to \\\\tsclient is sampled and recorded. Runs when a policy names this channel.",
  },
  {
    channel: "file_transfer",
    what: "File transfer (FTP/SFTP)",
    windows: RECORDS,
    macos: RECORDS,
    linux: STOPS,
    note: "A file FileZilla, WinSCP, sftp, scp, lftp, Cyberduck and similar clients open to send is checked before it is read on Linux, where Block stops the transfer, and sampled and recorded on Windows and macOS. Runs when a policy names this channel.",
  },
];

const BY_CHANNEL = new Map(ENFORCEMENT.map((e) => [e.channel, e]));

export function enforcementFor(
  channel: string,
): ChannelEnforcement | undefined {
  return BY_CHANNEL.get(channel);
}

/**
 * The line a print job would carry. `stamped` is true only when a print-path
 * plugin confirmed the overlay; job observation alone stays false.
 */
export function printMark(
  user: string,
  classification: string,
  stamped = false,
): { line: string; stamped: boolean } {
  const who = user.trim();
  const what = classification.trim();
  const line = who && what ? `${who} · ${what}` : who || what || "unidentified";
  return { line, stamped: Boolean(stamped) };
}

/** Short console sentence for whether the page carried that line. */
export function printPageNote(stamped: boolean): string {
  return stamped ? "The page was stamped." : "The page was not stamped.";
}

/** One-line chip under an event outcome (list / incident story). */
export function printStampChip(stamped: boolean): string {
  return stamped ? "page stamped" : "page not stamped";
}

/**
 * The chip under a print event: the page stamp, and the pages and whether
 * the queue wrote a file, when the print gate knew them.
 */
export function printJobChip(e: {
  print_stamped?: boolean;
  print_pages?: number;
  print_virtual?: boolean;
}): string {
  const parts = [printStampChip(e.print_stamped === true)];
  if (e.print_pages && e.print_pages > 0)
    parts.unshift(e.print_pages === 1 ? "1 page" : `${e.print_pages} pages`);
  if (e.print_virtual) parts.unshift("printed to a file");
  return parts.join(" · ");
}

/* --- A verdict on a system -------------------------------------------------- */

/**
 * What a verdict comes to on one system:
 *
 * - `enforced`: it does what it says (blocks, warns, asks, or records for a
 *   recording verdict).
 * - `recorded`: the event is recorded and the operation goes ahead; nobody
 *   is stopped or shown anything.
 * - `none`: nothing on that system reports the channel; the rule never fires.
 */
export type Outcome = "enforced" | "recorded" | "none";

/** The verdict families the endpoint treats alike. */
export type VerdictFamily = "record" | "warn" | "ask" | "stop";

export function verdictFamily(verdict: string): VerdictFamily {
  switch (verdict) {
    case "warn":
      return "warn";
    case "justify":
    case "approve":
      return "ask";
    case "block":
    case "quarantine":
      return "stop";
    default:
      return "record";
  }
}

export function outcome(reach: Reach, verdict: string): Outcome {
  if (!reach.sees) return "none";
  switch (verdictFamily(verdict)) {
    case "record":
      return "enforced";
    case "warn":
    case "ask":
      return reach.asks ? "enforced" : "recorded";
    case "stop":
      return reach.stops ? "enforced" : "recorded";
  }
}

/** The badge for an outcome, worded for the verdict it is about. */
export function outcomeLabel(o: Outcome, verdict: string): string {
  if (o === "none") return "Not available";
  const family = verdictFamily(verdict);
  if (o === "recorded") return "Recorded only";
  switch (family) {
    case "stop":
      return "Blocks";
    case "ask":
      return "Asks";
    case "warn":
      return "Warns";
    default:
      return "Recorded";
  }
}

export function outcomeTone(o: Outcome): "good" | "warning" | "neutral" {
  return o === "enforced" ? "good" : o === "recorded" ? "warning" : "neutral";
}

/** One channel's row in the editor's notes. */
export interface ChannelNote {
  channel: string;
  label: string;
  outcomes: Record<OS, Outcome>;
  note: string;
}

/**
 * The notes for a rule: one row per channel it names, in the table's order.
 * A rule that names no channel can match on any of them, so it gets every
 * row. A channel the table does not list (a newer server's) is shown as
 * unknown rather than dropped.
 */
export function enforcementNotes(
  channels: readonly string[],
  verdict: string,
  labels: Record<string, string> = {},
): ChannelNote[] {
  const rows =
    channels.length === 0
      ? ENFORCEMENT
      : ENFORCEMENT.filter((e) => channels.includes(e.channel));
  const known: ChannelNote[] = rows.map((e) => ({
    channel: e.channel,
    label: labels[e.channel] ?? e.what,
    outcomes: {
      windows: outcome(e.windows, verdict),
      macos: outcome(e.macos, verdict),
      linux: outcome(e.linux, verdict),
    },
    note: e.note,
  }));
  const unknown: ChannelNote[] = channels
    .filter((c) => !BY_CHANNEL.has(c))
    .map((c) => ({
      channel: c,
      label: labels[c] ?? c,
      outcomes: { windows: "none", macos: "none", linux: "none" },
      note: "This console does not know what the endpoint does on this channel.",
    }));
  return [...known, ...unknown];
}

/**
 * The sentence above the notes: how much of what was chosen the endpoint
 * carries out, records only, or cannot see.
 */
export function enforcementSummary(notes: readonly ChannelNote[]): string {
  if (notes.length === 0) return "";
  let enforced = 0;
  let recorded = 0;
  let none = 0;
  for (const n of notes) {
    for (const os of OSES) {
      const o = n.outcomes[os];
      if (o === "enforced") enforced++;
      else if (o === "recorded") recorded++;
      else none++;
    }
  }
  const total = enforced + recorded + none;
  if (enforced === total)
    return "Carried out on every system, on every channel chosen.";
  if (none === total)
    return "Not available on any system yet: nothing reports these channels, so the rule would never fire.";
  if (recorded === total)
    return "Recorded only, on every system: the operation goes ahead and nobody is shown anything.";
  const parts: string[] = [];
  if (enforced)
    parts.push(`carried out in ${enforced} of ${total} channel-system pairs`);
  if (recorded) parts.push(`recorded only in ${recorded}`);
  if (none) parts.push(`not available in ${none}`);
  const s = parts.join(", ");
  return `${s.charAt(0).toUpperCase()}${s.slice(1)}.`;
}

/* --- Device control's view of the table ----------------------------------- */

/** Device control's three levels: can the system stop it, record it, or not yet. */
export type DeviceLevel = "block" | "record" | "none";

export function deviceLevel(reach: Reach): DeviceLevel {
  if (!reach.sees) return "none";
  return reach.stops ? "block" : "record";
}

const REDACT_CHANNELS = new Set(["browser_upload", "ai_prompt"]);

/**
 * The actions this system can carry out on the channel, in the words the
 * support matrix uses. A block, warn, justify or redact that the system
 * cannot perform is named as record-only. This does not add enforcement.
 */
export function supportLine(channel: string, reach: Reach): string {
  if (!reach.sees) return "not available";
  if (reach.stops && reach.asks) {
    const redact = REDACT_CHANNELS.has(channel) ? ", redact" : "";
    return `block, warn, justify${redact}`;
  }
  if (reach.stops) return "block; warn and justify are record-only";
  if (reach.asks) return "warn and justify; a block is record-only";
  return "record-only";
}

/** The rows Device control shows, in its order. */
export const DEVICE_CONTROL_CHANNELS = [
  "usb",
  "network_share",
  "print",
  "clipboard",
  "browser_upload",
  "file",
] as const;

export function deviceControlRows(): ChannelEnforcement[] {
  return DEVICE_CONTROL_CHANNELS.map((c) => BY_CHANNEL.get(c)!);
}
