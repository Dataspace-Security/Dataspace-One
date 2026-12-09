import type { DeviceProtection } from "./coverage";
import { enforcementFor, type OS, type Reach } from "./enforcement";

/**
 * "Channels on this PC" (device.html, Device 360 Overview): what DSS ONE
 * can do on this one machine today, per channel.
 *
 * Built from facts the console already has, never estimated:
 * - the enforcement table (lib/enforcement.ts) for the device's system,
 * - the device's mode and whether its blocking hook is attached
 *   (`enforcement.mode`, `enforcement.can_block`, the emergency stop),
 * - whether its browser extension is reporting (`extension.reporting`).
 */
export type ChannelLevel = "blocks" | "records" | "unwatched" | "none";

export interface DeviceChannelRow {
  key: string;
  label: string;
  /** The policy.Channel values this row covers (the first is its icon). */
  channels: string[];
  level: ChannelLevel;
  /** The chip's word. */
  chip: string;
  /** A truthful one-sentence tooltip: how, or why not. */
  hint: string;
}

const ROWS: {
  key: string;
  label: string;
  channels: string[];
  browser: boolean;
  /** Enforced in user mode (the print gate), so it does not wait for the
   *  kernel hook to be attached. */
  userMode?: boolean;
}[] = [
  {
    key: "browser",
    label: "Browser uploads, pastes, AI",
    channels: ["browser_upload", "ai_prompt"],
    browser: true,
  },
  {
    key: "email",
    label: "Email: webmail and Outlook",
    channels: ["email"],
    browser: true,
  },
  {
    key: "cloud",
    label: "Cloud sync folders",
    channels: ["cloud_sync"],
    browser: false,
  },
  { key: "usb", label: "USB storage", channels: ["usb"], browser: false },
  {
    key: "print",
    label: "Print",
    channels: ["print"],
    browser: false,
    userMode: true,
  },
];

/** The enforcement table's system for a device's reported OS. */
export function osKey(os: string | undefined): OS | undefined {
  const o = (os ?? "").toLowerCase();
  if (o.startsWith("win")) return "windows";
  if (o === "darwin" || o.startsWith("mac")) return "macos";
  if (o === "linux") return "linux";
  return undefined;
}

export function deviceChannels(p: DeviceProtection): DeviceChannelRow[] {
  const os = osKey(p.device.os);
  const enforcing =
    p.enforcement.mode === "enforce" && !p.enforcement.emergency_stop;
  return ROWS.map((row) => {
    const e = enforcementFor(row.channels[0]!);
    const reach: Reach | undefined = e && os ? e[os] : undefined;
    const base = { key: row.key, label: row.label, channels: row.channels };
    if (!e || !reach || !reach.sees) {
      return {
        ...base,
        level: "none" as const,
        chip: "Not available",
        hint: os
          ? "Nothing on this system reports this channel yet, so a rule on it never fires here."
          : "This console does not know what the agent can do on this system.",
      };
    }
    if (row.browser && !p.extension.reporting) {
      return {
        ...base,
        level: "unwatched" as const,
        chip: "Not watched",
        hint:
          row.key === "email"
            ? "The browser extension is not reporting from this device, so webmail is not inspected here; desktop Outlook is covered only where the Outlook add-in is deployed."
            : "The browser extension is not reporting from this device, so uploads, pastes and AI prompts are not inspected here.",
      };
    }
    // The extension blocks in the browser, and the print gate holds jobs,
    // whatever the kernel hook does; file-system channels need the hook
    // attached.
    const canStop =
      reach.stops &&
      enforcing &&
      (row.browser || row.userMode === true || p.enforcement.can_block);
    if (canStop) {
      return {
        ...base,
        level: "blocks" as const,
        chip: "Can block",
        hint: e.note,
      };
    }
    const why = !enforcing
      ? p.enforcement.emergency_stop
        ? "The emergency stop is engaged, so nothing is blocked here; it is recorded."
        : "This device is in monitor mode, so it records what a policy would do and blocks nothing."
      : reach.stops
        ? "The blocking hook is not attached on this device, so the operation goes ahead and is recorded."
        : e.note;
    return {
      ...base,
      level: "records" as const,
      chip: "Records only",
      hint: why,
    };
  });
}
