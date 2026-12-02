import { RING_INTERNAL } from "./api";

/**
 * What a device's row menu offers, decided from the device's state and the
 * viewer's role -- in one place, so the menu, the drawer and the tests agree.
 *
 * The identifiers are the console's own: `quarantine` and `release` are not
 * here because the server has no such endpoints. Quarantine is a derived
 * state (sixty days of silence) that lifts by itself when the machine next
 * checks in, and a menu item that could not do anything would only teach
 * people that the menu lies.
 */
export type DeviceActionId =
  | "details"
  | "copy-id"
  | "pilot"
  | "query"
  | "revoke"
  | "remove-agent"
  | "retire"
  | "reinstate";

export interface DeviceActionItem {
  id: DeviceActionId;
  label: string;
  /** Destructive: shown in the critical colour, opens a reason prompt. */
  danger?: boolean;
  /** A separator rule above this item. */
  dividerBefore?: boolean;
  title?: string;
}

export interface DeviceActionState {
  RetiredAt?: string | null;
  UninstalledAt?: string | null;
  RolloutRing: number;
}

export function isAdminRole(role: string): boolean {
  return role === "owner" || role === "admin";
}

/**
 * The items, in menu order. Reading first, then the change that is not
 * destructive, then -- behind a rule -- the two that revoke a credential.
 */
export function deviceActions(
  device: DeviceActionState,
  role: string,
): DeviceActionItem[] {
  const retired = !!device.RetiredAt;
  const admin = isAdminRole(role);
  const items: DeviceActionItem[] = [
    { id: "details", label: "View details" },
    { id: "copy-id", label: "Copy device id" },
  ];

  // Live query is triage work, open to the same roles that can assign or
  // note an incident. An auditor reads what already happened and does not
  // reach out and ask a device something new. A retired machine has no
  // credential to answer with.
  if (!retired && role !== "auditor") {
    items.push({
      id: "query",
      label: "Query device info",
      title:
        "Ask this device a live, bounded question. It answers only if online now or the next time it checks in.",
    });
  }

  if (!admin) return items;

  if (retired) {
    items.push({
      id: "reinstate",
      label: "Reinstate",
      dividerBefore: true,
      title:
        "Lets this machine id enroll again; its certificates stay revoked, so the agent reports again only after it is enrolled with a new token.",
    });
    return items;
  }

  // No ring control on a retired machine: it is out of the rollout counts
  // and will never receive another bundle.
  items.push({
    id: "pilot",
    label:
      device.RolloutRing === RING_INTERNAL
        ? "Remove from pilot"
        : "Make a pilot machine",
    title:
      device.RolloutRing === RING_INTERNAL
        ? "Takes this device out of the pilot ring and back to the ring worked out from its device id."
        : "Pins this device to the pilot ring, so it gets each new policy bundle first, and the pin survives a reinstall.",
  });
  items.push({
    id: "revoke",
    label: "Revoke certificates…",
    dividerBefore: true,
    title:
      "Revoke this device's certificates without retiring it. The agent re-enrols with the same machine id and keeps its history.",
  });
  // Retire cuts the credential off and leaves the software installed.
  // Uninstall asks the agent to remove itself. A device that already
  // reported the removal has nothing left to ask.
  if (!isUninstalled(device)) {
    items.push({
      id: "remove-agent",
      label: "Uninstall agent…",
      danger: true,
      title:
        "Asks this agent to remove itself the next time it checks in. The machine stays able to enrol again. Use Retire for a lost machine.",
    });
  }
  items.push({
    id: "retire",
    label: "Retire…",
    danger: true,
    title:
      "Asks for a reason, then revokes this device's certificates at once and stops its machine id enrolling again until it is reinstated.",
  });
  return items;
}

/**
 * Where keyboard focus lands after an arrow key inside a menu: wraps at both
 * ends, Home and End jump, anything else leaves it alone.
 */
export function nextMenuIndex(
  key: string,
  current: number,
  count: number,
): number | undefined {
  if (count === 0) return undefined;
  switch (key) {
    case "ArrowDown":
      return current < 0 ? 0 : (current + 1) % count;
    case "ArrowUp":
      return current < 0 ? count - 1 : (current - 1 + count) % count;
    case "Home":
      return 0;
    case "End":
      return count - 1;
    default:
      return undefined;
  }
}

/**
 * How many quarantined devices are still part of the fleet.
 *
 * A retired machine keeps its quarantine mark -- that is what it was when it
 * left -- but it is not a machine anyone can go and check on, and the
 * dashboard's "Quarantined" tile (the server's summary) already leaves it
 * out. Counting it here made the Devices page say 2 where the dashboard said
 * 1, with a "have not checked in" banner no action could clear.
 */
export function liveQuarantined(
  devices: readonly { ID: string; RetiredAt?: string | null }[],
  quarantinedIds: ReadonlySet<string>,
): number {
  return devices.filter((d) => !d.RetiredAt && quarantinedIds.has(d.ID)).length;
}

/** "2 h 5 min", "47 min", "30 s": how long an agent says it has been running. */
export function uptimeText(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  const rest = m % 60;
  if (h < 48) return rest ? `${h} h ${rest} min` : `${h} h`;
  return `${Math.floor(h / 24)} d ${h % 24} h`;
}

/**
 * What a live `device_info` answer says, as a sentence a person can read. The
 * agent answers with a small JSON object; printing it raw put braces and
 * snake_case keys in a notice. Anything unexpected is shown as the JSON it is,
 * so an agent that learns a new field is never hidden.
 */
export function describeDeviceInfo(result: unknown): string {
  if (!result || typeof result !== "object" || Array.isArray(result)) {
    return JSON.stringify(result);
  }
  const r = result as Record<string, unknown>;
  const known = new Set([
    "os",
    "mode",
    "hostname",
    "agent_version",
    "bundle_version",
    "uptime_seconds",
  ]);
  const parts: string[] = [];
  if (typeof r.os === "string") parts.push(r.os);
  if (typeof r.mode === "string") parts.push(`${r.mode} mode`);
  if (typeof r.agent_version === "string")
    parts.push(`agent ${r.agent_version}`);
  if (typeof r.bundle_version === "number")
    parts.push(
      r.bundle_version > 0
        ? `policy bundle v${r.bundle_version}`
        : "no policy bundle yet",
    );
  if (typeof r.uptime_seconds === "number")
    parts.push(`up ${uptimeText(r.uptime_seconds)}`);
  const extra = Object.entries(r).filter(([k]) => !known.has(k));
  if (extra.length) parts.push(JSON.stringify(Object.fromEntries(extra)));
  return parts.length ? parts.join(" · ") : JSON.stringify(result);
}

/**
 * A device removed with the uninstall code (the uninstall tombstone) and not
 * retired: out of the fleet the console counts -- not "enrolled", not a
 * device that needs attention, and not silent.
 */
export function isUninstalled(d: {
  UninstalledAt?: string | null;
  RetiredAt?: string | null;
}): boolean {
  return !!d.UninstalledAt && !d.RetiredAt;
}
