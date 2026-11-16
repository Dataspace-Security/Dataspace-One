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
  "details" | "copy-id" | "pilot" | "query" | "revoke" | "retire" | "reinstate";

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
    items.push({ id: "reinstate", label: "Reinstate", dividerBefore: true });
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
  });
  items.push({
    id: "revoke",
    label: "Revoke certificates…",
    dividerBefore: true,
    title:
      "Revoke this device's certificates without retiring it. The agent re-enrols with the same machine id and keeps its history.",
  });
  items.push({ id: "retire", label: "Retire…", danger: true });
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
