import type { DeviceIsolationState } from "./itOps";
import type { RemoteSession } from "./remote";
import { sessionLength } from "./remote";

/**
 * Device 360's hero "Isolate…": the same gates as the Agent tab's isolation
 * section (components/DeviceIsolation.tsx), so the button is never offered
 * where that section would then refuse.
 */
export function isolateGateOf(
  s: DeviceIsolationState | undefined,
  failed: boolean,
): { disabled: boolean; hint: string } {
  if (!s) {
    return failed
      ? {
          disabled: false,
          hint: "Opens this device's isolation section on the Agent tab, which says why its state could not be read.",
        }
      : { disabled: true, hint: "Reading this device's isolation state…" };
  }
  const open =
    !!s.current &&
    (s.current.status === "active" || s.current.status === "pending");
  if (open) {
    return {
      disabled: false,
      hint: s.can_release
        ? "This device is already isolated; opens its isolation section on the Agent tab, where it can be released."
        : "This device is already isolated; opens its isolation section on the Agent tab.",
    };
  }
  if (!s.capability_enabled) {
    return {
      disabled: true,
      hint: "Device isolation is off for this workspace. An owner can switch it on in Settings, Security controls.",
    };
  }
  if (!s.can_isolate) {
    return { disabled: true, hint: "Your role can't isolate devices." };
  }
  return {
    disabled: false,
    hint: "Opens this device's isolation controls on the Agent tab; isolating asks for a reason and a duration first.",
  };
}

/** "View and control · 18 min" or "View only": what a session asked for or got. */
export function remoteSessionTitle(r: RemoteSession): string {
  const caps = r.capabilities_granted.length
    ? r.capabilities_granted
    : r.capabilities_requested;
  const what = caps.includes("control") ? "View and control" : "View only";
  const extra = caps.filter((c) => c !== "view" && c !== "control");
  const len = sessionLength(r);
  return [
    extra.length ? `${what}, ${extra.join(", ")}` : what,
    len,
  ]
    .filter(Boolean)
    .join(" · ");
}

/** The folder of a path ("C:\\Users\\sanjay\\Dropbox"), or "" for a bare name. */
export function folderOf(path: string | undefined): string {
  if (!path) return "";
  const i = Math.max(path.lastIndexOf("/"), path.lastIndexOf("\\"));
  return i > 0 ? path.slice(0, i) : "";
}

/** "Overdue 4 h" / "Overdue 2 d": how long past its SLA an incident is. */
export function overdueWords(slaDueAt: string | undefined, now = Date.now()): string {
  if (!slaDueAt) return "Overdue";
  const mins = Math.max(0, Math.round((now - Date.parse(slaDueAt)) / 60_000));
  if (!Number.isFinite(mins)) return "Overdue";
  if (mins < 60) return `Overdue ${Math.max(1, mins)} min`;
  const h = Math.round(mins / 60);
  if (h < 48) return `Overdue ${h} h`;
  return `Overdue ${Math.round(h / 24)} d`;
}
