import { addRequestHook } from "./api";

/**
 * Idle sign-out. The workspace sets how long a console may sit untouched
 * (Settings → Security controls); the server ends a session that long after
 * its last real request, and this module keeps the console honest about
 * what "real" means.
 *
 * Polling is not a person: a request sent after a minute without any
 * interaction carries X-DSS-Background, which the server does not count as
 * activity. A person who is reading but not clicking is kept signed in by a
 * heartbeat while they keep interacting. Two minutes before the timeout a
 * warning counts down; at the timeout the console signs itself out.
 *
 * The timing is pure functions of (now, last interaction) so it is tested
 * without timers; the listeners below are the only impure part.
 */

export const BACKGROUND_AFTER_MS = 60_000;
export const HEARTBEAT_EVERY_MS = 60_000;
export const WARN_BEFORE_MS = 120_000;
export const BACKGROUND_HEADER = "X-DSS-Background";

/** A request sent now is background traffic, not a person. */
export function isBackground(now: number, lastInteraction: number): boolean {
  return now - lastInteraction >= BACKGROUND_AFTER_MS;
}

/** On the heartbeat tick: was there a person in the last minute? */
export function shouldHeartbeat(now: number, lastInteraction: number): boolean {
  return now - lastInteraction < HEARTBEAT_EVERY_MS;
}

export type IdlePhase =
  | { kind: "active" }
  | { kind: "warn"; remainingMs: number }
  | { kind: "expired" };

export function idlePhase(
  now: number,
  lastInteraction: number,
  timeoutSeconds: number | undefined,
): IdlePhase {
  if (!timeoutSeconds || timeoutSeconds <= 0) return { kind: "active" };
  const timeoutMs = timeoutSeconds * 1000;
  const idle = Math.max(0, now - lastInteraction);
  if (idle >= timeoutMs) return { kind: "expired" };
  if (idle >= Math.max(0, timeoutMs - WARN_BEFORE_MS))
    return { kind: "warn", remainingMs: timeoutMs - idle };
  return { kind: "active" };
}

/** "1:05" for the countdown. */
export function formatCountdown(ms: number): string {
  const total = Math.max(0, Math.ceil(ms / 1000));
  const m = Math.floor(total / 60);
  const s = total % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

/** "30 minutes", "1 hour", "2 hours 30 minutes". */
export function describeDuration(seconds: number): string {
  const minutes = Math.max(1, Math.round(seconds / 60));
  const h = Math.floor(minutes / 60);
  const m = minutes % 60;
  const part = (n: number, unit: string) => `${n} ${unit}${n === 1 ? "" : "s"}`;
  if (h === 0) return part(m, "minute");
  return m === 0 ? part(h, "hour") : `${part(h, "hour")} ${part(m, "minute")}`;
}

export function idleSignOutMessage(timeoutSeconds: number): string {
  return `You were signed out after ${describeDuration(timeoutSeconds)} of inactivity.`;
}

/* --- The tracker ---------------------------------------------------------- */

// Shared between tabs: a person working in one tab must not be signed out
// by another tab of the same console that they left open.
const SHARED_KEY = "dss.lastInteraction";
const NOTICE_KEY = "dss.signOutNotice";
const SHARE_EVERY_MS = 5_000;

let last = Date.now();
let shared = 0;
let timeoutMs = 0;

/** The latest interaction in this tab or any other. */
export function lastInteractionAt(): number {
  let other = 0;
  try {
    other = Number(localStorage.getItem(SHARED_KEY)) || 0;
  } catch {
    // Storage unavailable: this tab alone.
  }
  return Math.max(last, other);
}

export function markInteraction(now = Date.now()): void {
  last = now;
  if (now - shared < SHARE_EVERY_MS) return;
  shared = now;
  try {
    localStorage.setItem(SHARED_KEY, String(now));
  } catch {
    // See above.
  }
}

/** The timeout the tracker checks coming back to a hidden tab against. */
export function setIdleTimeout(seconds: number | undefined): void {
  timeoutMs = seconds && seconds > 0 ? seconds * 1000 : 0;
}

/**
 * Starts listening for interaction and adds the background header to every
 * request. Events inside an element marked data-idle-ignore do not count:
 * the warning dialog's own buttons decide for themselves.
 */
export function startIdleTracking(): () => void {
  markInteraction();
  const onEvent = (e: Event) => {
    const target = e.target;
    if (target instanceof Element && target.closest("[data-idle-ignore]"))
      return;
    markInteraction();
  };
  const onVisible = () => {
    if (document.visibilityState !== "visible") return;
    // Coming back to a tab that has already timed out is not activity: the
    // expiry check runs on the next tick and signs out as it should.
    const now = Date.now();
    if (timeoutMs && now - lastInteractionAt() >= timeoutMs) return;
    markInteraction(now);
  };
  const events = ["pointerdown", "keydown", "wheel"] as const;
  for (const name of events)
    window.addEventListener(name, onEvent, { capture: true, passive: true });
  window.addEventListener("scroll", onEvent, { capture: true, passive: true });
  document.addEventListener("visibilitychange", onVisible);
  const removeHook = addRequestHook({
    headers: () =>
      isBackground(Date.now(), lastInteractionAt())
        ? { [BACKGROUND_HEADER]: "1" }
        : undefined,
  });
  return () => {
    for (const name of events)
      window.removeEventListener(name, onEvent, { capture: true });
    window.removeEventListener("scroll", onEvent, { capture: true });
    document.removeEventListener("visibilitychange", onVisible);
    removeHook();
  };
}

/** Leaves a message for the sign-in page; it reads it once. */
export function leaveSignOutNotice(text: string): void {
  try {
    sessionStorage.setItem(NOTICE_KEY, text);
  } catch {
    // The person is signed out either way; only the explanation is lost.
  }
}

export function takeSignOutNotice(): string | undefined {
  try {
    const text = sessionStorage.getItem(NOTICE_KEY);
    if (text) sessionStorage.removeItem(NOTICE_KEY);
    return text ?? undefined;
  } catch {
    return undefined;
  }
}
