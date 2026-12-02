import type {
  NotificationPreference,
  NotificationRoute,
  NotificationRouteKind,
  NotificationTiming,
} from "./api";
import { channelLabel } from "./format";

/**
 * The Notifications page's rules, as plain functions: timing labels, the
 * quiet-hours window (including the overnight case), the locked-row rule,
 * and how a route's health reads. Kept out of the component so the tests
 * can call them without rendering.
 */

export const TIMING_LABELS: Record<NotificationTiming, string> = {
  instant: "Instantly",
  hourly: "Hourly digest",
  daily: "Daily digest",
};

export const TIMING_OPTIONS: readonly {
  value: NotificationTiming;
  label: string;
}[] = (["instant", "hourly", "daily"] as const).map((value) => ({
  value,
  label: TIMING_LABELS[value],
}));

export function timingLabel(timing: string): string {
  return TIMING_LABELS[timing as NotificationTiming] ?? timing;
}

/** Minutes since midnight to "HH:MM", the form a time input wants. */
export function minutesToTime(minute: number): string {
  const m = Math.max(0, Math.min(1439, Math.round(minute)));
  const hh = String(Math.floor(m / 60)).padStart(2, "0");
  const mm = String(m % 60).padStart(2, "0");
  return `${hh}:${mm}`;
}

/** "HH:MM" to minutes since midnight; undefined for anything else. */
export function timeToMinutes(value: string): number | undefined {
  const match = /^(\d{1,2}):(\d{2})$/.exec(value.trim());
  if (!match) return undefined;
  const hh = Number(match[1]);
  const mm = Number(match[2]);
  if (hh > 23 || mm > 59) return undefined;
  return hh * 60 + mm;
}

export interface QuietWindowState {
  inside: boolean;
  /** Minutes until the window ends; 0 when outside it. */
  endsInMinutes: number;
}

/**
 * Whether a minute of the day falls inside a quiet window, and how long is
 * left. A window whose start is after its end runs overnight (22:00 until
 * 07:30): inside means after the start today or before the end today, and
 * the time left crosses midnight. Start equal to end is an empty window.
 */
export function quietWindow(
  fromMinute: number,
  toMinute: number,
  nowMinute: number,
): QuietWindowState {
  if (fromMinute === toMinute) return { inside: false, endsInMinutes: 0 };
  if (fromMinute < toMinute) {
    const inside = nowMinute >= fromMinute && nowMinute < toMinute;
    return { inside, endsInMinutes: inside ? toMinute - nowMinute : 0 };
  }
  if (nowMinute >= fromMinute) {
    return { inside: true, endsInMinutes: 1440 - nowMinute + toMinute };
  }
  if (nowMinute < toMinute) {
    return { inside: true, endsInMinutes: toMinute - nowMinute };
  }
  return { inside: false, endsInMinutes: 0 };
}

/** "22:00 until 07:30 (overnight)" -- the window as a sentence fragment. */
export function describeQuietHours(
  fromMinute: number,
  toMinute: number,
): string {
  const base = `${minutesToTime(fromMinute)} until ${minutesToTime(toMinute)}`;
  return fromMinute > toMinute ? `${base} (overnight)` : base;
}

export type Channel = "email" | "push" | "slack_dm";

export const CHANNEL_LABELS: Record<Channel, string> = {
  email: "Email",
  push: "Push",
  slack_dm: "Slack DM",
};

/**
 * Whether a channel switch on a preference row may flip, and why not.
 *
 * Two rules. A channel the deployment does not offer cannot be turned on.
 * And a locked row -- incidents assigned to you -- must keep at least one
 * channel, so its last on-switch refuses to go off.
 */
export function canToggleChannel(
  row: Pick<NotificationPreference, "locked" | "email" | "push" | "slack_dm">,
  channel: Channel,
  available: Record<Channel, boolean>,
): { ok: boolean; reason?: string } {
  if (!available[channel]) {
    return { ok: false, reason: unavailableReason(channel) };
  }
  if (row.locked && row[channel]) {
    const on = [row.email, row.push, row.slack_dm].filter(Boolean).length;
    if (on <= 1) {
      return {
        ok: false,
        reason: "Assigned incidents need at least one channel.",
      };
    }
  }
  return { ok: true };
}

/**
 * Why a delivery channel's switches are greyed out, in one sentence (N2:
 * every Email, Push and Slack DM switch was disabled with no reason).
 */
export function unavailableReason(channel: Channel): string {
  switch (channel) {
    case "email":
      return "Email isn't set up on this server, so it can't be switched on; an admin configures outgoing mail for the deployment.";
    case "push":
      return "Phone push isn't offered on this deployment yet, so there is nothing to switch on.";
    case "slack_dm":
      return "Slack direct messages aren't offered on this deployment yet, so there is nothing to switch on.";
  }
}

/**
 * The note for an always-on row. When no delivery channel is set up, say
 * where it reaches the person instead of "Always on" over a row of off
 * switches (N2).
 */
export function lockedRowNote(
  note: string,
  available: Record<Channel, boolean>,
): string {
  if (available.email || available.push || available.slack_dm) return note;
  return `${note} No delivery channel is set up on this server yet, so it reaches you here in the inbox.`;
}

/**
 * A stored notice's text with a channel code put into words. The server
 * now writes "on the AI prompt channel", but notices sent before kept
 * "on the ai_prompt channel" (I-8 low).
 */
export function noticeText(text: string): string {
  return text.replace(
    /\bon the ([a-z]+(?:_[a-z]+)+|[a-z]+) channel\b/g,
    (whole, code: string) => {
      const name = channelLabel(code);
      if (name === "—") return whole;
      const mid = /^[A-Z][a-z]/.test(name)
        ? name.charAt(0).toLowerCase() + name.slice(1)
        : name;
      return `on the ${mid} channel`;
    },
  );
}

/** A notice and the identical earlier ones folded under it. */
export type Folded<T> = T & { repeats: T[] };

/**
 * Folds identical notices -- the same kind, title and link -- into the
 * newest one (N1: "rr-linux-02: coverage gap" on 27 and again on 28 Nov).
 * `rows` is newest first, as the feed sends it; the order is kept.
 */
export function foldRepeats<
  T extends { kind: string; title: string; link?: string },
>(rows: readonly T[]): Folded<T>[] {
  const out: Folded<T>[] = [];
  const byKey = new Map<string, Folded<T>>();
  for (const n of rows) {
    const key = `${n.kind}\u0000${n.title}\u0000${n.link ?? ""}`;
    const first = byKey.get(key);
    if (first) {
      first.repeats.push(n);
      continue;
    }
    const row = { ...n, repeats: [] as T[] };
    byKey.set(key, row);
    out.push(row);
  }
  return out;
}

export type RouteTone = "good" | "critical" | "neutral";

/** Paused beats failing: a paused route is not trying, so it is not failing. */
export function routeStatus(
  route: Pick<NotificationRoute, "enabled" | "failing">,
): { label: string; tone: RouteTone } {
  if (!route.enabled) return { label: "Paused", tone: "neutral" };
  if (route.failing) return { label: "Failing", tone: "critical" };
  return { label: "Healthy", tone: "good" };
}

export const ROUTE_KIND_LABELS: Record<NotificationRouteKind, string> = {
  slack: "Slack channel",
  teams: "Teams channel",
  email: "Email list",
  webhook: "Webhook",
  pagerduty: "PagerDuty",
};

export const ROUTE_PLACEHOLDERS: Record<NotificationRouteKind, string> = {
  slack: "https://hooks.slack.com/services/…",
  teams: "https://….webhook.office.com/webhookb2/…",
  email: "dpo@acme.in, soc@acme.in",
  webhook: "https://automation.example.com/hooks/dlp",
  pagerduty: "DLP on-call",
};

export const ROUTE_ICONS: Record<NotificationRouteKind, string> = {
  slack: "#",
  teams: "T",
  email: "@",
  webhook: "⇄",
  pagerduty: "!",
};

/** The feed's count, beside its title. */
export function unreadLabel(unread: number): string {
  if (unread <= 0) return "All read";
  return `${unread} unread`;
}

/** What "Mark all read" reports back. */
export function markedReadMessage(marked: number): string {
  if (marked === 0) return "Nothing was unread.";
  return `Marked ${marked} notification${marked === 1 ? "" : "s"} read.`;
}

/** The events a route listens for, as the catalogue labels them. */
export function describeEvents(
  events: readonly string[],
  labels: Readonly<Record<string, string>>,
): string {
  if (events.length === 0) return "No events";
  return events.map((e) => labels[e] ?? e).join(", ");
}

/**
 * A page that changes how many notices are unread says so here, and the
 * bell in the top bar listens.
 *
 * The bell asks the server once a minute. Without this, "Mark all read"
 * emptied the page and left the badge beside it saying 4 until that minute
 * was up -- two numbers for the same thing, on the same screen.
 */
const unreadChanged = new EventTarget();

/** Call after the unread count changed on the server. */
export function announceUnreadChanged(): void {
  unreadChanged.dispatchEvent(new Event("changed"));
}

/** Runs `listener` on every announcement; returns the unsubscribe. */
export function onUnreadChanged(listener: () => void): () => void {
  unreadChanged.addEventListener("changed", listener);
  return () => unreadChanged.removeEventListener("changed", listener);
}
