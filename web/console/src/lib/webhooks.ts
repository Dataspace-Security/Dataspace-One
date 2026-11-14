import type { WebhookDelivery, WebhookEndpoint } from "./api";

/**
 * Pure helpers for the Developers page's webhook column: URL validation as
 * the person types, the label and tone of a delivery or an endpoint, and
 * the event vocabulary's display names. Kept out of the component so the
 * rules are plain functions the tests can call without rendering.
 */

/** Every subscribable event, in the order the chips show them. Mirrors
 *  internal/server/webhooks.Events; the server is the authority and the
 *  list it returns wins when the two disagree. */
export const WEBHOOK_EVENTS = [
  "incident.created",
  "incident.resolved",
  "approval.requested",
  "approval.decided",
  "device.offline",
  "rollout.halted",
  "enforcement.disabled",
  "change_approval.requested",
  "change_approval.decided",
  "breakglass.activated",
  "breakglass.ended",
] as const;

export type WebhookEvent = (typeof WEBHOOK_EVENTS)[number];

/** A sentence for the chip's tooltip. */
export function eventDescription(event: string): string {
  switch (event) {
    case "incident.created":
      return "An incident was opened, or a resolved one reopened";
    case "incident.resolved":
      return "An analyst resolved an incident";
    case "approval.requested":
      return "A device is waiting on a remote approval";
    case "approval.decided":
      return "An approval request was approved or denied";
    case "device.offline":
      return "A device went quiet long enough to be quarantined";
    case "rollout.halted":
      return "A staged rollout was halted, by hand or by the health check";
    case "enforcement.disabled":
      return "The enforcement kill switch was thrown";
    case "change_approval.requested":
      return "Someone asked for a high-risk change that needs a second person";
    case "change_approval.decided":
      return "A change request was approved, denied or expired";
    case "breakglass.activated":
      return "Someone took time-boxed elevated access";
    case "breakglass.ended":
      return "A break-glass elevation was revoked or expired";
    case "test":
      return "A test delivery from the console";
    default:
      return event;
  }
}

/**
 * The form's live check. Mirrors the board: "HTTPS only. Private IP ranges
 * are refused." The server resolves the host and is the real guard; this
 * catches what can be caught before the request.
 */
export function urlProblem(raw: string): string | undefined {
  const url = raw.trim();
  if (url === "") return undefined;
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return "HTTPS only. Private IP ranges are refused.";
  }
  if (parsed.protocol !== "https:") {
    return "HTTPS only. Private IP ranges are refused.";
  }
  if (parsed.username || parsed.password) {
    return "The URL must not carry credentials.";
  }
  if (isPrivateHost(parsed.hostname)) {
    return "HTTPS only. Private IP ranges are refused.";
  }
  return undefined;
}

/** Whether the add form may submit: a well-formed https URL and at least one event. */
export function canAddEndpoint(
  url: string,
  events: readonly string[],
): boolean {
  const trimmed = url.trim();
  return (
    trimmed.length > 0 &&
    urlProblem(trimmed) === undefined &&
    /^https:\/\/[^/\s]+\.[^/\s]+/.test(trimmed) &&
    events.length > 0
  );
}

/** Literal private, loopback and link-local hosts. A hostname is left to
 *  the server, which resolves it. */
export function isPrivateHost(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  if (h === "localhost" || h.endsWith(".localhost")) return true;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    return (
      a === 10 ||
      a === 127 ||
      a === 0 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254) ||
      (a === 100 && b >= 64 && b <= 127)
    );
  }
  // IPv6: loopback, unique-local, link-local, and mapped v4.
  return (
    h === "::1" ||
    h === "::" ||
    /^f[cd][0-9a-f]{2}:/.test(h) ||
    /^fe[89ab][0-9a-f]:/.test(h) ||
    h.startsWith("::ffff:")
  );
}

export type Tone = "good" | "warning" | "critical" | "neutral" | "info";

export interface Status {
  label: string;
  tone: Tone;
}

/** The host of a URL, for naming a receiver in a table cell. */
export function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url.replace(/^https?:\/\//, "").split("/")[0] ?? url;
  }
}

/**
 * The response pill for one delivery: `200 · 180 ms` on success,
 * `503 · retry 3 of 5` while the schedule runs, `503 · parked` when it has
 * run out, `skipped · paused` for a notice a paused endpoint did not get.
 */
export function deliveryStatus(d: WebhookDelivery): Status {
  const code = d.status != null ? String(d.status) : "error";
  switch (d.state) {
    case "delivered":
      return {
        label: d.duration_ms != null ? `${code} · ${d.duration_ms} ms` : code,
        tone: "good",
      };
    case "retrying":
      return {
        label: `${code} · retry ${d.attempt} of ${d.max_attempts}`,
        tone: "critical",
      };
    case "parked":
      return { label: `${code} · parked`, tone: "critical" };
    case "skipped":
      return { label: "skipped · paused", tone: "neutral" };
    default:
      return { label: "queued", tone: "info" };
  }
}

/** Whether the row offers Retry now: it failed and has not gone through. */
export function canRetry(d: WebhookDelivery): boolean {
  return d.state === "retrying" || d.state === "parked";
}

/** Healthy, Failing or Paused. A pause outranks a failure: the operator
 *  chose it, and the failures stop accruing while it holds. */
export function endpointStatus(e: WebhookEndpoint): Status {
  if (!e.enabled) return { label: "Paused", tone: "neutral" };
  if (e.failing) return { label: "Failing", tone: "critical" };
  return { label: "Healthy", tone: "good" };
}

/** The "events · last delivery" line under an endpoint's URL. */
export function endpointSummary(
  e: WebhookEndpoint,
  relative: (iso: string) => string,
): string {
  const events =
    e.events.length === WEBHOOK_EVENTS.length
      ? "all events"
      : e.events.join(", ");
  let last = "none yet";
  if (!e.enabled) last = "paused";
  else if (e.last_delivery_at) {
    last = relative(e.last_delivery_at);
    if (e.last_status != null) last += ` · ${e.last_status}`;
  }
  return `${events} · last delivery ${last}`;
}

/** The notice shown after a create or rotate, with the one-time secret. */
export function secretNotice(
  kind: "created" | "rotated",
  host: string,
): string {
  return kind === "created"
    ? `Endpoint ${host} added. Copy the signing secret now: this is the only time it is shown.`
    : `Secret rotated for ${host}. The old secret keeps verifying for 24 h; copy the new one now.`;
}
