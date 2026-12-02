import { ApiError, request } from "./api";

/**
 * Remote connect, the technician's side (internal/server/api/remote.go,
 * docs/deploy/remote-connect.md).
 *
 * A technician asks with a reason; the person at the device sees who is
 * asking and why, and says yes or no (no answer in a minute is no). On yes
 * the browser connects straight to the device over WebRTC: the device's
 * screen arrives as JPEG frames on a data channel, and -- only once the
 * person allows it -- mouse and keyboard go back on another.
 *
 * The grant token the server hands back when a session starts is the key
 * to the connection. It is kept in this module's memory and nowhere else:
 * not in the address, not in storage. Reloading the tab loses it, and the
 * session has to be started again.
 */

export type RemoteCapability = "view" | "control" | "files" | "shell";

export type RemoteState =
  | "requested"
  | "prompted"
  | "accepted"
  | "denied"
  | "timed_out"
  | "active"
  | "ended";

export type RemoteConsent =
  | "pending"
  | "accepted"
  | "denied"
  | "timed_out"
  | "cancelled"
  | "unattended"
  | "unavailable"
  | "approval_denied";

/** Mirrors store.RemoteSession plus consent_deadline. */
export interface RemoteSession {
  id: string;
  device_id: string;
  hostname: string;
  technician_id?: string;
  technician_email: string;
  technician_name: string;
  reason: string;
  ticket: string;
  capabilities_requested: RemoteCapability[];
  capabilities_granted: RemoteCapability[];
  capabilities_used: RemoteCapability[];
  unattended: boolean;
  approval_id?: string;
  state: RemoteState;
  consent: RemoteConsent;
  local_user: string;
  recorded: boolean;
  recording_expires_at?: string;
  requested_at: string;
  dispatched_at?: string;
  prompt_by?: string;
  prompted_at?: string;
  decided_at?: string;
  started_at?: string;
  ended_at?: string;
  expires_at: string;
  end_reason: string;
  ended_by: string;
  consent_deadline?: string;
}

export interface RemoteSettings {
  enabled: boolean;
  unattended_enabled: boolean;
  recording_enabled: boolean;
  recording_retention_days: number;
  updated_at?: string;
  updated_by_email?: string;
  /** False on a deployment that cannot sign grants. */
  available: boolean;
  /** Whether a TURN relay is configured. */
  turn: boolean;
  /** What this person may ask for. */
  can: RemoteCapability[];
  /** The caller is the owner: may change settings and tag devices. */
  owner: boolean;
}

export interface ICEConfig {
  ice_servers: { urls: string[]; username?: string; credential?: string }[];
  expires_at: string;
}

export interface Signal {
  seq: number;
  kind: "offer" | "answer" | "bye";
  body?: string;
}

export interface SignalBatch {
  signals: Signal[];
  state: RemoteState;
}

export interface StartRemote {
  device_id: string;
  reason: string;
  ticket: string;
  capabilities: RemoteCapability[];
  unattended: boolean;
}

export interface StartedRemote {
  session: RemoteSession;
  grant_token?: string;
  pending_approval?: string;
}

/** The header the grant token travels in; never a query string. */
export const GRANT_HEADER = "X-Remote-Grant";

/* --- The grant tokens, in memory only ----------------------------------- */

const tokens = new Map<string, string>();

export function keepToken(sessionId: string, token: string): void {
  tokens.set(sessionId, token);
}

export function tokenFor(sessionId: string): string | undefined {
  return tokens.get(sessionId);
}

export function forgetToken(sessionId: string): void {
  tokens.delete(sessionId);
}

/* --- Calls ------------------------------------------------------------- */

const base = "/api/v1/remote";

function grant(sessionId: string): Record<string, string> {
  const token = tokenFor(sessionId);
  return token ? { [GRANT_HEADER]: token } : {};
}

export const remoteApi = {
  settings: () => request<RemoteSettings>(`${base}/settings`),
  saveSettings: (
    s: Pick<
      RemoteSettings,
      | "enabled"
      | "unattended_enabled"
      | "recording_enabled"
      | "recording_retention_days"
    >,
  ) =>
    request<RemoteSettings>(`${base}/settings`, {
      method: "PUT",
      body: JSON.stringify(s),
    }),
  deviceTag: (deviceId: string) =>
    request<{ tag: string }>(
      `/api/v1/devices/${encodeURIComponent(deviceId)}/remote-tag`,
    ),
  setDeviceTag: (deviceId: string, tag: "" | "server" | "kiosk") =>
    request<{ tag: string }>(
      `/api/v1/devices/${encodeURIComponent(deviceId)}/remote-tag`,
      { method: "PUT", body: JSON.stringify({ tag }) },
    ),
  start: async (body: StartRemote) => {
    const out = await request<StartedRemote>(`${base}/sessions`, {
      method: "POST",
      body: JSON.stringify(body),
    });
    if (out.grant_token) keepToken(out.session.id, out.grant_token);
    return out;
  },
  dispatch: async (id: string) => {
    const out = await request<StartedRemote>(
      `${base}/sessions/${encodeURIComponent(id)}/dispatch`,
      { method: "POST" },
    );
    if (out.grant_token) keepToken(out.session.id, out.grant_token);
    return out;
  },
  get: (id: string) =>
    request<RemoteSession>(`${base}/sessions/${encodeURIComponent(id)}`),
  list: (deviceId?: string) =>
    request<{ sessions: RemoteSession[] }>(
      `${base}/sessions${deviceId ? `?device_id=${encodeURIComponent(deviceId)}` : ""}`,
    ).then((r) => r.sessions),
  end: (id: string) =>
    request<RemoteSession>(`${base}/sessions/${encodeURIComponent(id)}/end`, {
      method: "POST",
    }),
  ice: (id: string) =>
    request<ICEConfig>(`${base}/sessions/${encodeURIComponent(id)}/ice`, {
      headers: grant(id),
    }),
  postSignal: (id: string, kind: "offer" | "bye", body = "") =>
    request<void>(`${base}/sessions/${encodeURIComponent(id)}/signal`, {
      method: "POST",
      headers: grant(id),
      body: JSON.stringify({ kind, body }),
    }),
  pollSignals: (id: string, after: number, signal?: AbortSignal) =>
    request<SignalBatch>(
      `${base}/sessions/${encodeURIComponent(id)}/signal?after=${after}`,
      { headers: grant(id), signal },
    ),
};

/* --- Words -------------------------------------------------------------- */

export const MIN_REASON = 10;

/** Why the request cannot be sent yet, or undefined. */
export function requestProblem(
  reason: string,
  ticket: string,
): string | undefined {
  const r = reason.trim();
  const t = ticket.trim();
  if (!r && !t) return "Say why you are connecting, or give the ticket id.";
  if (r && !t && r.length < MIN_REASON)
    return `Write at least ${MIN_REASON} characters, or give a ticket id.`;
  if (r.length > 500) return "Keep the reason under 500 characters.";
  if (t.length > 100) return "Keep the ticket id under 100 characters.";
  return undefined;
}

export function isLive(state: RemoteState): boolean {
  return (
    state === "requested" ||
    state === "prompted" ||
    state === "accepted" ||
    state === "active"
  );
}

/** What the technician is told while a session is where it is. */
export function stateLine(s: RemoteSession): string {
  const who = s.local_user ? s.local_user : "the person at the device";
  switch (s.state) {
    case "requested":
      if (s.unattended && !s.dispatched_at)
        return s.consent === "unattended"
          ? "Approved by a second person. Connect when you are ready."
          : "Waiting for a second person to approve this unattended session.";
      return `Sending the request to ${s.hostname}…`;
    case "prompted":
      return `Asking ${who} on ${s.hostname}. No answer in a minute means no.`;
    case "accepted":
      return s.unattended
        ? `Connecting to ${s.hostname}…`
        : `${who} said yes. Connecting…`;
    case "active":
      return `Connected to ${s.hostname}.`;
    case "denied":
      return `${who} said no.`;
    case "timed_out":
      return s.end_reason === "device_unreachable"
        ? `${s.hostname} did not respond. It may be offline.`
        : `No answer within a minute. That counts as no.`;
    case "ended":
      return endedLine(s);
  }
}

function endedLine(s: RemoteSession): string {
  switch (s.end_reason) {
    case "user_disconnected":
      return "The person at the device disconnected.";
    case "technician_ended":
      return "You ended the session.";
    case "no_desktop_session":
      return "Nobody is signed in at the device, or its desktop cannot show the request. Nothing was shared.";
    case "remote_connect_disabled":
      return "Remote connect was switched off for the workspace.";
    case "expired":
      return "The session reached its time limit.";
    case "peer_failed":
      return "The connection could not be made. The device may need a TURN relay to reach you.";
    case "approval_denied":
    case "approval_expired":
      return "The second person did not approve this unattended session.";
    default:
      return "The session has ended.";
  }
}

/** The consent chip's words (remote-sessions.html: "Accepted", "Declined",
 *  "No answer", "Not required by policy"). */
export const CONSENT_LABEL: Record<RemoteConsent, string> = {
  pending: "Waiting",
  accepted: "Accepted",
  denied: "Declined",
  timed_out: "No answer",
  cancelled: "Cancelled",
  unattended: "Not required by policy",
  unavailable: "Not shown",
  approval_denied: "Not approved",
};

export type SessionStatusKey =
  "live" | "waiting" | "declined" | "timed_out" | "ended";

/**
 * Where a session stands, as the list's Status chip says it. A request the
 * person refused, or one nobody answered, is closed by the server in the
 * "denied" / "timed_out" state (with ended_at set), so those read
 * "Declined" / "Timed out" rather than "Ended"; any other closed session
 * is "Ended". Anything not yet closed is waiting on a step.
 */
export function sessionStatus(s: RemoteSession): {
  key: SessionStatusKey;
  label: string;
  tone: "danger" | "warning" | "neutral" | "info";
} {
  if (s.state === "active")
    return { key: "live", label: "Live", tone: "danger" };
  if (s.state === "denied")
    return { key: "declined", label: "Declined", tone: "warning" };
  if (s.state === "timed_out")
    return { key: "timed_out", label: "Timed out", tone: "warning" };
  if (s.state === "ended" || s.ended_at)
    return { key: "ended", label: "Ended", tone: "neutral" };
  return { key: "waiting", label: "Waiting", tone: "info" };
}

export function consentTone(
  c: RemoteConsent,
): "good" | "warning" | "serious" | "neutral" | "info" {
  switch (c) {
    case "accepted":
      return "good";
    case "unattended":
      return "info";
    case "denied":
    case "approval_denied":
      return "serious";
    case "pending":
      return "warning";
    default:
      return "neutral";
  }
}

/** Whole seconds left until `deadline`, never below zero. */
export function secondsLeft(
  deadline: string | undefined,
  now = Date.now(),
): number {
  if (!deadline) return 0;
  return Math.max(0, Math.ceil((Date.parse(deadline) - now) / 1000));
}

/** "12 min 5 s" for a finished session; "" when it never started. */
export function sessionLength(s: RemoteSession): string {
  if (!s.started_at || !s.ended_at) return "";
  const secs = Math.max(
    0,
    Math.round((Date.parse(s.ended_at) - Date.parse(s.started_at)) / 1000),
  );
  return lengthWords(secs);
}

/** "1 h 5 min", "9 min", "40 s": minutes once there is a whole one, as
 *  the mock writes a session's length. */
export function lengthWords(secs: number): string {
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const r = secs % 60;
  if (h) return `${h} h ${m} min`;
  if (m) return `${m} min`;
  return `${r} s`;
}

/** How long a live session has been running ("12 min"), from its start. */
export function liveLength(s: RemoteSession, now: number = Date.now()): string {
  if (!s.started_at) return "";
  return lengthWords(
    Math.max(0, Math.round((now - Date.parse(s.started_at)) / 1000)),
  );
}

/** "Today 10:41", "Yesterday 18:02", "25 Nov 09:12": when a session was
 *  asked for, in 24-hour form. */
export function whenWords(iso: string, now: Date = new Date()): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const time = d.toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
  });
  const day = (x: Date) =>
    new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const diff = Math.round((day(now) - day(d)) / 86_400_000);
  if (diff === 0) return `Today ${time}`;
  if (diff === 1) return `Yesterday ${time}`;
  return `${d.toLocaleDateString("en-GB", { day: "numeric", month: "short" })} ${time}`;
}

/* --- The screen channel ------------------------------------------------- */

/** Bytes before a chunk's payload: frame (u32), index (u16), count (u16). */
export const FRAME_HEADER = 8;

/**
 * Puts JPEG frames back together from the screen channel's chunks
 * (internal/remotehelper/peer.go SendFrame). A frame whose chunks are
 * overtaken by a newer frame's is dropped: only the latest picture matters.
 */
export class FrameAssembler {
  private seq = -1;
  private parts: (Uint8Array | undefined)[] = [];
  private got = 0;

  /** Feeds one message; returns a complete frame when this one finished it. */
  push(data: ArrayBuffer): Uint8Array | undefined {
    if (data.byteLength < FRAME_HEADER) return undefined;
    const view = new DataView(data);
    const seq = view.getUint32(0);
    const index = view.getUint16(4);
    const count = view.getUint16(6);
    if (count === 0 || index >= count) return undefined;
    if (seq !== this.seq) {
      if (this.seq !== -1 && seq < this.seq) return undefined;
      this.seq = seq;
      this.parts = new Array(count);
      this.got = 0;
    }
    if (!this.parts[index]) {
      this.parts[index] = new Uint8Array(data, FRAME_HEADER);
      this.got++;
    }
    if (this.got !== count) return undefined;
    const total = this.parts.reduce((n, p) => n + (p?.byteLength ?? 0), 0);
    const out = new Uint8Array(total);
    let at = 0;
    for (const p of this.parts) {
      out.set(p!, at);
      at += p!.byteLength;
    }
    this.parts = [];
    this.got = 0;
    return out;
  }
}

/* --- Input -------------------------------------------------------------- */

/** One control-channel message (internal/remotehelper/peer.go CtlMessage). */
export interface CtlMessage {
  t: string;
  token?: string;
  x?: number;
  y?: number;
  b?: number;
  dy?: number;
  code?: string;
  key?: string;
  w?: number;
  h?: number;
  sw?: number;
  sh?: number;
  granted?: boolean;
  reason?: string;
  /** paste: the text to type (gaps-p8). */
  text?: string;
  /** done (paste): characters typed. */
  chars?: number;
  /** welcome: the actions the device can perform. */
  features?: string[];
}

/** A pointer position over the picture, as 0..1 across it. */
export function normalisedPoint(
  clientX: number,
  clientY: number,
  rect: { left: number; top: number; width: number; height: number },
): { x: number; y: number } {
  const clamp = (v: number) => Math.min(1, Math.max(0, v));
  return {
    x: rect.width ? clamp((clientX - rect.left) / rect.width) : 0,
    y: rect.height ? clamp((clientY - rect.top) / rect.height) : 0,
  };
}

/** Keys the viewer keeps to itself: the browser's own reload and close. */
export function keyStaysLocal(e: {
  code: string;
  ctrlKey: boolean;
  metaKey: boolean;
}): boolean {
  if ((e.ctrlKey || e.metaKey) && (e.code === "KeyW" || e.code === "KeyR"))
    return true;
  return false;
}

/** The ended reason in the history's words. */
export function endedBy(s: RemoteSession): string {
  switch (s.ended_by) {
    case "user":
      return "the person";
    case "technician":
      return "the technician";
    case "device":
      return "the device";
    case "system":
      return "DSS ONE";
    default:
      return "";
  }
}

/* --- Two switches, one answer ------------------------------------------ */

/**
 * Remote connect works only when both switches on Security controls are on:
 * the Remote connect capability (Risky capabilities) and this feature's own
 * "Allow remote connect". With the card on and the capability off, a
 * session never starts, and the console says so instead of letting it fail.
 */
export type RemoteConnectState = "off" | "on" | "capability_off";

/** `capabilityOn` undefined means it could not be read: the card decides. */
export function remoteConnectState(
  cardOn: boolean,
  capabilityOn: boolean | undefined,
): RemoteConnectState {
  if (!cardOn) return "off";
  if (capabilityOn === false) return "capability_off";
  return "on";
}

export const REMOTE_STATE_LABEL: Record<RemoteConnectState, string> = {
  off: "Off",
  on: "On",
  capability_off: "Card on, capability off: sessions will not start",
};

export const REMOTE_STATE_HINT: Record<RemoteConnectState, string> = {
  off: "Nobody can start a remote session in this workspace.",
  on: "Both the Remote connect capability and this card are on, so a technician with the permission can ask to connect.",
  capability_off:
    "This card is on but the Remote connect capability above is off, so the server refuses every new session.",
};

/** The server's answer when the capability is switched off (409). */
export function isCapabilityOff(err: unknown): boolean {
  return (
    err instanceof ApiError &&
    err.status === 409 &&
    err.code === "capability_off"
  );
}
