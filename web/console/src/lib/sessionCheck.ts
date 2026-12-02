import { ApiError } from "./api";

/**
 * What the start-up session check does with a failed GET /api/v1/session.
 *
 * Only the server saying "you are not signed in" (401) signs the person
 * out. A rate limit (429), a server error (5xx) or a network blip says
 * nothing about the session, so the check keeps the state it has and asks
 * again later: after the server's Retry-After when it sent one, otherwise
 * on an exponential backoff (1 s, 2 s, 4 s … capped at 30 s). Any other
 * refusal (400, 403, 404…) will not change on a retry, so it reads as
 * signed out, as before.
 */
export type SessionFailure =
  | { kind: "out" }
  | {
      kind: "retry";
      delayMs: number;
      reason: "rate-limited" | "server" | "network";
    };

/** The backoff cap, and the longest Retry-After the console will honour. */
export const SESSION_RETRY_MAX_MS = 30_000;
export const SESSION_RETRY_AFTER_MAX_MS = 5 * 60_000;

/** The backoff delay before retry number `attempt` (0-based). */
export function backoffMs(attempt: number): number {
  return Math.min(SESSION_RETRY_MAX_MS, 1000 * 2 ** Math.max(0, attempt));
}

export function classifySessionError(
  err: unknown,
  attempt: number,
): SessionFailure {
  if (!(err instanceof ApiError)) {
    // Not the API's own error: an abort or a programming fault. Keep the
    // state and ask again rather than signing anyone out over it.
    return { kind: "retry", delayMs: backoffMs(attempt), reason: "network" };
  }
  if (err.isUnauthenticated) return { kind: "out" };
  if (err.status === 0) {
    return { kind: "retry", delayMs: backoffMs(attempt), reason: "network" };
  }
  if (err.status === 429 || err.status === 408 || err.status >= 500) {
    const asked =
      err.retryAfterSeconds !== undefined
        ? Math.min(SESSION_RETRY_AFTER_MAX_MS, err.retryAfterSeconds * 1000)
        : undefined;
    return {
      kind: "retry",
      delayMs: asked ?? backoffMs(attempt),
      reason: err.status === 429 ? "rate-limited" : "server",
    };
  }
  return { kind: "out" };
}

/** The non-blocking notice shown while the check waits to ask again. */
export function reconnectingText(f: SessionFailure): string {
  if (f.kind !== "retry") return "";
  const s = Math.max(1, Math.round(f.delayMs / 1000));
  const why =
    f.reason === "rate-limited"
      ? "The server asked us to slow down."
      : f.reason === "server"
        ? "The server is not answering right now."
        : "Can't reach the server.";
  return `Reconnecting… ${why} Trying again in ${s} s.`;
}
