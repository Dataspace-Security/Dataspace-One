import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, retryAfterSeconds } from "./api";
import {
  backoffMs,
  classifySessionError,
  reconnectingText,
  SESSION_RETRY_AFTER_MAX_MS,
  SESSION_RETRY_MAX_MS,
} from "./sessionCheck";

afterEach(() => vi.unstubAllGlobals());

describe("the start-up session check", () => {
  it("signs out only on a 401", () => {
    expect(classifySessionError(new ApiError(401, "no session"), 0)).toEqual({
      kind: "out",
    });
  });

  it("keeps the session through a rate limit and honours Retry-After", () => {
    const f = classifySessionError(
      new ApiError(429, "too many attempts", undefined, undefined, 12),
      0,
    );
    expect(f).toEqual({
      kind: "retry",
      delayMs: 12_000,
      reason: "rate-limited",
    });
    expect(reconnectingText(f)).toBe(
      "Reconnecting… The server asked us to slow down. Trying again in 12 s.",
    );
  });

  it("caps a very long Retry-After", () => {
    const f = classifySessionError(
      new ApiError(429, "slow down", undefined, undefined, 3600),
      0,
    );
    expect(f.kind === "retry" && f.delayMs).toBe(SESSION_RETRY_AFTER_MAX_MS);
  });

  it("keeps the session through a server error or a network blip, backing off", () => {
    expect(classifySessionError(new ApiError(503, "down"), 0)).toEqual({
      kind: "retry",
      delayMs: 1000,
      reason: "server",
    });
    expect(classifySessionError(new ApiError(500, "boom"), 2)).toEqual({
      kind: "retry",
      delayMs: 4000,
      reason: "server",
    });
    expect(classifySessionError(new ApiError(0, "offline"), 1)).toEqual({
      kind: "retry",
      delayMs: 2000,
      reason: "network",
    });
    expect(backoffMs(20)).toBe(SESSION_RETRY_MAX_MS);
  });

  it("treats any other refusal as signed out, as before", () => {
    expect(classifySessionError(new ApiError(403, "forbidden"), 0).kind).toBe(
      "out",
    );
    expect(classifySessionError(new ApiError(400, "bad"), 0).kind).toBe("out");
  });
});

describe("Retry-After on an API error", () => {
  it("is read from the response header", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({ error: "too many attempts; try again later" }),
          {
            status: 429,
            headers: { "Retry-After": "300" },
          },
        ),
      ),
    );
    const err = (await api.session().catch((e) => e)) as ApiError;
    expect(err.status).toBe(429);
    expect(err.retryAfterSeconds).toBe(300);
    expect(err.isUnauthenticated).toBe(false);
  });

  it("accepts the HTTP-date form and ignores junk", () => {
    const now = Date.parse("2026-11-27T10:00:00Z");
    expect(retryAfterSeconds("Fri, 27 Nov 2026 10:00:30 GMT", now)).toBe(30);
    expect(retryAfterSeconds("soon", now)).toBeUndefined();
    expect(retryAfterSeconds(null, now)).toBeUndefined();
  });
});
