import { describe, expect, it } from "vitest";
import type { BreakGlassGrant } from "./api";
import {
  DEFAULT_MINUTES,
  DURATION_CHOICES,
  MAX_MINUTES,
  MIN_REASON_LEN,
  expiryLine,
  grantState,
  isLive,
  mayRevoke,
  reasonProblem,
} from "./breakGlass";

function grant(over: Partial<BreakGlassGrant> = {}): BreakGlassGrant {
  return {
    id: "g-1",
    user_id: "u-1",
    user_email: "arjun@acme.in",
    reason: "on-call window, primary admin travelling",
    requested_at: "2026-10-01T09:00:00Z",
    expires_at: "2026-10-01T09:30:00Z",
    ...over,
  };
}

const NOW = new Date("2026-10-01T09:10:00Z");

describe("reasonProblem", () => {
  it("asks for a reason of at least the server's minimum", () => {
    expect(reasonProblem("")).toBeDefined();
    expect(reasonProblem("x".repeat(MIN_REASON_LEN - 1))).toMatch(
      /15 characters/,
    );
    expect(reasonProblem("x".repeat(MIN_REASON_LEN))).toBeUndefined();
  });
});

describe("DURATION_CHOICES", () => {
  it("never exceeds the server's 2-hour ceiling", () => {
    for (const c of DURATION_CHOICES)
      expect(c.minutes).toBeLessThanOrEqual(MAX_MINUTES);
    expect(DEFAULT_MINUTES).toBe(30);
  });
});

describe("isLive and grantState", () => {
  it("calls a grant within its window live, and an ended one by its ending", () => {
    const live = grant();
    expect(isLive(live, NOW)).toBe(true);
    expect(grantState(live, NOW)).toEqual({ live: true, label: "live" });

    const revoked = grant({
      revoked_at: "2026-10-01T09:15:00Z",
      end_reason: "revoked",
    });
    expect(isLive(revoked, NOW)).toBe(false);
    expect(grantState(revoked, NOW)).toEqual({ live: false, label: "revoked" });

    const expired = grant({
      expires_at: "2026-09-30T00:00:00Z",
      end_reason: "expired",
    });
    expect(grantState(expired, NOW)).toEqual({ live: false, label: "expired" });
  });
});

describe("expiryLine", () => {
  it("counts down a live grant", () => {
    expect(expiryLine(grant(), NOW)).toBe("expires in 20 min");
    expect(expiryLine(grant({ expires_at: "2026-10-01T09:10:30Z" }), NOW)).toBe(
      "expires in a minute",
    );
  });

  it("says when an ended grant ended", () => {
    expect(
      expiryLine(
        grant({
          revoked_at: "2026-10-01T09:10:00Z",
          end_reason: "revoked",
        }),
        NOW,
      ),
    ).toBe("revoked just now");
  });
});

describe("mayRevoke", () => {
  it("is the holder for their own live grant", () => {
    expect(mayRevoke(grant(), "u-1", false, NOW)).toBe(true);
    expect(mayRevoke(grant(), "u-2", false, NOW)).toBe(false);
  });

  it("is the owner for anyone's live grant", () => {
    expect(mayRevoke(grant(), "u-2", true, NOW)).toBe(true);
  });

  it("is no one for an ended grant", () => {
    const ended = grant({
      revoked_at: "2026-10-01T09:15:00Z",
      end_reason: "revoked",
    });
    expect(mayRevoke(ended, "u-1", true, NOW)).toBe(false);
  });
});
