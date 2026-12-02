import { describe, expect, it } from "vitest";
import {
  badPerson,
  erasureKeptSummary,
  LEGAL_HOLD_BANNER,
  LEGAL_HOLD_ERASURE,
  LEGAL_HOLD_ERASURE_KEPT,
  legalHoldBanner,
  legalHoldScopeSummary,
  parsePeople,
} from "./legalHold";

// The server (store.EraseSubjectDataBy) erases nothing while a legal hold is
// in force and erases as usual on a new request after release; the copy
// has to say exactly that, and nothing about a partial erasure.
describe("legal hold scope", () => {
  const base = { held_at: "2026-11-03T10:00:00Z", reason: "r" };
  it("summarises what a hold covers", () => {
    expect(legalHoldScopeSummary(base)).toBe("Whole workspace");
    expect(
      legalHoldScopeSummary({
        ...base,
        scope: "scoped",
        people: ["a@x.in", "b@x.in"],
        device_ids: ["d1"],
      }),
    ).toBe("2 people and 1 device");
    expect(legalHoldBanner(base)).toBe(LEGAL_HOLD_BANNER);
    expect(
      legalHoldBanner({ ...base, scope: "scoped", people: ["a@x.in"] }),
    ).toMatch(/^A legal hold is on for 1 person: /);
    // A device-scoped hold says what it keeps in device words.
    expect(
      legalHoldBanner({ ...base, scope: "scoped", device_ids: ["d1"] }),
    ).toBe(
      "A legal hold is on for 1 device: retention deletes nothing from that device until an owner releases it.",
    );
    expect(
      legalHoldBanner({
        ...base,
        scope: "scoped",
        people: ["a@x.in"],
        device_ids: ["d1", "d2"],
      }),
    ).toMatch(/nothing of theirs or from those devices/);
  });
  it("parses and checks typed addresses", () => {
    expect(parsePeople(" A@x.in, b@x.in\nA@x.in ; ")).toEqual([
      "a@x.in",
      "b@x.in",
    ]);
    expect(badPerson(["a@x.in", "nope"])).toBe("nope");
    expect(badPerson(["a@x.in"])).toBeUndefined();
  });
});

describe("legal hold erasure copy", () => {
  it("says erasure keeps everything during a hold and erases on a new request after release", () => {
    expect(LEGAL_HOLD_ERASURE).toBe(
      "Erasure requests for anyone a hold covers erase nothing: everything of the person's is kept and the request is recorded. Once the hold is released, request erasure again to erase it.",
    );
    expect(LEGAL_HOLD_ERASURE).not.toMatch(/linked to|other data/);
    expect(LEGAL_HOLD_ERASURE_KEPT).toMatch(
      /^Nothing was erased: a legal hold/,
    );
  });

  it("lists every non-zero kept category, and only those", () => {
    expect(
      erasureKeptSummary({
        reason: "legal_hold",
        hold_since: "2026-11-01T00:00:00Z",
        events: 2,
        incidents: 1,
        approval_requests: 1,
        exception_grants: 1,
        tamper_reports: 0,
        remote_sessions: 1,
      }),
    ).toBe(
      "Kept because of a legal hold: 2 events, 1 incident, 1 exception request, 1 exception grant, 1 remote session.",
    );
  });

  it("still names the legal hold when nothing was counted", () => {
    expect(
      erasureKeptSummary({
        reason: "legal_hold",
        hold_since: "2026-11-01T00:00:00Z",
      }),
    ).toBe("Kept because of a legal hold.");
  });
});
