import { describe, expect, it } from "vitest";
import {
  erasureKeptSummary,
  LEGAL_HOLD_ERASURE,
  LEGAL_HOLD_ERASURE_KEPT,
} from "./legalHold";

// The server (store.EraseSubjectDataBy) erases nothing while a legal hold is
// in force and erases as usual on a new request after release; the copy
// has to say exactly that, and nothing about a partial erasure.
describe("legal hold erasure copy", () => {
  it("says erasure keeps everything during a hold and erases on a new request after release", () => {
    expect(LEGAL_HOLD_ERASURE).toBe(
      "Erasure requests during a hold erase nothing: everything of the person's is kept and the request is recorded. Once the hold is released, request erasure again to erase it.",
    );
    expect(LEGAL_HOLD_ERASURE).not.toMatch(/linked to|other data/);
    expect(LEGAL_HOLD_ERASURE_KEPT).toMatch(/^Nothing was erased: a legal hold/);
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
      "Kept because of a legal hold: 2 event(s), 1 incident(s), 1 exception request(s), 1 exception grant(s), 1 remote session(s).",
    );
  });

  it("still names the legal hold when nothing was counted", () => {
    expect(
      erasureKeptSummary({ reason: "legal_hold", hold_since: "2026-11-01T00:00:00Z" }),
    ).toBe("Kept because of a legal hold.");
  });
});
