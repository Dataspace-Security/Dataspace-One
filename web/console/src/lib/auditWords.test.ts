import { describe, expect, it } from "vitest";
import type { AuditEntry } from "./api";
import { actionCategory, actionParts, actionSentence, lowerFirst } from "./auditWords";

const e = (action: string, over: Partial<AuditEntry> = {}): AuditEntry => ({
  seq: 1,
  occurred_at: "2026-11-28T10:00:00Z",
  action,
  row_hash: "h",
  ...over,
});

describe("actionSentence", () => {
  it("names the device of a remote session request in bold", () => {
    const parts = actionParts(e("remote.session.request", { detail: { hostname: "ACME-BLR-005" } }));
    expect(parts).toEqual(["Requested a remote session", " on ", { b: "ACME-BLR-005" }]);
  });
  it("says what a retention change changed, from the recorded from/to", () => {
    expect(
      actionSentence(
        e("retention.configure", {
          detail: { event_days: { from: 180, to: 400 }, evidence_days: { from: 90, to: 90 } },
        }),
      ),
    ).toBe("Changed retention: event 180 → 400 days");
    expect(actionSentence(e("retention.configure", { detail: { event_days: 400 } }))).toBe(
      "Changed the retention windows",
    );
  });
  it("names the capability switched", () => {
    expect(actionSentence(e("capability.enable", { target_id: "remote_connect" }))).toBe(
      "Turned on Remote connect",
    );
  });
  it("tells the consent outcomes apart", () => {
    expect(actionSentence(e("remote.session.consent", { detail: { outcome: "denied", local_user: "vikram.p" } }))).toBe(
      "vikram.p declined a remote session",
    );
  });
  it("falls back to the key's own words for an action it does not name", () => {
    expect(actionSentence(e("notification_route.delete"))).toBe("Deleted notification route");
    expect(actionSentence(e("deployment.auto_paused"))).toBe("Deployment · auto paused");
    expect(actionSentence(e("log"))).toBe("Log");
  });
  it("lowers the first word to follow a name, but not a bold name", () => {
    expect(lowerFirst(["Turned on ", { b: "X" }])).toEqual(["turned on ", { b: "X" }]);
    expect(lowerFirst([{ b: "asha" }, " accepted"])).toEqual([{ b: "asha" }, " accepted"]);
  });
  it("groups by the key's first part", () => {
    expect(actionCategory("remote.session.request")).toBe("remote");
  });
});
