import { describe, expect, it } from "vitest";
import type { ApprovalRequest, EventRow } from "./api";
import {
  badgeFor,
  eventSentence,
  modeLabel,
  requestForEvent,
  requestTitle,
  todoFor,
} from "./myActivity";

const base: EventRow = {
  id: "1",
  event_id: "e",
  device_id: "d-1",
  occurred_at: "2026-11-26T14:38:00Z",
  received_at: "2026-11-26T14:38:01Z",
  channel: "email",
  operation: "send",
  object_path: "C:\\Users\\v\\q3-renewals.xlsx",
  destination_detail: "acme-partner.co.in",
  matches: { pan: { count: 12, confidence: 0.9 } },
  verdict: "justify",
  enforced: true,
  risk_score: 40,
};

const req: ApprovalRequest = {
  id: "r",
  device_id: "d-1",
  dedupe_key: "k",
  channel: "email",
  message: "Emailing q3-renewals.xlsx to acme-partner.co.in -- needs approval",
  requested_at: "2026-11-26T14:40:00Z",
  status: "approved",
  kind: "approval",
  decided_by_email: "anita.m@acme.in",
  note: "Partner is under NDA.",
};

describe("my activity copy", () => {
  it("says 'started' when the record does not show the operation went ahead", () => {
    expect(eventSentence({ ...base, justification_declined: true })).toBe(
      "You started emailing q3-renewals.xlsx to acme-partner.co.in",
    );
    expect(eventSentence({ ...base, approved: true })).toBe(
      "You emailed q3-renewals.xlsx to acme-partner.co.in",
    );
  });

  it("counts what was pasted into an AI assistant", () => {
    expect(
      eventSentence({
        ...base,
        channel: "ai_prompt",
        object_path: undefined,
        destination_detail: "chat.openai.com",
        matches: { pan: { count: 2, confidence: 0.9 } },
      }),
    ).toBe("You pasted text with 2 PAN numbers into chat.openai.com");
  });

  it("links an event to the person's own request about the same file", () => {
    expect(requestForEvent(base, [req])?.id).toBe("r");
    expect(
      requestForEvent({ ...base, device_id: "other" }, [req]),
    ).toBeUndefined();
    expect(
      requestForEvent(
        { ...base, object_path: "other.xlsx", destination_detail: "" },
        [req],
      ),
    ).toBeUndefined();
  });

  it("names only the decider of the person's own request", () => {
    expect(badgeFor(base, req)).toEqual({
      label: "Approved once",
      tone: "success",
    });
    expect(todoFor(base, req)?.text).toBe(
      'anita.m approved it once: "Partner is under NDA."',
    );
    expect(badgeFor(base, { ...req, status: "withdrawn" }).label).toBe(
      "You withdrew it",
    );
  });

  it("keeps the monitor-mode honesty", () => {
    const e = { ...base, verdict: "block", enforced: false };
    expect(badgeFor(e).label).toBe(
      "Blocked (monitor mode -- not actually stopped)",
    );
    expect(todoFor(e)).toBeUndefined();
  });

  it("titles a request by its subject, and labels modes as the Policies list", () => {
    expect(requestTitle(req)).toBe(
      "Emailing q3-renewals.xlsx to acme-partner.co.in",
    );
    expect(modeLabel("justify").label).toBe("Warn & ask a reason");
    expect(modeLabel("log").label).toBe("Logs only");
    // M2: never "Blocks" while every device only monitors.
    expect(modeLabel("block", "monitor").label).toBe(
      "Would block · recorded only",
    );
    expect(modeLabel("block", "monitor").hint).toMatch(/only monitor today/);
    expect(modeLabel("block", "mixed").label).toBe("Blocks where enforced");
    expect(modeLabel("block", "enforce").label).toBe("Blocks");
    expect(modeLabel("warn", "monitor").label).toBe("Warns");
  });
});
