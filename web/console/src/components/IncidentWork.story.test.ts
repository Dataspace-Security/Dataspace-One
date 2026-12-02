import { describe, expect, it } from "vitest";
import type { EventRow, IncidentNote } from "../lib/api";
import { storyItems } from "./IncidentWork";
import { eventHeadline } from "../lib/format";

const at = (min: number) => new Date(2026, 10, 23, 10, min).toISOString();
const ev = (id: string, min: number, path = "C:\\x\\a.xlsx"): EventRow =>
  ({
    id,
    event_id: id,
    device_id: "d1",
    channel: "cloud_sync",
    operation: "modify",
    object_path: path,
    occurred_at: at(min),
    received_at: at(min),
    matches: {},
    verdict: "block",
    enforced: false,
    risk_score: 73,
  }) as EventRow;

const incident = {
  first_seen: at(1),
  sla_due_at: at(50),
  status: "new" as const,
};
const note: IncidentNote = {
  id: "n1",
  incident_id: "i",
  author_email: "anita.m@acme.in",
  body: "Checking",
  created_at: at(30),
};
const now = new Date(2026, 10, 24).getTime();

describe("the incident's Story", () => {
  it("folds repeats into one ×N item and adds opened, note and SLA marks", () => {
    const events = [
      ev("e4", 9),
      ev("e3", 6),
      ev("e2", 4),
      ev("e1", 2),
      ev("x", 3, "C:\\x\\b.docx"),
    ];
    const items = storyItems(incident, events, [note], "story", now);
    expect(items.map((i) => i.kind)).toEqual([
      "sla",
      "note",
      "events",
      "events",
      "opened",
    ]);
    const run = items.find(
      (i) => i.kind === "events" && i.group.events.length > 1,
    );
    expect(run && run.kind === "events" && run.group.events.length).toBe(4);
  });

  it("lists every event and nothing else in Raw", () => {
    const events = [ev("e2", 4), ev("e1", 2)];
    const items = storyItems(incident, events, [note], "raw", now);
    expect(items.map((i) => i.kind)).toEqual(["events", "events"]);
  });

  it("draws no SLA mark for a case closed before its deadline", () => {
    const items = storyItems(
      { ...incident, status: "resolved", resolved_at: at(20) },
      [],
      [],
      "story",
      now,
    );
    expect(items.map((i) => i.kind)).toEqual(["opened"]);
  });
});

describe("eventHeadline", () => {
  it("says what happened in words, never the raw token", () => {
    expect(eventHeadline({ operation: "file_copy", channel: "usb" })).toBe(
      "Copied to a USB drive",
    );
    expect(
      eventHeadline({ operation: "upload", channel: "browser_upload" }),
    ).toBe("Uploaded in the browser");
    expect(eventHeadline({ operation: "prompt", channel: "ai_prompt" })).toBe(
      "Entered in an AI prompt",
    );
    expect(eventHeadline({ operation: "new_thing", channel: "x" })).toBe(
      "New thing",
    );
  });
});
