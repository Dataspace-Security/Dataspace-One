import { describe, expect, it } from "vitest";
import type { Posture } from "./api-p1";
import {
  deltaChip,
  destinationHref,
  destinationLabel,
  gradePill,
  hoursLabel,
  osName,
  postureCaption,
  quickWinClause,
  sparkPoints,
} from "./postureView";

const posture = (over: Partial<Posture> = {}): Posture => ({
  score: 72,
  max: 100,
  factors: [
    {
      key: "devices",
      label: "Devices protected",
      points: 16,
      max: 25,
      numerator: 9,
      denominator: 14,
      percent: 64,
      measured: true,
      detail: "",
      actionable: true,
    },
    {
      key: "policies",
      label: "Policies enforcing",
      points: 13,
      max: 25,
      numerator: 2,
      denominator: 4,
      percent: 50,
      measured: true,
      detail: "",
      actionable: true,
    },
    {
      key: "sla",
      label: "Incidents within SLA",
      points: 25,
      max: 25,
      numerator: 0,
      denominator: 0,
      percent: 100,
      measured: true,
      detail: "",
      actionable: true,
    },
    {
      key: "patches",
      label: "Patch compliance",
      points: 18,
      max: 25,
      numerator: 10,
      denominator: 14,
      percent: 71,
      measured: true,
      detail: "",
      actionable: true,
    },
  ],
  quick_wins: [
    { key: "policies", label: "Policies enforcing", gain: 12, action: "" },
    { key: "devices", label: "Devices protected", gain: 9, action: "" },
  ],
  band: "mostly protected",
  formula: "Out of 100: four equal parts of 25 points.",
  previous: 66,
  previous_on: "2026-11-21",
  change: 6,
  history: [],
  requests_pending_series: null,
  computed_at: "",
  ...over,
});

describe("posture copy", () => {
  it("names the week's change, and nothing when there is no change or no week-old score", () => {
    expect(gradePill(6)).toEqual({ text: "Up 6 points this week", up: true });
    expect(gradePill(-1)).toEqual({
      text: "Down 1 point this week",
      up: false,
    });
    expect(gradePill(0)).toBeUndefined();
    expect(gradePill(null)).toBeUndefined();
  });

  it("writes the sidebar line from the server's figures only", () => {
    expect(postureCaption(posture())).toBe("+6 this week · 2 quick wins");
    expect(postureCaption(posture({ change: null, quick_wins: [] }))).toBe(
      "no quick wins",
    );
    expect(postureCaption(posture({ change: -3 }))).toBe(
      "−3 this week · 2 quick wins",
    );
  });

  it("adds up the quick wins' gains for the lede, capped at the maximum", () => {
    expect(quickWinClause(posture())).toBe(
      "bringing policies enforcing and devices protected to full would lift your score to 93",
    );
    expect(quickWinClause(posture({ quick_wins: [] }))).toBeUndefined();
    expect(
      quickWinClause(
        posture({
          quick_wins: [
            { key: "sla", label: "Incidents within SLA", gain: 5, action: "" },
          ],
        }),
      ),
    ).toBe("bringing incidents within SLA to full would lift your score to 77");
    expect(quickWinClause(posture({ score: 95 }))).toContain("to 100");
  });
});

describe("KPI deltas", () => {
  it("reads more events as worse, with the sign always shown", () => {
    expect(deltaChip(112, 100, { kind: "percent", upIsBad: true })).toEqual({
      text: "+12%",
      tone: "danger",
    });
    expect(deltaChip(90, 100, { kind: "percent", upIsBad: true })).toEqual({
      text: "−10%",
      tone: "ok",
    });
    expect(deltaChip(5, 0, { kind: "percent", upIsBad: true })).toBeUndefined();
    expect(
      deltaChip(5, undefined, { kind: "percent", upIsBad: true }),
    ).toBeUndefined();
  });
  it("reads a longer time to resolve as worse", () => {
    expect(deltaChip(18, 24, { kind: "hours", upIsBad: true })).toEqual({
      text: "−6 h",
      tone: "ok",
    });
    expect(deltaChip(30, 24, { kind: "hours", upIsBad: true })).toEqual({
      text: "+6 h",
      tone: "danger",
    });
    expect(
      deltaChip(18, null, { kind: "hours", upIsBad: true }),
    ).toBeUndefined();
  });
  it("draws a sparkline only from two or more known points", () => {
    expect(sparkPoints([null, 3, null, 4])).toEqual([3, 4]);
    expect(sparkPoints([null, null, 4])).toBeUndefined();
    expect(sparkPoints(null)).toBeUndefined();
  });
  it("words hours", () => {
    expect(hoursLabel(18.4)).toEqual({ value: "18", unit: " h" });
    expect(hoursLabel(2.46)).toEqual({ value: "2.5", unit: " h" });
    expect(hoursLabel(96)).toEqual({ value: "4", unit: " d" });
  });
});

describe("where data tried to go", () => {
  const d = (channel: string, kind: string, detail: string) => ({
    channel,
    kind,
    detail,
    label: detail || kind,
    count: 1,
  });
  it("labels rows in the mockup's words", () => {
    expect(destinationLabel(d("usb", "removable", "SanDisk Ultra 64GB"))).toBe(
      "USB · SanDisk Ultra 64GB",
    );
    expect(destinationLabel(d("cloud_sync", "personal", "Dropbox"))).toBe(
      "Dropbox · personal",
    );
    expect(destinationLabel(d("email", "external", "gmail.com"))).toBe(
      "gmail.com recipients",
    );
    expect(
      destinationLabel(d("ai_prompt", "external", "chat.openai.com")),
    ).toBe("chat.openai.com");
    expect(destinationLabel(d("file", "internal", ""))).toBe(
      "Internal destination",
    );
  });
  it("opens the matching events", () => {
    expect(destinationHref(d("usb", "removable", "SanDisk"), "7d")).toBe(
      "/events?range=7d&channel=usb&to=SanDisk",
    );
    expect(destinationHref(d("file", "internal", ""), "24h")).toBe(
      "/events?range=24h&channel=file&destination=internal",
    );
  });
  it("names operating systems", () => {
    expect(osName("darwin")).toBe("macOS");
    expect(osName("windows")).toBe("Windows");
    expect(osName("linux")).toBe("Linux");
  });
});
