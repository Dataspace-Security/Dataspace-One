import { describe, expect, it } from "vitest";
import {
  describeDuration,
  formatCountdown,
  idlePhase,
  idleSignOutMessage,
  isBackground,
  shouldHeartbeat,
} from "./idle";

const T = 1_000_000_000;
const min = 60_000;

describe("background requests", () => {
  it("are the ones sent a minute or more after the last interaction", () => {
    expect(isBackground(T + 59_999, T)).toBe(false);
    expect(isBackground(T + min, T)).toBe(true);
  });
});

describe("the heartbeat", () => {
  it("goes out only when someone interacted in the last minute", () => {
    expect(shouldHeartbeat(T + 30_000, T)).toBe(true);
    expect(shouldHeartbeat(T + min, T)).toBe(false);
    expect(shouldHeartbeat(T + 10 * min, T)).toBe(false);
  });
});

describe("the idle phase", () => {
  const timeout = 30 * 60; // seconds

  it("is always active with no timeout", () => {
    expect(idlePhase(T + 1e9, T, 0)).toEqual({ kind: "active" });
    expect(idlePhase(T + 1e9, T, undefined)).toEqual({ kind: "active" });
  });

  it("warns two minutes before the timeout, counting down", () => {
    expect(idlePhase(T + 27 * min, T, timeout)).toEqual({ kind: "active" });
    expect(idlePhase(T + 28 * min, T, timeout)).toEqual({
      kind: "warn",
      remainingMs: 2 * min,
    });
    expect(idlePhase(T + 29 * min + 30_000, T, timeout)).toEqual({
      kind: "warn",
      remainingMs: 30_000,
    });
  });

  it("expires at the timeout", () => {
    expect(idlePhase(T + 30 * min, T, timeout)).toEqual({ kind: "expired" });
    expect(idlePhase(T + 90 * min, T, timeout)).toEqual({ kind: "expired" });
  });

  it("reads a last interaction in the future (another tab's clock) as now", () => {
    expect(idlePhase(T, T + 5_000, timeout)).toEqual({ kind: "active" });
  });

  it("warns from the start when the timeout is shorter than the warning", () => {
    expect(idlePhase(T, T, 90).kind).toBe("warn");
  });
});

describe("the words", () => {
  it("counts down in minutes and seconds", () => {
    expect(formatCountdown(120_000)).toBe("2:00");
    expect(formatCountdown(65_001)).toBe("1:06");
    expect(formatCountdown(9_000)).toBe("0:09");
    expect(formatCountdown(-5)).toBe("0:00");
  });

  it("names the timeout as a person would", () => {
    expect(describeDuration(5 * 60)).toBe("5 minutes");
    expect(describeDuration(60)).toBe("1 minute");
    expect(describeDuration(60 * 60)).toBe("1 hour");
    expect(describeDuration(150 * 60)).toBe("2 hours 30 minutes");
    expect(idleSignOutMessage(30 * 60)).toBe(
      "You were signed out after 30 minutes of inactivity.",
    );
  });
});
