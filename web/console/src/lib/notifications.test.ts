import { describe, expect, it } from "vitest";
import {
  announceUnreadChanged,
  canToggleChannel,
  describeEvents,
  describeQuietHours,
  markedReadMessage,
  minutesToTime,
  onUnreadChanged,
  quietWindow,
  routeStatus,
  timeToMinutes,
  timingLabel,
  unreadLabel,
} from "./notifications";

describe("timing labels", () => {
  it("names the three timings and passes anything else through", () => {
    expect(timingLabel("instant")).toBe("Instantly");
    expect(timingLabel("hourly")).toBe("Hourly digest");
    expect(timingLabel("daily")).toBe("Daily digest");
    expect(timingLabel("weekly")).toBe("weekly");
  });
});

describe("time conversion", () => {
  it("round-trips minutes and HH:MM", () => {
    expect(minutesToTime(1320)).toBe("22:00");
    expect(minutesToTime(450)).toBe("07:30");
    expect(minutesToTime(0)).toBe("00:00");
    expect(timeToMinutes("22:00")).toBe(1320);
    expect(timeToMinutes("7:30")).toBe(450);
  });
  it("refuses nonsense", () => {
    expect(timeToMinutes("25:00")).toBeUndefined();
    expect(timeToMinutes("12:60")).toBeUndefined();
    expect(timeToMinutes("noon")).toBeUndefined();
  });
  it("clamps out-of-range minutes", () => {
    expect(minutesToTime(-5)).toBe("00:00");
    expect(minutesToTime(5000)).toBe("23:59");
  });
});

describe("quiet window", () => {
  const from = 22 * 60;
  const to = 7 * 60 + 30;

  it("handles an overnight window across midnight", () => {
    expect(quietWindow(from, to, 23 * 60)).toEqual({
      inside: true,
      endsInMinutes: 60 + 450,
    });
    expect(quietWindow(from, to, 3 * 60)).toEqual({
      inside: true,
      endsInMinutes: 270,
    });
    expect(quietWindow(from, to, 12 * 60).inside).toBe(false);
    expect(quietWindow(from, to, from).inside).toBe(true);
    expect(quietWindow(from, to, to).inside).toBe(false);
  });

  it("handles a same-day window", () => {
    expect(quietWindow(13 * 60, 14 * 60, 13 * 60 + 30)).toEqual({
      inside: true,
      endsInMinutes: 30,
    });
    expect(quietWindow(13 * 60, 14 * 60, 15 * 60).inside).toBe(false);
  });

  it("treats start equal to end as empty", () => {
    expect(quietWindow(600, 600, 600)).toEqual({
      inside: false,
      endsInMinutes: 0,
    });
  });

  it("describes the window and flags overnight", () => {
    expect(describeQuietHours(from, to)).toBe("22:00 until 07:30 (overnight)");
    expect(describeQuietHours(13 * 60, 14 * 60)).toBe("13:00 until 14:00");
  });
});

describe("locked-row rule", () => {
  const available = { email: true, push: false, slack_dm: false };

  it("refuses to turn off the last channel of a locked row", () => {
    const row = { locked: true, email: true, push: false, slack_dm: false };
    expect(canToggleChannel(row, "email", available)).toEqual({
      ok: false,
      reason: "Assigned incidents need at least one channel.",
    });
  });

  it("lets a locked row drop a channel when another stays on", () => {
    const row = { locked: true, email: true, push: true, slack_dm: false };
    expect(
      canToggleChannel(row, "email", { ...available, push: true }).ok,
    ).toBe(true);
  });

  it("lets an unlocked row turn everything off", () => {
    const row = { locked: false, email: true, push: false, slack_dm: false };
    expect(canToggleChannel(row, "email", available).ok).toBe(true);
  });

  it("refuses a channel the deployment does not offer", () => {
    const row = { locked: false, email: true, push: false, slack_dm: false };
    expect(canToggleChannel(row, "push", available)).toEqual({
      ok: false,
      reason: "Not available yet",
    });
    expect(canToggleChannel(row, "slack_dm", available).ok).toBe(false);
  });
});

describe("routes", () => {
  it("reads health with paused beating failing", () => {
    expect(routeStatus({ enabled: true, failing: false })).toEqual({
      label: "Healthy",
      tone: "good",
    });
    expect(routeStatus({ enabled: true, failing: true })).toEqual({
      label: "Failing",
      tone: "critical",
    });
    expect(routeStatus({ enabled: false, failing: true })).toEqual({
      label: "Paused",
      tone: "neutral",
    });
  });

  it("describes events by their catalogue labels", () => {
    const labels = { "incident.critical": "Critical incident opened" };
    expect(
      describeEvents(["incident.critical", "rollout.halted"], labels),
    ).toBe("Critical incident opened, rollout.halted");
    expect(describeEvents([], labels)).toBe("No events");
  });
});

describe("the feed", () => {
  it("counts unread beside the title", () => {
    expect(unreadLabel(0)).toBe("All read");
    expect(unreadLabel(1)).toBe("1 unread");
    expect(unreadLabel(12)).toBe("12 unread");
  });

  it("reports what mark-all-read did", () => {
    expect(markedReadMessage(0)).toBe("Nothing was unread.");
    expect(markedReadMessage(1)).toBe("Marked 1 notification read.");
    expect(markedReadMessage(7)).toBe("Marked 7 notifications read.");
  });
});

// Regression: "Mark all read" cleared the Notifications page while the bell
// in the top bar kept its old count until its next once-a-minute poll.
describe("the unread count changing", () => {
  it("reaches a listener, and stops reaching it once unsubscribed", () => {
    let heard = 0;
    const stop = onUnreadChanged(() => {
      heard += 1;
    });
    announceUnreadChanged();
    announceUnreadChanged();
    expect(heard).toBe(2);
    stop();
    announceUnreadChanged();
    expect(heard).toBe(2);
  });
});
