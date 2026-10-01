import { describe, expect, it } from "vitest";
import type { ReleaseEntry } from "./api";
import {
  filterReleases,
  historySummary,
  isUnread,
  overallLabel,
  statusLabel,
  unreadCount,
  uptimeLabel,
  worstOf,
} from "./status";

describe("worstOf", () => {
  it("takes the worst component as the overall", () => {
    expect(worstOf(["ok", "ok", "ok"])).toBe("ok");
    expect(worstOf(["ok", "degraded", "ok"])).toBe("degraded");
    expect(worstOf(["degraded", "outage", "ok"])).toBe("outage");
  });

  it("is ok when there is nothing to report on", () => {
    expect(worstOf([])).toBe("ok");
  });
});

describe("labels", () => {
  it("names the region only when something is wrong", () => {
    expect(overallLabel("ok", "India · ap-south-1")).toBe(
      "All systems operational",
    );
    expect(overallLabel("degraded", "India · ap-south-1")).toBe(
      "Degraded performance in India · ap-south-1",
    );
    expect(overallLabel("outage", "")).toBe("Partial outage");
  });

  it("says partial outage, since agents keep enforcing", () => {
    expect(statusLabel("outage")).toBe("Partial outage");
  });

  it("never invents an uptime before the first sample", () => {
    expect(uptimeLabel(null)).toBe("—");
    expect(uptimeLabel(99.9666)).toBe("99.97%");
  });

  it("summarises the strip for a screen reader", () => {
    const history = Array<"ok" | "degraded" | "outage" | "none">(90).fill("ok");
    history[12] = "degraded";
    history[40] = "outage";
    history[89] = "none";
    expect(historySummary(history)).toBe(
      "Last 90 days: 87 operational, 1 degraded, 1 with an outage, 1 with no data",
    );
  });
});

const releases: ReleaseEntry[] = [
  {
    version: "2026.10.1",
    date: "2026-10-01",
    kind: "feature",
    title: "A",
    body: "",
  },
  {
    version: "2026.10.1",
    date: "2026-10-01",
    kind: "security",
    title: "B",
    body: "",
  },
  {
    version: "2026.9.30",
    date: "2026-09-30",
    kind: "fix",
    title: "C",
    body: "",
  },
  {
    version: "2026.9.24",
    date: "2026-09-24",
    kind: "deprecation",
    title: "D",
    body: "",
  },
];

describe("filterReleases", () => {
  it("shows everything for All and one kind otherwise", () => {
    expect(filterReleases(releases, "all")).toHaveLength(4);
    expect(filterReleases(releases, "feature").map((r) => r.title)).toEqual([
      "A",
    ]);
    expect(filterReleases(releases, "deprecation").map((r) => r.title)).toEqual(
      ["D"],
    );
  });
});

describe("unread", () => {
  it("treats everything as unread before anything was marked", () => {
    expect(unreadCount(releases, "")).toBe(4);
  });

  it("treats the marked version and everything older as read", () => {
    expect(isUnread(releases, "2026.10.1", "2026.9.30")).toBe(true);
    expect(isUnread(releases, "2026.9.30", "2026.9.30")).toBe(false);
    expect(isUnread(releases, "2026.9.24", "2026.9.30")).toBe(false);
    expect(unreadCount(releases, "2026.9.30")).toBe(2);
    expect(unreadCount(releases, "2026.10.1")).toBe(0);
  });

  it("does not hide anything when the marked version left the list", () => {
    expect(unreadCount(releases, "2025.1.1")).toBe(4);
  });
});
