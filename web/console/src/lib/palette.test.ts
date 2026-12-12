import { describe, expect, it } from "vitest";
import type { SearchResults } from "./api";
import {
  GROUP_ORDER,
  MAX_QUERY,
  SCOPES,
  actionItems,
  buildGroups,
  flatten,
  isPaletteShortcut,
  matchScore,
  moveIndex,
  nextScope,
  normaliseQuery,
  pageItems,
  pagesFor,
  resultGroups,
  shortcutHint,
  withoutRecordLink,
} from "./palette";

const empty: SearchResults = {
  query: "",
  exact: false,
  devices: [],
  users: [],
  incidents: [],
  policies: [],
  datasets: [],
};

const sample: SearchResults = {
  ...empty,
  query: "priya",
  devices: [
    {
      id: "d1",
      hostname: "IN-LT-0417",
      user: "priya.n@acme.in",
      status: "monitor",
    },
    { id: "d2", hostname: "IN-DT-0210", user: "", status: "retired" },
  ],
  users: [
    {
      id: "u1",
      email: "priya.n@acme.in",
      display_name: "Priya N",
      role: "analyst",
    },
  ],
  incidents: [
    {
      id: "4f2a91c7-0000-4000-8000-000000000000",
      summary: "Critical · web_upload",
      risk_score: 84,
      status: "new",
      user: "priya.n@acme.in",
    },
  ],
  policies: [
    {
      id: "p1",
      name: "PII exfil via web upload",
      severity: "high",
      enabled: true,
    },
  ],
  datasets: [{ id: "s1", name: "customers-in", records: 1 }],
};

describe("normaliseQuery", () => {
  it("trims, folds whitespace and caps the length", () => {
    expect(normaliseQuery("  priya   n ")).toBe("priya n");
    expect(normaliseQuery("x".repeat(MAX_QUERY + 50))).toHaveLength(MAX_QUERY);
    expect(normaliseQuery("Priya")).toBe("Priya");
  });
});

describe("matchScore", () => {
  it("ranks exact over prefix over word start over anywhere", () => {
    expect(matchScore("Devices", "devices")).toBe(3);
    expect(matchScore("Devices", "dev")).toBe(2);
    expect(matchScore("Audit log", "log")).toBe(2);
    expect(matchScore("Enrollment", "roll")).toBe(1);
    expect(matchScore("Rollout", "zzz")).toBe(0);
  });

  it("matches everything on an empty query", () => {
    expect(matchScore("Anything", "")).toBe(1);
    expect(matchScore("Anything", "   ")).toBe(1);
  });
});

describe("pages", () => {
  it("lists every page and tab the role is listed, in section order", () => {
    const owner = pagesFor("owner").map((p) => p.to);
    expect(owner.slice(0, 5)).toEqual([
      "/",
      "/activity",
      "/incidents",
      "/events",
      "/approval-inbox",
    ]);
    expect(owner).toContain("/settings/sign-in");
    expect(owner).toContain("/data-types/fingerprints");
    expect(owner).toContain("/settings");
    expect(new Set(owner).size).toBe(owner.length);
    for (const role of ["analyst", "auditor"]) {
      const to = pagesFor(role).map((p) => p.to);
      expect(to).not.toContain("/settings/sign-in");
      expect(to).not.toContain("/members");
      // Settings itself is everyone's: it holds integrations and approvals.
      expect(to).toContain("/settings");
    }
  });

  it("lists the two stand-alone pages for every role, after the section pages", () => {
    for (const role of ["owner", "admin", "analyst", "auditor"]) {
      const pages = pagesFor(role);
      const to = pages.map((p) => p.to);
      // Both are open to every console role (the Settings tiles and the
      // Topbar / workspace switcher reach them), so every role's palette
      // offers them.
      expect(to).toContain("/my-activity");
      expect(to).toContain("/workspaces");
      // They stay out of the section model: no section tab names them.
      const last = to.slice(-2);
      expect(last).toEqual(["/my-activity", "/workspaces"]);
      expect(new Set(to).size).toBe(to.length);
      // Their palette rows answer to their own names, as the browser tab
      // and the Settings tile do.
      expect(pageItems(role, "my activity")[0]?.to).toBe("/my-activity");
      expect(pageItems(role, "workspace")[0]?.to).toBe("/workspaces");
      expect(pageItems(role, "my activity")[0]?.title).toBe("My activity");
      expect(pageItems(role, "workspace")[0]?.title).toBe("Workspaces");
      // The transient flows stay URL-only: the palette never lists them.
      for (const t of ["/welcome", "/devices/add", "/signup", "/status"])
        expect(to).not.toContain(t);
    }
  });

  it("filters by label and ranks prefixes first", () => {
    const titles = pageItems("owner", "d").map((i) => i.title);
    expect(titles[0]).toBe("Data types");
    expect(titles).toContain("Devices");
    expect(titles).toContain("Data at rest");
    expect(titles).toContain("Your documents");
    // "Audit log" contains no "d" at a word start but does inside; it still
    // appears, after the prefix matches.
    expect(titles.indexOf("Audit log")).toBeGreaterThan(
      titles.indexOf("Data types"),
    );
    expect(pageItems("owner", "rollout")).toHaveLength(1);
    expect(pageItems("owner", "rollout")[0]!.to).toBe("/settings/rollout");
  });

  it("shows every page on an empty query", () => {
    expect(pageItems("admin", "")).toHaveLength(pagesFor("admin").length);
  });
});

describe("the notification pages in the palette", () => {
  it("lists the inbox and its preferences as two pages with distinct names", () => {
    for (const role of ["owner", "analyst", "auditor"]) {
      const pages = pagesFor(role);
      const inbox = pages.find((p) => p.to === "/notifications");
      const prefs = pages.find((p) => p.to === "/notifications/settings");
      expect(inbox?.label, role).toBe("Notifications");
      expect(prefs?.label, role).toBe("Notification settings");
      expect(prefs?.hint).toMatch(/Email, Slack, Teams and PagerDuty/);
    }
  });
});

describe("actionItems", () => {
  it("offers the three actions and names the theme state", () => {
    const all = actionItems("", "Dark");
    expect(all.map((a) => a.action)).toEqual(["goto", "theme", "signout"]);
    expect(all[1]!.sub).toBe("Dark");
    expect(actionItems("sign", "Dark").map((a) => a.action)).toEqual([
      "signout",
    ]);
    expect(actionItems("theme", "Dark").map((a) => a.action)).toEqual([
      "theme",
    ]);
    expect(actionItems("nothing", "Dark")).toEqual([]);
  });
});

describe("resultGroups", () => {
  it("turns server rows into rows with somewhere to go", () => {
    const groups = resultGroups(sample);
    expect(groups.map((g) => g.id)).toEqual([
      "devices",
      "users",
      "incidents",
      "policies",
      "datasets",
    ]);
    const device = groups[0]!.items[0]!;
    expect(device.title).toBe("IN-LT-0417");
    expect(device.sub).toBe("priya.n@acme.in");
    expect(device.badge).toEqual({ label: "Monitor", tone: "warning" });
    expect(device.to).toBe("/devices?q=IN-LT-0417");
    expect(groups[0]!.items[1]!.sub).toBe("No one seen on it yet");
    expect(groups[0]!.items[1]!.badge?.tone).toBe("neutral");

    const incident = groups[2]!.items[0]!;
    expect(incident.title).toBe("4f2a91c7 · priya.n@acme.in");
    expect(incident.sub).toBe("Critical · web_upload · New");
    expect(incident.badge).toEqual({ label: "Critical 84", tone: "critical" });
    expect(incident.to).toBe(
      "/incidents?id=4f2a91c7-0000-4000-8000-000000000000",
    );

    expect(groups[1]!.items[0]!.sub).toBe("Priya N · analyst");
    expect(groups[3]!.items[0]!.badge).toEqual({
      label: "Enabled",
      tone: "good",
    });
    expect(groups[4]!.items[0]!.sub).toBe("1 record");
  });

  it("drops empty groups", () => {
    expect(resultGroups(empty)).toEqual([]);
  });
});

describe("buildGroups", () => {
  const base = { role: "owner", themeLabel: "Dark", scope: "all" as const };

  it("keeps pages first and actions last around server results", () => {
    const groups = buildGroups({ ...base, query: "s", results: sample });
    const ids = groups.map((g) => g.id);
    expect(ids[0]).toBe("pages");
    expect(ids[ids.length - 1]).toBe("actions");
    expect(ids).toEqual(
      [...ids].sort((a, b) => GROUP_ORDER.indexOf(a) - GROUP_ORDER.indexOf(b)),
    );
  });

  it("narrows to the scope", () => {
    const only = buildGroups({
      ...base,
      query: "p",
      results: sample,
      scope: "devices",
    });
    expect(only.map((g) => g.id)).toEqual(["devices"]);
    expect(
      buildGroups({ ...base, query: "zzz", results: empty, scope: "pages" }),
    ).toEqual([]);
  });

  it("shows an exact hit alone", () => {
    const exact = {
      ...sample,
      exact: true,
      users: [],
      incidents: [],
      policies: [],
      datasets: [],
    };
    const groups = buildGroups({
      ...base,
      query: "IN-LT-0417",
      results: exact,
    });
    expect(groups.map((g) => g.id)).toEqual(["devices"]);
  });

  it("lists pages and actions before the server has answered", () => {
    const groups = buildGroups({ ...base, query: "", results: null });
    expect(groups.map((g) => g.id)).toEqual(["pages", "actions"]);
    expect(flatten(groups).length).toBe(pagesFor("owner").length + 3);
  });
});

describe("keyboard", () => {
  it("moves and wraps", () => {
    expect(moveIndex(0, 1, 3)).toBe(1);
    expect(moveIndex(2, 1, 3)).toBe(0);
    expect(moveIndex(0, -1, 3)).toBe(2);
    expect(moveIndex(-1, 1, 3)).toBe(0);
    expect(moveIndex(-1, -1, 3)).toBe(2);
    expect(moveIndex(5, 1, 3)).toBe(0);
    expect(moveIndex(0, 1, 0)).toBe(-1);
  });

  it("cycles scopes with Tab and back with Shift+Tab", () => {
    expect(nextScope("all", 1)).toBe("pages");
    expect(nextScope("actions", 1)).toBe("all");
    expect(nextScope("all", -1)).toBe("actions");
    expect(nextScope("datasets", 1)).toBe(SCOPES[1]!.id);
  });

  it("recognises the chord on either platform and ignores AltGr", () => {
    const k = { key: "k", metaKey: false, ctrlKey: false, altKey: false };
    expect(isPaletteShortcut({ ...k, metaKey: true })).toBe(true);
    expect(isPaletteShortcut({ ...k, ctrlKey: true })).toBe(true);
    expect(isPaletteShortcut({ ...k, key: "K", ctrlKey: true })).toBe(true);
    expect(isPaletteShortcut(k)).toBe(false);
    expect(isPaletteShortcut({ ...k, ctrlKey: true, altKey: true })).toBe(
      false,
    );
    expect(isPaletteShortcut({ ...k, key: "j", metaKey: true })).toBe(false);
  });

  it("shows the chord the platform uses", () => {
    expect(shortcutHint("MacIntel")).toBe("⌘K");
    expect(shortcutHint("iPhone")).toBe("⌘K");
    expect(shortcutHint("Win32")).toBe("Ctrl K");
    expect(shortcutHint("Linux x86_64")).toBe("Ctrl K");
  });
});

// Regression: closing an incident opened from a palette result left
// /incidents?id=... in the address bar.
describe("withoutRecordLink", () => {
  it("drops the record link and keeps everything else", () => {
    expect(withoutRecordLink("?id=abc")).toBe("");
    expect(withoutRecordLink("?tab=open&id=abc&q=usb")).toBe("tab=open&q=usb");
    expect(withoutRecordLink("?tab=open")).toBe("tab=open");
    expect(withoutRecordLink("")).toBe("");
  });
});

describe("page names", () => {
  it("finds Incidents by what the sidebar calls it, and by Cases", () => {
    const hit = pageItems("owner", "incid");
    expect(hit[0]!.to).toBe("/incidents");
    expect(hit[0]!.title).toBe("Incidents");
    expect(pageItems("owner", "cases")[0]!.to).toBe("/incidents");
  });

  it("finds the renamed sidebar rows by their sidebar labels and their old names", () => {
    expect(pageItems("owner", "requests")[0]!.to).toBe("/approval-inbox");
    expect(pageItems("owner", "exception")[0]!.to).toBe("/approval-inbox");
    expect(pageItems("owner", "overview")[0]!.to).toBe("/");
    expect(pageItems("owner", "events")[0]!.to).toBe("/events");
  });
});
