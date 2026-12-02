import { describe, expect, it } from "vitest";
import type { Incident } from "./api";
import {
  RISK_MIN,
  assigneeMatches,
  incidentSentence,
  queueSort,
  riskFloor,
  slaCell,
  statusMatches,
  readQueueUrl,
  writeQueueUrl,
  upsertSavedView,
  viewToUrlState,
  moveCursor,
  matchesQueueSearch,
  queueCsv,
} from "./incidentQueue";
import { filterQueue } from "./inbox";

const NOW = new Date(2026, 10, 27, 12, 0, 0);
const NOW_MS = NOW.getTime();
const H = 3_600_000;

function incident(over: Partial<Incident>): Incident {
  return {
    id: "01HZX00000000000000000AA",
    status: "new",
    severity: "high",
    risk_score: 60,
    first_seen: NOW.toISOString(),
    last_seen: NOW.toISOString(),
    event_count: 1,
    ...over,
  };
}

describe("incidentSentence", () => {
  it("says the burst's shape from the incident's own fields", () => {
    expect(
      incidentSentence({
        channel: "usb",
        event_count: 4,
        policy_name: "Aadhaar to removable media",
      }),
    ).toBe('4 usb events matched under "Aadhaar to removable media"');
    expect(
      incidentSentence({
        channel: "usb",
        event_count: 1,
        policy_name: undefined,
      }),
    ).toBe("1 usb event matched under a deleted policy");
  });
});

describe("statusMatches", () => {
  it("'open' is every status but resolved, and 'all' is everything", () => {
    expect(statusMatches({ status: "investigating" }, "open")).toBe(true);
    expect(statusMatches({ status: "resolved" }, "open")).toBe(false);
    expect(statusMatches({ status: "resolved" }, "all")).toBe(true);
    expect(statusMatches({ status: "new" }, "new")).toBe(true);
    expect(statusMatches({ status: "new" }, "waiting")).toBe(false);
    expect(statusMatches({ status: "new" }, undefined)).toBe(true);
  });
});

describe("assigneeMatches", () => {
  const i = { assigned_to: "u-2" };
  it("me / none / by id", () => {
    expect(assigneeMatches(i, "me", "u-2")).toBe(true);
    expect(assigneeMatches(i, "me", "u-1")).toBe(false);
    expect(assigneeMatches(i, "none", "u-1")).toBe(false);
    expect(assigneeMatches({ assigned_to: undefined }, "none")).toBe(true);
    expect(assigneeMatches(i, "u-2")).toBe(true);
    expect(assigneeMatches(i, undefined)).toBe(true);
  });
});

describe("queueSort", () => {
  const rows = [
    incident({
      id: "a",
      risk_score: 70,
      sla_due_at: new Date(NOW_MS - 2 * H).toISOString(),
      first_seen: new Date(NOW_MS - 4 * H).toISOString(),
    }),
    incident({
      id: "b",
      risk_score: 90,
      first_seen: new Date(NOW_MS - 5 * H).toISOString(),
    }),
    incident({
      id: "c",
      risk_score: 40,
      sla_due_at: new Date(NOW_MS + 2 * H).toISOString(),
      first_seen: new Date(NOW_MS - 1 * H).toISOString(),
    }),
  ];
  it("default: overdue first, then risk, then oldest", () => {
    expect(queueSort(rows, "default", NOW_MS).map((i) => i.id)).toEqual([
      "a",
      "b",
      "c",
    ]);
  });
  it("by risk, sla and time", () => {
    expect(queueSort(rows, "risk", NOW_MS).map((i) => i.id)).toEqual([
      "b",
      "a",
      "c",
    ]);
    // Most overdue first, then soonest deadline, then none.
    expect(queueSort(rows, "sla", NOW_MS).map((i) => i.id)).toEqual([
      "a",
      "c",
      "b",
    ]);
    expect(queueSort(rows, "time", NOW_MS).map((i) => i.id)).toEqual([
      "c",
      "a",
      "b",
    ]);
  });
});

describe("slaCell", () => {
  const withSla = (over: Partial<Incident>): Incident =>
    incident({
      sla_due_at: new Date(NOW_MS + 6 * H).toISOString(),
      first_seen: new Date(NOW_MS - 18 * H).toISOString(),
      ...over,
    });
  it("overdue: red, full bar", () => {
    expect(
      slaCell(
        withSla({ sla_due_at: new Date(NOW_MS - 4 * H).toISOString() }),
        NOW_MS,
      ),
    ).toEqual({
      label: "Overdue 4 h",
      tone: "danger",
      fill: 100,
      overdue: true,
    });
  });
  it("under 24 h left: amber, the elapsed share of the window", () => {
    const c = slaCell(withSla({}), NOW_MS);
    expect(c.label).toBe("6 h left");
    expect(c.tone).toBe("warning");
    // 24 h window, 18 h elapsed → 75.
    expect(c.fill).toBe(75);
    expect(c.overdue).toBe(false);
  });
  it("a week left: green", () => {
    const c = slaCell(
      withSla({ sla_due_at: new Date(NOW_MS + 5 * 24 * H).toISOString() }),
      NOW_MS,
    );
    expect(c.label).toBe("5 d left");
    expect(c.tone).toBe("success");
  });
  it("no deadline: neutral, no bar", () => {
    expect(slaCell(incident({}), NOW_MS)).toEqual({
      label: "No SLA set",
      tone: "neutral",
      fill: null,
      overdue: false,
    });
  });
});

describe("risk floors", () => {
  it("the URL's risk set and its floors", () => {
    expect(RISK_MIN).toEqual({ low: 20, medium: 40, high: 60, critical: 80 });
    expect(riskFloor("high")).toBe(60);
    expect(riskFloor(undefined)).toBeUndefined();
    expect(riskFloor("bogus")).toBeUndefined();
  });
});

describe("the queue's filters in the URL", () => {
  it("opens on Open, as the mockup does, or on All when it arrives for overdue incidents", () => {
    expect(readQueueUrl(new URLSearchParams("")).status).toBe("open");
    const od = readQueueUrl(new URLSearchParams("overdue=1"));
    expect(od.status).toBe("all");
    expect(od.overdue).toBe(true);
    expect(readQueueUrl(new URLSearchParams("status=open")).status).toBe(
      "open",
    );
    expect(readQueueUrl(new URLSearchParams("status=bogus")).status).toBe(
      "open",
    );
    expect(readQueueUrl(new URLSearchParams("risk=medium")).risk).toBe(
      "medium",
    );
    expect(readQueueUrl(new URLSearchParams("risk=bogus")).risk).toBe("");
  });

  it("round-trips every filter and keeps the other parameters", () => {
    const start = new URLSearchParams("id=abc&view=queue");
    const s = {
      status: "open" as const,
      risk: "high" as const,
      assignee: "me",
      channel: "usb",
      overdue: true,
      tag: "vip",
      sort: "sla" as const,
    };
    const next = writeQueueUrl(start, s);
    expect(next.get("id")).toBe("abc");
    expect(readQueueUrl(next)).toEqual(s);
  });

  it("leaves the defaults out, so the plain queue stays /incidents", () => {
    const next = writeQueueUrl(
      new URLSearchParams(""),
      readQueueUrl(new URLSearchParams("")),
    );
    expect(next.toString()).toBe("");
    // New chosen while overdue is on has to be written, or a reload says All.
    const od = writeQueueUrl(new URLSearchParams(""), {
      ...readQueueUrl(new URLSearchParams("overdue=1")),
      status: "new",
    });
    expect(readQueueUrl(od).status).toBe("new");
  });
});

describe("saved views", () => {
  it("adds a view and replaces one of the same name", () => {
    const s = readQueueUrl(new URLSearchParams("status=open&channel=usb"));
    const one = upsertSavedView([], "USB  ", s, NOW);
    expect(one).toEqual([
      expect.objectContaining({ name: "USB", status: "open", channel: "usb" }),
    ]);
    const two = upsertSavedView(one, "usb", { ...s, channel: "cloud" }, NOW);
    expect(two).toHaveLength(1);
    expect(two[0]!.channel).toBe("cloud");
    expect(viewToUrlState(two[0]!)).toEqual({ ...s, channel: "cloud" });
  });

  it("keeps the person filter, and opening the view writes it back to the URL", () => {
    const s = readQueueUrl(new URLSearchParams("status=all&user=ravi.k"));
    const [view] = upsertSavedView([], "Ravi", s, NOW);
    expect(view!.user).toBe("ravi.k");
    expect(viewToUrlState(view!)).toEqual(s);
    const url = writeQueueUrl(
      new URLSearchParams("user=someone.else"),
      viewToUrlState(view!),
    );
    expect(url.get("user")).toBe("ravi.k");
    // A view saved without a person clears one that is set.
    const [plain] = upsertSavedView(
      [],
      "All",
      readQueueUrl(new URLSearchParams("status=all")),
      NOW,
    );
    expect(plain!.user).toBeUndefined();
    expect(
      writeQueueUrl(new URLSearchParams("user=x"), viewToUrlState(plain!)).get(
        "user",
      ),
    ).toBeNull();
  });
});

describe("the J / K cursor", () => {
  it("starts at the top and stays inside the list", () => {
    expect(moveCursor(-1, "j", 3)).toBe(0);
    expect(moveCursor(0, "j", 3)).toBe(1);
    expect(moveCursor(2, "j", 3)).toBe(2);
    expect(moveCursor(0, "k", 3)).toBe(0);
    expect(moveCursor(0, "j", 0)).toBe(-1);
  });
});

describe("filterQueue: Open, assignee and channel", () => {
  const rows = [
    incident({ id: "a", status: "new", channel: "usb", assigned_to: "u1" }),
    incident({ id: "b", status: "resolved", channel: "usb" }),
    incident({ id: "c", status: "waiting", channel: "cloud_sync" }),
  ];
  const base = { highOnly: false, overdueOnly: false, tag: "" };
  const ids = (f: Parameters<typeof filterQueue>[1]) =>
    filterQueue(rows, f, NOW_MS).map((r) => r.id);
  it("Open is every status but resolved", () => {
    expect(ids({ ...base, tab: "open" })).toEqual(["a", "c"]);
  });
  it("assignee me / none / an id, and channel", () => {
    expect(ids({ ...base, tab: "all", assignee: "me", selfId: "u1" })).toEqual([
      "a",
    ]);
    expect(ids({ ...base, tab: "all", assignee: "none" })).toEqual(["b", "c"]);
    expect(ids({ ...base, tab: "all", assignee: "u1" })).toEqual(["a"]);
    expect(ids({ ...base, tab: "all", channel: "usb" })).toEqual(["a", "b"]);
  });
});

describe("the queue's person filter in the URL", () => {
  it("reads and writes ?user=, and leaves it out when empty", () => {
    const s = readQueueUrl(new URLSearchParams("status=all&user=User+3F2A1C"));
    expect(s.user).toBe("User 3F2A1C");
    expect(writeQueueUrl(new URLSearchParams(), s).get("user")).toBe(
      "User 3F2A1C",
    );
    expect(
      writeQueueUrl(new URLSearchParams("user=x"), { ...s, user: "" }).has(
        "user",
      ),
    ).toBe(false);
    expect("user" in readQueueUrl(new URLSearchParams())).toBe(false);
  });
});

describe("queue search and export (I-4)", () => {
  const row = incident({
    number: 43,
    hostname: "ACME-BLR-008",
    user_ref: "ravi.k",
    channel: "usb",
    policy_name: "Aadhaar to removable media",
    assigned_email: "arjun.analyst@acme.example",
    tags: ["payroll"],
    summary: {
      operation: "file_copy",
      object_path: "C:\\kyc-batch-07.xlsx",
      matches: {},
      verdict: "block",
      enforced: false,
    },
  });

  it("matches the INC number in any common spelling", () => {
    for (const q of ["INC-0043", "inc43", "#43", "43"])
      expect(matchesQueueSearch(row, q)).toBe(true);
    expect(matchesQueueSearch(row, "INC-0044")).toBe(false);
  });

  it("needs every word to match something the row shows", () => {
    expect(matchesQueueSearch(row, "ravi blr")).toBe(true);
    expect(matchesQueueSearch(row, "kyc-batch")).toBe(true);
    expect(matchesQueueSearch(row, "arjun payroll")).toBe(true);
    expect(matchesQueueSearch(row, "ravi priya")).toBe(false);
    expect(matchesQueueSearch(row, "  ")).toBe(true);
  });

  it("writes ISO UTC times and escapes formula-looking cells", () => {
    const csv = queueCsv(
      [{ ...row, hostname: "=HYPERLINK(1)", sla_due_at: NOW.toISOString() }],
      NOW_MS,
    );
    const [head, line] = csv.split("\n");
    expect(head).toContain("Owner");
    expect(line).toContain("'=HYPERLINK(1)");
    expect(line).toContain(NOW.toISOString());
    expect(line).toContain("arjun.analyst@acme.example");
  });

  it("keeps the search in the URL and in a saved view", () => {
    const s = readQueueUrl(new URLSearchParams("q=ravi"));
    expect(s.q).toBe("ravi");
    expect(writeQueueUrl(new URLSearchParams(), s).get("q")).toBe("ravi");
    const [view] = upsertSavedView([], "Ravi", s, NOW);
    expect(viewToUrlState(view!).q).toBe("ravi");
  });
});
