import { afterEach, describe, expect, it, vi } from "vitest";
import {
  baseName,
  controlPathScopeWords,
  durationOptions,
  fimDaySentence,
  fimOptions,
  fimProblem,
  fullySuppressed,
  heldLine,
  hoursWords,
  isolationOptions,
  isolationProblem,
  itOpsApi,
  lines,
  missingPermissions,
  reasonProblem,
  releaseMethodLabel,
  retrievalOptions,
  retrievalProblem,
  retrievalTerms,
  retrievalNoticeSentence,
  NOTIFY_PER_OS,
  NOTIFY_OFF,
  NOTIFY_HINT,
  validHost,
  type Capability,
  type ControlPathScope,
  type IsolationStatus,
  type FimDay,
  type FimGroup,
} from "./itOps";

const cap = (permissions: string[], held: string[]): Capability => ({
  name: "device_isolation",
  label: "Device isolation",
  description: "",
  enabled: false,
  options: {},
  permissions,
  held,
});

describe("permissions", () => {
  it("lists what the viewer lacks", () => {
    const c = cap(["device.isolate", "device.release"], ["device.release"]);
    expect(missingPermissions(c)).toEqual(["device.isolate"]);
    expect(heldLine(c)).toBe("You do not hold device.isolate.");
    expect(heldLine(cap(["a.b"], ["a.b"]))).toBe(
      "You hold every permission it needs.",
    );
    expect(heldLine(cap(["a.b", "c.d"], []))).toBe(
      "You hold none of its permissions.",
    );
  });
});

describe("options", () => {
  it("fills defaults for an empty options object", () => {
    expect(isolationOptions({})).toEqual({
      allow: [],
      allow_dns: false,
      max_hours: 72,
    });
    expect(retrievalOptions({})).toEqual({
      notify_employee: false,
      max_mb: 25,
      keep_days: 7,
    });
    expect(fimOptions({})).toEqual({ extra_paths: [] });
  });

  it("drops malformed exceptions and keeps the good ones", () => {
    const o = isolationOptions({
      allow: [{ host: "idp.example.com", port: 443 }, { port: 5 }, null],
      allow_dns: true,
      max_hours: 24,
    });
    expect(o.allow).toEqual([{ host: "idp.example.com", port: 443 }]);
    expect(o.allow_dns).toBe(true);
  });

  it("validates hosts, ports and the longest isolation", () => {
    expect(validHost("10.0.0.1")).toBe(true);
    expect(validHost("10.0.0.0/8")).toBe(true);
    expect(validHost("2001:db8::1")).toBe(true);
    expect(validHost("update.example.com")).toBe(true);
    expect(validHost("300.1.1.1")).toBe(false);
    expect(validHost("10.0.0.0/40")).toBe(false);
    expect(validHost("bad host")).toBe(false);
    expect(validHost("")).toBe(false);

    const ok = {
      allow: [{ host: "1.1.1.1" }],
      allow_dns: false,
      max_hours: 72,
    };
    expect(isolationProblem(ok)).toBeUndefined();
    expect(
      isolationProblem({ ...ok, allow: [{ host: "1.1.1.1", port: 70000 }] }),
    ).toMatch(/between 1 and 65535/);
    expect(isolationProblem({ ...ok, max_hours: 169 })).toMatch(/168/);
    expect(
      isolationProblem({
        ...ok,
        allow: Array.from({ length: 33 }, () => ({ host: "1.1.1.1" })),
      }),
    ).toMatch(/32/);
  });

  it("validates retrieval and FIM settings", () => {
    expect(
      retrievalProblem({ notify_employee: true, max_mb: 25, keep_days: 7 }),
    ).toBeUndefined();
    expect(
      retrievalProblem({ notify_employee: true, max_mb: 101, keep_days: 7 }),
    ).toMatch(/100 MB/);
    expect(
      retrievalProblem({ notify_employee: true, max_mb: 5, keep_days: 0 }),
    ).toMatch(/30 days/);
    expect(fimProblem({ extra_paths: ["/etc/x"] })).toBeUndefined();
    expect(
      fimProblem({ extra_paths: Array.from({ length: 51 }, () => "/x") }),
    ).toMatch(/50/);
    expect(lines(" /etc/a \n\n/etc/b\r\n")).toEqual(["/etc/a", "/etc/b"]);
  });
});

describe("isolation", () => {
  it("offers time boxes up to the workspace's longest", () => {
    expect(durationOptions(72)).toEqual([1, 4, 24, 72]);
    expect(durationOptions(168)).toEqual([1, 4, 24, 72, 168]);
    expect(durationOptions(100)).toEqual([1, 4, 24, 72, 100]);
    expect(durationOptions(2)).toEqual([1, 2]);
  });

  it("words durations and release methods", () => {
    expect(hoursWords(1)).toBe("1 hour");
    expect(hoursWords(4)).toBe("4 hours");
    expect(hoursWords(24)).toBe("1 day");
    expect(hoursWords(72)).toBe("3 days");
    expect(hoursWords(168)).toBe("1 week");
    expect(releaseMethodLabel("offline_code")).toMatch(/code/);
    expect(releaseMethodLabel(undefined)).toBe("");
  });

  it("asks for a real reason", () => {
    expect(reasonProblem("short")).toMatch(/at least 10/);
    expect(reasonProblem("a laptop reported ransomware")).toBeUndefined();
    expect(reasonProblem("ok!", 3)).toBeUndefined();
    expect(reasonProblem("x".repeat(501))).toMatch(/500/);
  });

  it("flags a console path any program besides the agent can use", () => {
    const words = (
      control_path_scope?: ControlPathScope,
      status: IsolationStatus = "active",
    ) => controlPathScopeWords({ status, control_path_scope });
    expect(words("agent")).toMatchObject({
      open: false,
      label: "Console path: agent only",
    });
    expect(words("root")).toMatchObject({
      open: true,
      label: "Console path: open to root programs",
    });
    expect(words("account")?.open).toBe(true);
    expect(words("all")).toMatchObject({
      open: true,
      label: "Console path: open to every program",
    });
    // An agent too old to report it left the path open to every program.
    expect(words(undefined)).toMatchObject({
      open: true,
      label: "Console path: not reported",
    });
    // Nothing to say before the device applied it, or after it ended.
    expect(words("all", "pending")).toBeUndefined();
    expect(words("all", "released")).toBeUndefined();
    // Each hint is one sentence.
    for (const s of ["agent", "root", "account", "all", undefined] as const) {
      const hint = words(s)!.hint;
      expect(hint.endsWith(".")).toBe(true);
      expect(hint.slice(0, -1)).not.toMatch(/\.\s/);
    }
  });
});

describe("isolate request", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("sends the reason as the step-up reason too", async () => {
    const fetchMock = vi.fn(
      async () =>
        new Response(JSON.stringify({ id: "i1" }), {
          status: 201,
          headers: { "Content-Type": "application/json" },
        }),
    );
    vi.stubGlobal("fetch", fetchMock);
    await itOpsApi.isolate("dev 1", "  ransomware on this laptop ", 4);
    const [url, init] = fetchMock.mock.calls[0] as unknown as [
      string,
      RequestInit,
    ];
    expect(url).toBe("/api/v1/devices/dev%201/isolation");
    const headers = init.headers as Record<string, string>;
    expect(headers["X-Step-Up-Reason"]).toBe(
      encodeURIComponent("ransomware on this laptop"),
    );
    expect(JSON.parse(init.body as string)).toEqual({
      reason: "ransomware on this laptop",
      duration_hours: 4,
    });
  });

  it("reads a 403 on the FIM summary as a missing permission", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(JSON.stringify({ error: "insufficient permissions" }), {
            status: 403,
          }),
      ),
    );
    expect(await itOpsApi.fimSummary()).toEqual({ forbidden: true });
  });
});

describe("retrieval notice sentence", () => {
  const asked = { employee_notified: true };
  it("says what the device reported, never that anyone read it", () => {
    expect(retrievalNoticeSentence({ ...asked, agent_notified: true })).toBe(
      "A notice was shown on the device.",
    );
    const why: Record<string, string> = {
      no_session: "No notice was shown (no one was signed in).",
      locked: "No notice was shown (screen locked).",
      no_notifier: "No notice was shown (no desktop notifier on this OS yet).",
      failed: "No notice was shown (the notice failed).",
      timeout: "No notice was shown (the notice timed out).",
    };
    for (const [reason, want] of Object.entries(why)) {
      expect(
        retrievalNoticeSentence({
          ...asked,
          agent_notified: false,
          notify_reason: reason,
        }),
      ).toBe(want);
    }
    expect(retrievalNoticeSentence({ ...asked, agent_notified: false })).toBe(
      "No notice was shown.",
    );
    // Asked, but the device has not answered: no claim either way.
    expect(retrievalNoticeSentence({ ...asked, agent_notified: null })).toBe(
      "",
    );
    expect(retrievalNoticeSentence(asked)).toBe("");
    // Never asked: the notifier is not the reason.
    expect(
      retrievalNoticeSentence({
        employee_notified: false,
        agent_notified: false,
      }),
    ).toBe("No notice was shown (this workspace does not tell them).");
  });

  it("never says the person was told", () => {
    const all = [
      NOTIFY_PER_OS,
      NOTIFY_OFF,
      NOTIFY_HINT,
      retrievalTerms({ notify_employee: true, max_mb: 5 }),
      retrievalTerms({ notify_employee: false, max_mb: 5 }),
      retrievalNoticeSentence({ employee_notified: false }),
      retrievalNoticeSentence({
        employee_notified: true,
        agent_notified: true,
      }),
      ...["no_session", "locked", "no_notifier", "failed", "timeout", "?"].map(
        (reason) =>
          retrievalNoticeSentence({
            employee_notified: true,
            agent_notified: false,
            notify_reason: reason,
          }),
      ),
    ];
    for (const text of all) expect(text).not.toMatch(/\btold\b/i);
  });
});

describe("retrieval", () => {
  it("names the file and the terms", () => {
    expect(baseName("C:\\Users\\a\\Q3 plan.xlsx")).toBe("Q3 plan.xlsx");
    expect(baseName("/home/a/report.pdf")).toBe("report.pdf");
    expect(retrievalTerms({ notify_employee: true, max_mb: 25 })).toMatch(
      /over 25 MB.*On Windows a notice is shown on the device.*On other systems no notice is shown yet/,
    );
    expect(retrievalTerms({ notify_employee: false, max_mb: 10 })).toMatch(
      /does not show the person a notice/,
    );
  });
});

describe("FIM summary", () => {
  const g = (over: Partial<FimGroup>): FimGroup => ({
    device_id: "d1",
    path: "/etc/hosts",
    kind: "changed",
    category: "hosts",
    count: 1,
    suppressed_count: 0,
    first_at: "2026-11-24T01:00:00Z",
    last_at: "2026-11-24T02:00:00Z",
    ...over,
  });

  it("counts files and devices, not changes, and hides suppressed ones", () => {
    const day: FimDay = {
      day: "2026-11-24",
      devices: 2,
      changes: 9,
      suppressed: 5,
      groups: [
        g({ count: 3 }),
        g({ kind: "deleted" }),
        g({ device_id: "d2", path: "/etc/sudoers" }),
        g({
          device_id: "d2",
          path: "/etc/systemd/system/x.service",
          count: 5,
          suppressed_count: 5,
          suppressed: "package_manager",
        }),
      ],
    };
    expect(fimDaySentence(day)).toBe(
      "2 files changed on 2 devices; 5 changes made by package or agent updates are hidden.",
    );
    expect(fullySuppressed(day.groups[3]!)).toBe(true);
    expect(fullySuppressed(day.groups[0]!)).toBe(false);
  });

  it("says when nothing needs a look", () => {
    expect(
      fimDaySentence({
        day: "2026-11-24",
        devices: 0,
        changes: 0,
        suppressed: 0,
        groups: [],
      }),
    ).toBe("Nothing changed that needs a look.");
  });
});
