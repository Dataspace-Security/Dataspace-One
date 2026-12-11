import { describe, expect, it } from "vitest";
import type {
  ChangeApproval,
  EnrollmentToken,
  Incident,
  SIEMDestination,
} from "./api";
import {
  needsYou,
  peakLabel,
  rangeLabel,
  reportingGaps,
  seriesPath,
  seriesScale,
  seriesTicks,
  siemFailing,
  updatedLabel,
} from "./dashboard";

// Local-time construction, so the hour labels do not depend on the zone the
// test runs in.
const NOW = new Date(2026, 8, 30, 14, 20, 0);

describe("range labels", () => {
  it("names the window", () => {
    expect(rangeLabel("24h")).toBe("last 24 hours");
    expect(rangeLabel("7d")).toBe("last 7 days");
    expect(rangeLabel("30d")).toBe("last 30 days");
  });
});

describe("updatedLabel", () => {
  const t0 = NOW.getTime();
  it("counts seconds, then minutes", () => {
    expect(updatedLabel(undefined, t0, 30_000)).toBe(
      "Loading · polls every 30 s",
    );
    expect(updatedLabel(t0 - 1_000, t0, 30_000)).toBe(
      "Updated just now · polls every 30 s",
    );
    expect(updatedLabel(t0 - 12_000, t0, 30_000)).toBe(
      "Updated 12 s ago · polls every 30 s",
    );
    expect(updatedLabel(t0 - 190_000, t0, 30_000)).toBe(
      "Updated 3 min ago · polls every 30 s",
    );
  });
});

describe("series", () => {
  it("rounds the axis up to a readable number", () => {
    expect(seriesScale([3, 212, 80])).toEqual({ max: 250, half: 125 });
    expect(seriesScale([3, 180, 80])).toEqual({ max: 200, half: 100 });
    expect(seriesScale([1640])).toEqual({ max: 2000, half: 1000 });
    expect(seriesScale([7])).toEqual({ max: 8, half: 4 });
    expect(seriesScale([])).toEqual({ max: 1, half: 0.5 });
    expect(seriesScale([0, 0])).toEqual({ max: 1, half: 0.5 });
  });

  it("draws a path across the full width, y down", () => {
    expect(seriesPath([0, 50, 100], 100, 400, 96)).toBe(
      "M0.0 96.0 L200.0 48.0 L400.0 0.0",
    );
    expect(seriesPath([], 1, 400, 96)).toBe("");
    expect(seriesPath([5], 10, 400, 96)).toBe("M0.0 48.0");
  });

  it("labels hours over a day and days over a week or month", () => {
    // 24 hourly buckets ending with the current hour (14:00, it is 14:20),
    // as the chart draws them: the first is 15:00 yesterday.
    expect(seriesTicks("24h", 24, NOW)).toEqual([
      "15:00",
      "21:00",
      "03:00",
      "09:00",
    ]);
    // 30 Sep 2026 is a Wednesday and the last bucket is today, so the week
    // started on Thursday.
    expect(seriesTicks("7d", 7, NOW)).toEqual(["Thu", "Fri", "Sun", "Tue"]);
    expect(seriesTicks("30d", 30, NOW)).toEqual([
      "1 Sep",
      "8 Sep",
      "16 Sep",
      "23 Sep",
    ]);
    expect(seriesTicks("24h", 0, NOW)).toEqual([]);
  });

  it("names the peak bucket", () => {
    const series = new Array(24).fill(0);
    series[19] = 212; // 4 buckets before the current hour (14:00): 10:00
    expect(peakLabel(series, "24h", NOW)).toBe("peak 10:00 · 212 events");
    // The last bucket is today, as the chart labels it.
    expect(peakLabel([0, 0, 1], "7d", NOW)).toBe("peak today · 1 event");
    expect(peakLabel([0, 31, 2], "7d", NOW)).toBe(
      "peak Tue 29 Sep · 31 events",
    );
    expect(peakLabel([0, 0, 0], "24h", NOW)).toBe("no events");
    expect(peakLabel([], "24h", NOW)).toBe("no events");
  });
});

function incident(over: Partial<Incident>): Incident {
  return {
    id: "01HZX0000000000000000000",
    status: "new",
    severity: "high",
    risk_score: 70,
    first_seen: NOW.toISOString(),
    last_seen: NOW.toISOString(),
    event_count: 1,
    ...over,
  };
}

function siem(over: Partial<SIEMDestination>): SIEMDestination {
  return {
    id: "s1",
    name: "splunk-hec",
    kind: "splunk_hec" as SIEMDestination["kind"],
    url: "https://splunk.example/hec",
    min_risk: 0,
    enabled: true,
    sent_total: 10,
    created_at: NOW.toISOString(),
    ...over,
  };
}

function token(over: Partial<EnrollmentToken>): EnrollmentToken {
  return {
    id: "t1",
    label: "finance laptops",
    max_uses: 10,
    uses: 4,
    expires_at: NOW.toISOString(),
    usable: true,
    ...over,
  };
}

describe("siemFailing", () => {
  it("is an error newer than the last success, on an enabled destination", () => {
    const ok = "2026-09-30T08:00:00Z";
    const err = "2026-09-30T09:00:00Z";
    expect(
      siemFailing(
        siem({ last_error: "tls", last_error_at: err, last_ok_at: ok }),
      ),
    ).toBe(true);
    expect(
      siemFailing(
        siem({ last_error: "tls", last_error_at: ok, last_ok_at: err }),
      ),
    ).toBe(false);
    expect(siemFailing(siem({ last_error: "tls" }))).toBe(true);
    expect(
      siemFailing(
        siem({ last_error: "tls", last_error_at: err, enabled: false }),
      ),
    ).toBe(false);
    expect(siemFailing(siem({}))).toBe(false);
  });
});

describe("needsYou", () => {
  const quiet = { incidents_overdue: 0, devices: 10, devices_seen_today: 10 };

  it("is empty when nothing wants a decision", () => {
    expect(needsYou({ summary: quiet, now: NOW })).toEqual([]);
  });

  it("names the overdue incidents it can see, longest overdue first", () => {
    const rows = needsYou({
      summary: { ...quiet, incidents_overdue: 2 },
      incidents: [
        incident({
          id: "a",
          user_ref: "ops-kiosk-03",
          sla_due_at: new Date(NOW.getTime() - 3_600_000).toISOString(),
        }),
        incident({
          id: "b",
          user_ref: "finance-share",
          sla_due_at: new Date(NOW.getTime() - 4 * 3_600_000).toISOString(),
        }),
        incident({
          id: "c",
          user_ref: "fresh",
          sla_due_at: new Date(NOW.getTime() + 3_600_000).toISOString(),
        }),
      ],
      now: NOW,
    });
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      key: "overdue",
      tone: "critical",
      title: "2 incidents past SLA",
      sub: "finance-share (4 h), ops-kiosk-03 (1 h)",
      // Regression: the row linked to /incidents, which opens on "new" --
      // and listed one of three overdue incidents, the other two being
      // under investigation.
      href: "/incidents?overdue=1",
    });
  });

  it("falls back to a generic line when the overdue ones are not in the list", () => {
    const [row] = needsYou({
      summary: { ...quiet, incidents_overdue: 1 },
      incidents: [],
      now: NOW,
    });
    expect(row?.title).toBe("1 incident past SLA");
    expect(row?.sub).toBe("open past their SLA, still unresolved");
  });

  it("orders worst first across feeds", () => {
    const rows = needsYou({
      summary: { incidents_overdue: 1, devices: 142, devices_seen_today: 131 },
      tokens: [token({}), token({ id: "t2", label: "kiosks", usable: false })],
      rollout: {
        id: "r1",
        bundle_id: "b",
        bundle_version: 41,
        ring: 2,
        ring_name: "early",
        status: "halted",
        halt_reason: "2 agents crashed since the bundle arrived",
        started_at: NOW.toISOString(),
        ring_entered_at: NOW.toISOString(),
        auto_promote: true,
      },
      siem: [
        siem({
          last_error: "TLS handshake failed",
          last_error_at: NOW.toISOString(),
        }),
        siem({ id: "s2", name: "healthy", last_ok_at: NOW.toISOString() }),
      ],
      now: NOW,
    });
    expect(rows.map((r) => r.key)).toEqual([
      "overdue",
      "siem:splunk-hec",
      "rollout",
      "devices",
      "enrollment",
    ]);
    expect(rows[1]).toMatchObject({
      tone: "critical",
      label: "Failing",
      title: "SIEM destination splunk-hec",
      sub: "TLS handshake failed · 1 min ago",
      href: "/siem",
    });
    expect(rows[2]).toMatchObject({
      tone: "warning",
      title: "Rollout v41 at the early ring",
      sub: "2 agents crashed since the bundle arrived",
      href: "/rollout",
    });
    expect(rows[3]).toMatchObject({
      tone: "warning",
      title: "11 devices have not checked in today",
      href: "/devices?status=offline",
    });
    expect(rows[4]).toMatchObject({
      tone: "info",
      title: "1 enrollment token waiting to be used",
      sub: "6 enrolments left on them · finance laptops",
      href: "/devices/add",
    });
  });

  it("does not report a rolling or complete rollout, or a used-up token", () => {
    const rows = needsYou({
      summary: quiet,
      rollout: {
        id: "r1",
        bundle_id: "b",
        bundle_version: 41,
        ring: 2,
        ring_name: "early",
        status: "rolling",
        started_at: NOW.toISOString(),
        ring_entered_at: NOW.toISOString(),
        auto_promote: true,
      },
      tokens: [token({ uses: 10 })],
      now: NOW,
    });
    expect(rows).toEqual([]);
  });

  // D2: a request the viewer may not approve (a grant that would elevate
  // them, or one filed with a token they minted) is not "waiting on you".
  it("counts only the change requests the viewer may approve", () => {
    const change = (
      id: string,
      c: Partial<ChangeApproval>,
    ): ChangeApproval => ({
      id,
      action: "role.grant_admin",
      params: {},
      reason: "a reason given",
      requested_by: "u-other",
      requested_by_email: "other@acme.in",
      requested_at: NOW.toISOString(),
      expires_at: NOW.toISOString(),
      status: "pending",
      ...c,
    });
    const rows = needsYou({
      summary: quiet,
      selfId: "u-me",
      changes: [
        change("own", { requested_by: "u-me" }),
        change("elevates-me", { may_approve: false }),
        change("minted", { requested_by: "u-key", may_approve: false }),
        change("yes", {
          may_approve: true,
          requested_by_email: "ravi@acme.in",
        }),
      ],
      now: NOW,
    });
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      key: "changes",
      title: "1 change waits for approval",
      sub: "ravi@acme.in",
    });
    expect(
      needsYou({
        summary: quiet,
        selfId: "u-me",
        changes: [change("elevates-me", { may_approve: false })],
        now: NOW,
      }),
    ).toEqual([]);
  });
});

describe("Needs attention: each device reported once (O3, O6)", () => {
  const gap = (
    kind: string,
    severity: "critical" | "warning" | "info" = "warning",
  ) => ({
    kind,
    severity,
    title: kind,
    detail: "",
    fix: "",
  });
  // 14 devices: 3 silent (2 of them 60+ days), one of those also with a
  // stale extension gap; 2 checking in with real gaps; 1 with OCR only.
  const coverage = {
    silent_hours: 24,
    live: 11,
    with_gaps: 5,
    by_kind: { silent: 3, extension_missing: 2, cannot_block: 1 },
    devices: [
      {
        device_id: "s1",
        hostname: "s1",
        os: "windows",
        gaps: [gap("silent"), gap("extension_missing")],
      },
      { device_id: "s2", hostname: "s2", os: "windows", gaps: [gap("silent")] },
      { device_id: "s3", hostname: "s3", os: "windows", gaps: [gap("silent")] },
      {
        device_id: "a",
        hostname: "a",
        os: "windows",
        gaps: [gap("extension_missing")],
      },
      {
        device_id: "b",
        hostname: "b",
        os: "linux",
        gaps: [gap("cannot_block", "critical")],
      },
      {
        device_id: "o",
        hostname: "o",
        os: "linux",
        gaps: [gap("ocr_unavailable", "info")],
      },
    ],
  } as never;

  it("leaves silent devices out of coverage gaps", () => {
    const covered = reportingGaps(coverage)!;
    expect(covered.with_gaps).toBe(2);
    expect(covered.by_kind).toEqual({ extension_missing: 1, cannot_block: 1 });
    const rows = needsYou({
      summary: { incidents_overdue: 0, devices: 14, devices_seen_today: 11 },
      coverage,
      lostContact: 2,
      now: NOW,
    });
    const byKey = Object.fromEntries(rows.map((r) => [r.key, r]));
    expect(byKey.coverage).toMatchObject({
      tone: "critical",
      title: "2 devices checking in have coverage gaps",
      href: "/devices?coverage=gaps",
    });
    expect(byKey.coverage!.sub).not.toContain("not checking in");
    // 3 silent: 1 under 60 days, 2 lost contact -- never the same device twice.
    expect(byKey.devices).toMatchObject({
      title: "1 device has not checked in today",
    });
    expect(byKey["lost-contact"]).toMatchObject({
      label: "Lost contact 60+ days",
      title: "2 devices have not checked in for 60 days or more",
      href: "/devices?status=not_seen",
    });
    expect(JSON.stringify(rows)).not.toMatch(/[Qq]uarantin/);
  });

  it("counts uninstalled and retired machines by those reasons", () => {
    const rows = needsYou({
      summary: { incidents_overdue: 0, devices: 10, devices_seen_today: 8 },
      lostContact: 0,
      uninstalled: 1,
      retired: 2,
      now: NOW,
    });
    const byKey = Object.fromEntries(rows.map((r) => [r.key, r]));
    expect(byKey.devices).toMatchObject({
      href: "/devices?status=offline",
      sub: expect.stringContaining("no heartbeat"),
    });
    expect(byKey.uninstalled).toMatchObject({
      title: "1 device was uninstalled",
      href: "/devices?status=uninstalled",
    });
    expect(byKey.retired).toMatchObject({
      title: "2 devices are retired",
      href: "/devices?status=retired",
    });
    expect(byKey.retired?.sub).toContain("not protected");
  });

  it("drops the coverage row when every gap is a silent device", () => {
    const rows = needsYou({
      summary: { incidents_overdue: 0, devices: 14, devices_seen_today: 0 },
      coverage: {
        silent_hours: 24,
        live: 0,
        with_gaps: 14,
        by_kind: { silent: 14 },
        devices: Array.from({ length: 14 }, (_, i) => ({
          device_id: `d${i}`,
          hostname: `d${i}`,
          os: "windows",
          gaps: [gap("silent")],
        })),
      } as never,
      lostContact: 0,
      now: NOW,
    });
    expect(rows.map((r) => r.key)).toEqual(["devices"]);
    expect(rows[0]!.title).toBe("14 devices have not checked in today");
  });

  it("asks for a start when an agent release or an approved patch waits", () => {
    const agent = {
      configured: true,
      releases: [
        { version: "1.0.0", platforms: [] },
        { version: "1.2.0", platforms: [] },
      ],
      general_version: "1.1.0",
      recent: [],
      rings: [],
      states: [],
    };
    const rows = needsYou({
      summary: { incidents_overdue: 0, devices: 10, devices_seen_today: 10 },
      agentUpdate: agent,
      patchCompliance: {
        percent: 75,
        compliant: 3,
        total: 4,
        missing: 1,
        unknown: 0,
        not_reporting: 0,
        excepted: 0,
        approved_packages: 2,
        kev_outstanding: 1,
        reboot_pending: 0,
        freshness_hours: 24,
        computed_at: "",
      },
      now: NOW,
    });
    expect(rows.map((r) => r.key)).toEqual(["agent-update", "patch-update"]);
    expect(rows[0]).toMatchObject({
      key: "agent-update",
      label: "Update available",
      title: "Agent 1.2.0 is available; the fleet is on 1.1.0",
      href: "/rollout#agent-version",
      action: "Update the agents",
    });
    expect(rows[1]).toMatchObject({
      key: "patch-update",
      label: "Patches waiting",
      title:
        "1 of 4 devices are missing at least one approved patch · 1 known-exploited fix still missing on some devices",
      href: "/patches/needed",
      action: "Deploy the patches",
    });
    // A fleet that is fully current and up to date asks for nothing.
    expect(
      needsYou({
        summary: { incidents_overdue: 0, devices: 10, devices_seen_today: 10 },
        agentUpdate: { ...agent, general_version: "1.2.0" },
        patchCompliance: {
          percent: 100,
          compliant: 4,
          total: 4,
          missing: 0,
          unknown: 0,
          not_reporting: 0,
          excepted: 0,
          approved_packages: 2,
          kev_outstanding: 0,
          reboot_pending: 0,
          freshness_hours: 24,
          computed_at: "",
        },
        now: NOW,
      }),
    ).toEqual([]);
  });

  it("says when no policy is switched on, linking to publish", () => {
    const rows = needsYou({
      summary: { incidents_overdue: 0, devices: 0, devices_seen_today: 0 },
      policiesEnabled: 0,
      now: NOW,
    });
    expect(rows).toEqual([
      expect.objectContaining({
        key: "no-policies",
        title: "No policy is switched on",
        href: "/policies",
        action: "Review & publish",
      }),
    ]);
    expect(
      needsYou({
        summary: { incidents_overdue: 0, devices: 0, devices_seen_today: 0 },
        policiesEnabled: 2,
        now: NOW,
      }),
    ).toEqual([]);
  });
});

describe("the peak line and the chart agree", () => {
  it("names the same day the chart labels for the tallest bar", async () => {
    const { makeBucketsFromTotals } = await import("./activityChart");
    const now = new Date(2026, 10, 27, 15, 0); // Fri 27 Nov 2026
    const totals = [3, 5, 9, 12, 31, 7, 4];
    const { buckets } = makeBucketsFromTotals({ range: "7d", totals, now });
    const tallest = buckets[4]!;
    expect(tallest.label.join(" ")).toBe("Wed 25 Nov");
    expect(peakLabel(totals, "7d", now)).toBe("peak Wed 25 Nov · 31 events");
  });
});
