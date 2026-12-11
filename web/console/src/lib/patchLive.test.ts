import { describe, expect, it } from "vitest";
import {
  DEFAULT_FILTER,
  complianceDetail,
  complianceHeadline,
  complianceKpi,
  isPatchTab,
  PATCH_TABS,
  complianceTone,
  patchUpdatesWaiting,
  exposureRows,
  coverageLine,
  filterFromQuery,
  filterToQuery,
  filterUpdates,
  kevLine,
  legacyRedirect,
  rebootLine,
  rowActions,
  ruleSummary,
  statusCounts,
  type PatchCompliance,
  type PatchUpdate,
} from "./patchLive";

function row(over: Partial<PatchUpdate>): PatchUpdate {
  return {
    package_id: "p",
    title: "Update",
    vendor: "Microsoft",
    kind: "msu",
    version: "1",
    kb: "KB1",
    severity: "critical",
    classification: "security",
    package_state: "approved",
    approvals: 1,
    approved_by: [],
    approvals_required: 1,
    release_date: "",
    created_at: "",
    cves: [],
    kev: [],
    status: "approved",
    applicable: 4,
    missing: 2,
    unconfirmed: 0,
    installed: 2,
    excepted: 0,
    groups: [],
    controls: 0,
    ...over,
  };
}

const ROWS = [
  row({
    package_id: "a",
    status: "needed",
    package_state: "quarantined",
    severity: "critical",
  }),
  row({
    package_id: "b",
    status: "approved",
    severity: "low",
    classification: "third_party",
  }),
  row({ package_id: "c", status: "deploying" }),
  row({ package_id: "d", status: "installed", missing: 0, installed: 4 }),
  row({ package_id: "e", status: "failed" }),
  row({ package_id: "f", status: "not_applicable", applicable: 0 }),
];

describe("deep links into the one Patches page", () => {
  it("sends each old sub-page to the tab that holds it now", () => {
    expect(legacyRedirect("catalog")).toBe("/patches/catalogue");
    expect(legacyRedirect("approve")).toBe("/requests?tab=patches");
    expect(legacyRedirect("exposure")).toBe("/patches/needed?view=exposure");
    expect(legacyRedirect("library")).toBe("/patches/catalogue#library");
    expect(legacyRedirect("imports")).toBe("/patches/catalogue#imports");
    expect(legacyRedirect("windows")).toBe("/patches/automation#windows");
    expect(legacyRedirect("exceptions")).toBe("/patches/automation#exceptions");
    expect(legacyRedirect("deploy")).toBe("/patches/deployments");
    expect(legacyRedirect("nonsense")).toBe("/patches/needed");
  });

  it("knows its patch tabs and rejects unknown names", () => {
    expect(PATCH_TABS).toEqual([
      "needed",
      "deployments",
      "catalogue",
      "automation",
      "operations",
      "reports",
    ]);
    expect(isPatchTab("automation")).toBe(true);
    expect(isPatchTab("catalogue")).toBe(true);
    expect(isPatchTab("catalog")).toBe(false);
    expect(isPatchTab(undefined)).toBe(false);
  });

  it("ranks missing patches by known-exploited, then imported CVSS", () => {
    const now = new Date("2026-12-01T00:00:00Z");
    const ranked = exposureRows(
      [
        row({ package_id: "low", severity: "low", missing: 3, cvss: 4.1 }),
        row({ package_id: "none", severity: "critical", missing: 9 }),
        row({
          package_id: "high",
          severity: "moderate",
          missing: 1,
          cvss: 9.8,
        }),
        row({
          package_id: "kev",
          severity: "low",
          missing: 1,
          cvss: 5,
          kev: [
            {
              cve: "CVE-2026-1",
              vendor_project: "",
              product: "",
              vulnerability_name: "",
            },
          ],
        }),
        row({
          package_id: "installed",
          severity: "critical",
          missing: 0,
          cvss: 10,
        }),
      ],
      now,
    );
    expect(ranked.map((r) => r.package_id)).toEqual([
      "kev",
      "high",
      "low",
      "none",
    ]);
  });

  it("reads and writes the filter in the query string", () => {
    const f = filterFromQuery(
      new URLSearchParams("status=failed&severity=critical&group=finance"),
    );
    expect(f).toEqual({
      status: "failed",
      severity: "critical",
      classification: "",
      group: "finance",
    });
    expect(filterToQuery(f).toString()).toBe(
      "status=failed&severity=critical&group=finance",
    );
    // The default ("needed") stays out of the URL.
    expect(filterFromQuery(new URLSearchParams())).toEqual(DEFAULT_FILTER);
    expect(filterToQuery(DEFAULT_FILTER).toString()).toBe("");
  });
});

describe("filterUpdates", () => {
  it("filters by status, with all and every-but-not-applicable", () => {
    const ids = (status: string) =>
      filterUpdates(ROWS, { ...DEFAULT_FILTER, status }).map(
        (r) => r.package_id,
      );
    expect(ids("needed")).toEqual(["a"]);
    expect(ids("failed")).toEqual(["e"]);
    expect(ids("all")).toHaveLength(6);
    expect(ids("")).not.toContain("f");
  });

  it("filters by severity and classification", () => {
    const f = { ...DEFAULT_FILTER, status: "all" };
    expect(
      filterUpdates(ROWS, { ...f, severity: "low" }).map((r) => r.package_id),
    ).toEqual(["b"]);
    expect(
      filterUpdates(ROWS, { ...f, classification: "third_party" }).map(
        (r) => r.package_id,
      ),
    ).toEqual(["b"]);
  });

  it("counts each status for the tabs", () => {
    expect(statusCounts(ROWS)).toMatchObject({
      needed: 1,
      installed: 1,
      failed: 1,
    });
  });
});

describe("row actions", () => {
  const admin = { approve: true, deploy: true };
  it("offers approve for a patch waiting for approval", () => {
    expect(rowActions(ROWS[0]!, admin)).toEqual(["approve", "defer"]);
  });
  it("offers deploy for an approved patch nobody is deploying", () => {
    expect(rowActions(ROWS[1]!, admin)).toEqual(["deploy", "defer"]);
  });
  it("offers nothing on an installed patch, and nothing to a reader", () => {
    expect(rowActions(ROWS[3]!, admin)).toEqual([]);
    expect(rowActions(ROWS[0]!, { approve: false, deploy: false })).toEqual([]);
  });
  it("offers expedite only for a known-exploited fix", () => {
    const kev = row({
      status: "needed",
      package_state: "quarantined",
      kev: [
        {
          cve: "CVE-2026-1",
          vendor_project: "",
          product: "",
          vulnerability_name: "",
        },
      ],
    });
    expect(rowActions(kev, admin)).toContain("expedite");
    expect(rowActions(ROWS[0]!, admin)).not.toContain("expedite");
  });
});

describe("words", () => {
  it("names the KEV CVEs, the CISA due date and ransomware use", () => {
    expect(
      kevLine({
        kev: [
          {
            cve: "CVE-2026-1",
            vendor_project: "",
            product: "",
            vulnerability_name: "",
            known_ransomware: "Known",
          },
        ],
        kev_due: "2026-12-11",
      }),
    ).toBe(
      "Known exploited (CISA KEV): CVE-2026-1 · CISA due 2026-12-11 · used by ransomware",
    );
    expect(kevLine({ kev: [] })).toBe("");
  });

  it("says where a patch is missing and what cannot be confirmed", () => {
    expect(
      coverageLine(
        row({ applicable: 5, missing: 2, unconfirmed: 1, excepted: 1 }),
      ),
    ).toBe(
      "missing on 2 of 5 · 1 not confirmed yet · 1 under a compensating control",
    );
    expect(coverageLine(row({ applicable: 0 }))).toBe("applies to no device");
  });

  it("words the compliance header without hiding unknown devices", () => {
    const c: PatchCompliance = {
      percent: 50,
      compliant: 2,
      total: 4,
      missing: 1,
      unknown: 1,
      not_reporting: 1,
      excepted: 0,
      approved_packages: 3,
      kev_outstanding: 0,
      reboot_pending: 0,
      freshness_hours: 72,
      computed_at: "",
    };
    expect(complianceHeadline(c)).toBe("50% fully patched");
    expect(complianceDetail(c)).toBe(
      "2 of 4 devices have every approved patch · 1 missing one · 1 not confirmed (no fresh inventory, 1 never reported)",
    );
    expect(complianceHeadline({ ...c, percent: null, total: 0 })).toBe(
      "No devices yet",
    );
    // An empty catalogue is not 100%: with nothing approved, "fully
    // patched" has no denominator to be full against.
    const emptyCat: PatchCompliance = {
      ...c,
      percent: 100,
      compliant: 4,
      total: 4,
      missing: 0,
      unknown: 0,
      not_reporting: 0,
      approved_packages: 0,
    };
    expect(complianceHeadline(emptyCat)).toBe("No catalogue yet");
    expect(complianceDetail(emptyCat)).toBe(
      "There is no approved patch to be missing yet: the catalogue is empty.",
    );
    expect(complianceTone(emptyCat)).toBe("info");
    // The tile says "—" and why, never a percentage with no denominator.
    expect(complianceKpi(emptyCat)).toEqual({
      value: "—",
      note: "No catalogue yet",
    });
    expect(complianceKpi({ ...c, total: 0 })).toEqual({
      value: "—",
      note: "No devices yet",
    });
    expect(complianceKpi({ ...c, percent: null })).toEqual({
      value: "—",
      note: "No figure yet",
    });
    expect(complianceKpi(c).value).toBe("50%");
  });

  it("asks for patches only where the page's own tiles say something is waiting", () => {
    const c: PatchCompliance = {
      percent: 75,
      compliant: 3,
      total: 4,
      missing: 1,
      unknown: 0,
      not_reporting: 0,
      excepted: 0,
      approved_packages: 2,
      kev_outstanding: 0,
      reboot_pending: 0,
      freshness_hours: 24,
      computed_at: "",
    };
    expect(patchUpdatesWaiting(c)).toBe(
      "1 of 4 devices are missing at least one approved patch",
    );
    expect(patchUpdatesWaiting({ ...c, kev_outstanding: 1 })).toBe(
      "1 of 4 devices are missing at least one approved patch · 1 known-exploited fix still missing on some devices",
    );
    // A fully up-to-date fleet: nothing to interrupt for.
    expect(
      patchUpdatesWaiting({ ...c, missing: 0, percent: 100, compliant: 4 }),
    ).toBeUndefined();
    // Empty catalogue or no devices: the page says so itself.
    expect(patchUpdatesWaiting({ ...c, approved_packages: 0 })).toBeUndefined();
    expect(patchUpdatesWaiting({ ...c, total: 0 })).toBeUndefined();
    expect(patchUpdatesWaiting(undefined)).toBeUndefined();
  });

  it("reads a rule back as a sentence", () => {
    expect(
      ruleSummary({
        name: "x",
        enabled: true,
        classifications: ["security"],
        severities: ["critical"],
        kev_only: false,
        delay_hours: 24,
        max_ring: 0,
        speed: "standard",
      }),
    ).toBe("Critical security updates to the pilot ring after 24 h");
  });

  it("says where a restart stands", () => {
    expect(rebootLine({ reboot_pending: true, reboot_deferrals: 2 })).toBe(
      "Restart pending, put off 2 times",
    );
    expect(
      rebootLine({
        reboot_pending: true,
        reboot_deferrals: 3,
        reboot_forced_at: "x",
      }),
    ).toBe("Restart scheduled");
    expect(rebootLine({ reboot_pending: false, reboot_deferrals: 0 })).toBe(
      "No restart pending",
    );
  });
});
