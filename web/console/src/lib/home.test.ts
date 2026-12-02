import { describe, expect, it } from "vitest";
import type {
  Device,
  Incident,
  OnboardingState,
  OnboardingStep,
  PolicyEvidence,
} from "./api";
import {
  PROTECT_PACKS,
  TEST_TEXT,
  checklist,
  fleetCaption,
  fleetFigures,
  isProtected,
  outdatedCount,
  packChannels,
  packPolicy,
  packPolicyName,
  packsToCreate,
  patchCard,
  policiesCard,
  POLICIES_HINT,
  posture,
  showsChecklist,
} from "./home";
import { complianceHeadline, type PatchCompliance } from "./patchLive";

function state(
  done: Partial<Record<OnboardingStep["id"], boolean>>,
  over: Partial<OnboardingState> = {},
): OnboardingState {
  const ids: OnboardingStep["id"][] = [
    "verify_domain",
    "invite_team",
    "install_agent",
    "publish_bundle",
    "siem_or_ticketing",
    "alerts_routed",
    "first_event",
    "enforcement_mode",
  ];
  return {
    complete: false,
    dismissed: false,
    mode: "monitor",
    steps: ids.map((id) => ({ id, done: !!done[id], detail: `${id} detail` })),
    ...over,
  };
}

const NOW = new Date("2026-11-23T12:00:00Z");
const hoursAgo = (h: number) =>
  new Date(NOW.getTime() - h * 3_600_000).toISOString();

function device(over: Partial<Device>): Device {
  return {
    ID: "d",
    LastSeenAt: hoursAgo(1),
    BundleVersion: 5,
    RetiredAt: null,
    ...over,
  } as Device;
}

function compliance(over: Partial<PatchCompliance>): PatchCompliance {
  return {
    percent: 0,
    compliant: 0,
    total: 0,
    missing: 0,
    unknown: 0,
    not_reporting: 0,
    excepted: 0,
    approved_packages: 1,
    kev_outstanding: 0,
    reboot_pending: 0,
    freshness_hours: 72,
    computed_at: "2026-11-24T00:00:00Z",
    ...over,
  };
}

describe("checklist", () => {
  it("is the welcome page's six rows in order, ticked by the server", () => {
    const steps = checklist(state({ install_agent: true }));
    expect(steps.map((s) => s.id)).toEqual([
      "verify_domain",
      "invite_team",
      "install_agent",
      "publish_bundle",
      "siem_or_ticketing",
      "alerts_routed",
    ]);
    expect(steps.map((s) => s.done)).toEqual([
      false,
      false,
      true,
      false,
      false,
      false,
    ]);
    expect(steps[2]!.href).toBe("/devices/add");
    expect(steps[3]!.href).toBe("/welcome?step=protect");
    expect(steps[0]!.href).toBe("/welcome?step=domain");
  });

  it("shows until every required row is done, never after a dismissal", () => {
    expect(showsChecklist(undefined)).toBe(false);
    expect(showsChecklist(state({}))).toBe(true);
    expect(showsChecklist(state({}, { dismissed: true }))).toBe(false);
    const required = {
      verify_domain: true,
      invite_team: true,
      install_agent: true,
      publish_bundle: true,
      alerts_routed: true,
    };
    // The optional SIEM row does not keep the card up.
    expect(showsChecklist(state(required))).toBe(false);
    expect(showsChecklist(state({ ...required, alerts_routed: false }))).toBe(
      true,
    );
  });
});

describe("protection packs", () => {
  it("offer the five things people name first", () => {
    expect(PROTECT_PACKS.map((p) => p.title)).toEqual([
      "Customer data",
      "Payment cards",
      "Health records",
      "Financial data",
      "Source code & secrets",
    ]);
  });

  it("create policies switched off, so they are moved to Simulate first", () => {
    for (const p of PROTECT_PACKS) {
      const input = packPolicy(p, 100);
      expect(input.enabled).toBe(false);
      expect(input.name).toBe(packPolicyName(p));
      expect(input.document.action.capture_evidence).toBe("redacted");
    }
  });

  it("watch file writes, so a saved test file is caught", () => {
    expect(packChannels(() => true)).toContain("file");
  });

  it("leave AI prompts out when the plan does not include them", () => {
    expect(packChannels(() => true)).toContain("ai_prompt");
    expect(packChannels((f) => f !== "ai_prompt")).not.toContain("ai_prompt");
  });

  it("create only the chosen packs the workspace does not have", () => {
    expect(packsToCreate([], []).map((p) => p.id)).toEqual([]);
    expect(packsToCreate(["cards", "code"], []).map((p) => p.id)).toEqual([
      "cards",
      "code",
    ]);
    expect(
      packsToCreate(["cards", "code"], [{ Name: "Protect payment cards" }]).map(
        (p) => p.id,
      ),
    ).toEqual(["code"]);
  });
});

describe("test text", () => {
  // Verhoeff, as internal/detection/validate.go checks it.
  const d = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
  ];
  const p = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 7, 0, 6, 8],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
  ];
  const verhoeff = (n: string) =>
    [...n].reverse().reduce((c, ch, i) => d[c]![p[i % 8]![Number(ch)]!]!, 0) ===
    0;

  it("carries Aadhaar numbers that pass the checksum", () => {
    const nums = [...TEST_TEXT.matchAll(/Aadhaar (\d{4} \d{4} \d{4})/g)].map(
      (m) => m[1]!.replace(/ /g, ""),
    );
    expect(nums).toHaveLength(2);
    for (const n of nums) expect(verhoeff(n)).toBe(true);
  });

  it("keeps test-data words off the lines with numbers", () => {
    for (const line of TEST_TEXT.split("\n")) {
      if (!/\d{4}/.test(line)) continue;
      expect(line).not.toMatch(/\b(test|sample|example|dummy|fake)\b/i);
    }
  });
});

describe("posture", () => {
  it("counts a device protected when it reported today on the latest policies", () => {
    expect(isProtected(device({}), 5, NOW)).toBe(true);
    expect(isProtected(device({ BundleVersion: 4 }), 5, NOW)).toBe(false);
    expect(isProtected(device({ LastSeenAt: hoursAgo(30) }), 5, NOW)).toBe(
      false,
    );
    expect(isProtected(device({}), 0, NOW)).toBe(false);
  });

  it("counts reporting devices on an older version as out of date", () => {
    const fleet = [
      device({ BundleVersion: 5 }),
      device({ BundleVersion: 4 }),
      device({ BundleVersion: 3, LastSeenAt: hoursAgo(48) }),
      device({ BundleVersion: 2, RetiredAt: hoursAgo(5) }),
    ];
    expect(outdatedCount(fleet, 5, NOW)).toBe(1);
    expect(outdatedCount(fleet, 0, NOW)).toBe(0);
  });

  it("builds the four cards, patches only with Patcher", () => {
    const evidence = [
      { policy_id: "a", stage: "enforce" },
      { policy_id: "b", stage: "simulate" },
      { policy_id: "c", stage: "enforce" },
    ] as PolicyEvidence[];
    const incidents = [
      { status: "new", sla_due_at: hoursAgo(1) },
      { status: "investigating" },
      { status: "resolved", sla_due_at: hoursAgo(9) },
    ] as Incident[];
    const without = posture({
      summary: { bundle_version: 5 },
      devices: [device({}), device({ BundleVersion: 1 })],
      evidence,
      enabledPolicyIds: new Set(["a", "b"]),
      incidents,
      now: NOW,
    });
    expect(without.map((c) => c.id)).toEqual(["devices", "policies", "sla"]);
    expect(without[0]).toMatchObject({ value: "1", percent: 50 });
    expect(without[0]!.sub).toMatch(/^of 2 in the fleet · /);
    // The devices in Enforce mode not read yet: the policies' own figure,
    // and the card says the scale is missing rather than score it.
    expect(without[1]).toMatchObject({ value: "1 of 2" });
    expect(without[1]!.percent).toBeUndefined();
    expect(without[1]!.sub).toBe(
      "1 of 2 set to enforce · devices in Enforce mode not read yet",
    );
    expect(without[2]).toMatchObject({
      value: "1 of 2",
      href: "/incidents?overdue=1",
    });

    const withPatches = posture({
      summary: { bundle_version: 5 },
      patches: compliance({ percent: 90, compliant: 9, total: 10, missing: 1 }),
      now: NOW,
    });
    expect(withPatches).toEqual([
      expect.objectContaining({ id: "patches", value: "90%", tone: "good" }),
    ]);
  });

  // The card shows the server's figure as it is: Home never recomputes it, so
  // it cannot drift from the Patches page header, which reads the same
  // endpoint (GET /api/v1/patch/compliance).
  it("reads the patch compliance figure the Patches page shows", () => {
    const c = compliance({
      percent: 33,
      compliant: 2,
      total: 6,
      missing: 1,
      unknown: 3,
      not_reporting: 1,
      kev_outstanding: 1,
    });
    const card = patchCard(c);
    expect(card).toMatchObject({
      id: "patches",
      percent: 33,
      value: "33%",
      tone: "critical",
      href: "/patches/needed",
    });
    // Silent devices are named, not hidden in the percentage.
    expect(card.sub).toBe(
      "1 missing an approved patch · 3 not confirmed · 1 known-exploited fix outstanding",
    );
    expect(complianceHeadline(c)).toBe("33% fully patched");
    expect(patchCard(compliance({ percent: null, total: 0 }))).toMatchObject({
      value: "No devices",
      tone: "neutral",
      percent: undefined,
    });
    expect(
      patchCard(compliance({ percent: 100, compliant: 4, total: 4 })).sub,
    ).toBe("all 4 devices have every approved patch");
  });

  // O1 (round 4): a policy only enforces where a device is set to Enforce.
  it("scales Policies enforcing by the devices checking in set to Enforce", () => {
    // The seed: 4 of 4 in the Enforce stage, all 14 devices in Monitor.
    expect(
      policiesCard({
        enabled: 4,
        enforcing: 4,
        devices: { enforcing: 0, live: 14 },
      }),
    ).toMatchObject({
      value: "0%",
      percent: 0,
      sub: "4 of 4 set to enforce · 0 of 14 devices enforcing",
      href: "/policies",
      tone: "neutral",
      hint: POLICIES_HINT,
    });
    expect(
      policiesCard({
        enabled: 4,
        enforcing: 2,
        devices: { enforcing: 5, live: 10 },
      }),
    ).toMatchObject({ value: "25%", percent: 25, tone: "critical" });
    expect(
      policiesCard({
        enabled: 3,
        enforcing: 3,
        devices: { enforcing: 7, live: 7 },
      }),
    ).toMatchObject({ value: "100%", percent: 100, tone: "good" });
    expect(
      policiesCard({
        enabled: 2,
        enforcing: 2,
        devices: { enforcing: 0, live: 0 },
      }).sub,
    ).toBe("2 of 2 set to enforce · no device checking in");
    // Through posture(), from GET /home's counts.
    const [card] = posture({
      summary: { bundle_version: 5 },
      evidence: [{ policy_id: "a", stage: "enforce" }] as PolicyEvidence[],
      enabledPolicyIds: new Set(["a"]),
      devicesEnforcing: { enforcing: 1, live: 1 },
      now: NOW,
    });
    expect(card).toMatchObject({
      id: "policies",
      value: "100%",
      sub: "1 of 1 set to enforce · 1 of 1 device enforcing",
    });
  });

  it("points an empty workspace at its first step", () => {
    const [devices, policies] = posture({
      summary: { bundle_version: 0 },
      devices: [],
      evidence: [],
      enabledPolicyIds: new Set(),
      now: NOW,
    });
    expect(devices).toMatchObject({ href: "/devices/add", tone: "neutral" });
    expect(policies).toMatchObject({ href: "/welcome?step=protect" });
  });
});

describe("Home's one denominator (CL-1b)", () => {
  const counts = {
    live: 11,
    protected: 9,
    enforcing: 9,
    monitoring: 2,
    offline: 2,
    quarantined: 1,
    no_policies: 0,
    os_cannot_block: 0,
    emergency_stop: 0,
    uninstalled: 1,
  };

  it("leaves an uninstalled device out of the fleet, reporting and protected", () => {
    // 14 rows: 11 live, 2 offline, 1 uninstalled.
    expect(fleetFigures(counts)).toEqual({
      fleet: 13,
      reporting: 11,
      protected: 9,
      offline: 2,
      quarantined: 1,
    });
    // The same device uninstalled or never enrolled: the figures are equal.
    expect(fleetFigures({ ...counts, uninstalled: 0 })).toEqual(
      fleetFigures(counts),
    );
  });

  it("puts the protected card over that same fleet", () => {
    const [card] = posture({
      summary: { bundle_version: 3 },
      protected: fleetFigures(counts),
      now: new Date(),
    });
    expect(card!.value).toBe("9");
    expect(card!.sub).toMatch(/^of 13 in the fleet/);
    expect(card!.percent).toBe(69);
  });

  it("shows an empty fleet as none yet, even with an uninstalled device", () => {
    const [card] = posture({
      summary: { bundle_version: 3 },
      protected: fleetFigures({
        ...counts,
        live: 0,
        protected: 0,
        offline: 0,
        uninstalled: 1,
      }),
      now: new Date(),
    });
    expect(card!.value).toBe("None yet");
  });

  it("captions the figure with its fleet, offline and long-unseen devices", () => {
    // 11 live, 2 offline (1 of them quarantined), 1 uninstalled: 13 in the fleet.
    const [card] = posture({
      summary: { bundle_version: 3 },
      protected: fleetFigures(counts),
      now: new Date(),
    });
    expect(card!.sub).toBe(
      "of 13 in the fleet · 2 offline · 1 not seen in 60 d",
    );
    expect(card!.hint).toMatch(/Uninstalled devices are left out/);
  });

  it("drops a zero part from the caption", () => {
    expect(fleetCaption(fleetFigures({ ...counts, quarantined: 0 }))).toBe(
      "of 13 in the fleet · 2 offline",
    );
    expect(
      fleetCaption(fleetFigures({ ...counts, offline: 0, quarantined: 0 })),
    ).toBe("of 11 in the fleet");
  });
});
