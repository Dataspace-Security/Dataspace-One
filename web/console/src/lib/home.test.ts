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
  isProtected,
  outdatedCount,
  packChannels,
  packPolicy,
  packPolicyName,
  packsToCreate,
  posture,
  showsChecklist,
} from "./home";

function state(
  done: Partial<Record<OnboardingStep["id"], boolean>>,
  over: Partial<OnboardingState> = {},
): OnboardingState {
  const ids: OnboardingStep["id"][] = [
    "install_agent",
    "publish_bundle",
    "first_event",
    "enforcement_mode",
    "invite_team",
    "siem_or_ticketing",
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

describe("checklist", () => {
  it("is the four first-run jobs in order, ticked by the server", () => {
    const steps = checklist(state({ install_agent: true }));
    expect(steps.map((s) => s.id)).toEqual([
      "add_devices",
      "switch_on",
      "test_event",
      "invite",
    ]);
    expect(steps.map((s) => s.done)).toEqual([true, false, false, false]);
    expect(steps[0]!.href).toBe("/devices/add");
    expect(steps[1]!.href).toBe("/welcome?step=protect");
  });

  it("shows until every step is done, never after a dismissal", () => {
    expect(showsChecklist(undefined)).toBe(false);
    expect(showsChecklist(state({}))).toBe(true);
    expect(showsChecklist(state({}, { dismissed: true }))).toBe(false);
    expect(
      showsChecklist(
        state({
          install_agent: true,
          publish_bundle: true,
          first_event: true,
          invite_team: true,
        }),
      ),
    ).toBe(false);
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
    expect(without[0]).toMatchObject({ value: "1 of 2", percent: 50 });
    expect(without[1]).toMatchObject({ value: "1 of 2" });
    expect(without[2]).toMatchObject({
      value: "1 of 2",
      href: "/incidents?overdue=1",
    });

    const withPatches = posture({
      summary: { bundle_version: 5 },
      patches: {
        needed: [],
        approved_packages: [],
        total_endpoints: 10,
        total_needed: 1,
        total_approved: 3,
        inventory_unreported: 0,
      },
      now: NOW,
    });
    expect(withPatches).toEqual([
      expect.objectContaining({ id: "patches", value: "90%", tone: "good" }),
    ]);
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
