import { describe, expect, it } from "vitest";
import type { RingSummary, RollingRollout } from "./api";
import { promoteImpact } from "./rolloutPromote";

const rings: RingSummary[] = [
  { ring: 0, name: "pilot", devices: 2, pinned: 2 },
  { ring: 1, name: "canary", devices: 3, pinned: 0 },
  { ring: 2, name: "early", devices: 0, pinned: 0 },
  { ring: 3, name: "broad", devices: 8, pinned: 0 },
  { ring: 4, name: "general", devices: 4, pinned: 0 },
];

const row = {
  id: "r",
  bundle_id: "b",
  bundle_version: 5,
  ring: 0,
  ring_name: "pilot",
  status: "rolling",
  rollback_to: 4,
  started_at: "",
  ring_entered_at: "",
  auto_promote: true,
  assessment: {
    ring: 0,
    health: {
      ring: 0,
      devices: 2,
      reporting: 2,
      reporting_on_version: 1,
      on_version: 1,
      total_crashes: 0,
      crashed_devices: 0,
      verdict_timeouts: 0,
      max_rss_bytes: 0,
      avg_cpu_percent: 0,
    },
    promote: false,
    reason: "",
    soaked: false,
    reporting_needed: 2,
  },
} as RollingRollout;

describe("the Promote confirmation (FL-5)", () => {
  it("names the ring, its devices, the evidence and the rollback", () => {
    const p = promoteImpact(rings, row);
    expect(p.title).toBe("Promote bundle v5 to the canary ring?");
    expect(p.body).toContain(
      "3 devices are in that ring, and will be offered v5.",
    );
    expect(p.body).toContain(
      "1 of 2 devices reported on v5, none crashed, and its soak is not over.",
    );
    expect(p.body).toContain("You can roll it back");
    expect(p.body).toContain("v4's content");
    expect(p.confirmLabel).toBe("Promote to canary");
  });

  it("says an empty ring gives no evidence, and an empty target reaches nobody", () => {
    const empty = {
      ...row,
      ring: 1,
      ring_name: "canary",
      assessment: {
        ...row.assessment!,
        health: { ...row.assessment!.health, devices: 0 },
      },
    } as RollingRollout;
    const p = promoteImpact(rings, empty);
    expect(p.body).toContain("No device is in that ring yet");
    expect(p.body).toContain(
      "The canary ring has no devices, so there is no evidence from it.",
    );
  });

  it("through every ring: the rings, their devices, where it stops; and the first bundle has no rollback", () => {
    const p = promoteImpact(
      rings,
      { ...row, ring: 1, ring_name: "canary", rollback_to: undefined },
      { all: true },
    );
    expect(p.title).toBe("Promote bundle v5 through every remaining ring?");
    expect(p.body).toContain("through the early, broad, general rings");
    expect(p.body).toContain("12 devices are in those rings");
    expect(p.body).toContain("stops at the first ring");
    expect(p.body).toContain("no earlier version to roll back to");
  });

  it("a forced promote says it is recorded as an override", () => {
    const p = promoteImpact(rings, row, { force: true });
    expect(p.body).toContain("recorded as an override");
    expect(p.confirmLabel).toBe("Promote anyway");
  });

  it("a group's rollout does not claim the whole ring", () => {
    const p = promoteImpact(rings, { ...row, device_group_id: "g" });
    expect(p.body).toContain("across the fleet; this group's are offered v5");
  });
});
