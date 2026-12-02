import { describe, expect, it } from "vitest";
import {
  agentPromoteImpact,
  agentRingRows,
  agentUpdateState,
  compareVersions,
  deviceUpdateLine,
  managedFor,
  notSeenRingNote,
  startableVersions,
  updateStateLabel,
  updateStateTone,
  type AgentUpdateAssessment,
  type AgentUpdateStatus,
  type DeviceAgentUpdate,
} from "./agentUpdate";

const ring = (
  n: number,
  name: string,
  target: string,
  versions: [string, number][],
) => ({
  ring: n,
  name,
  devices: versions.reduce((s, [, d]) => s + d, 0),
  target,
  versions: versions.map(([version, devices]) => ({
    ring: n,
    version,
    devices,
  })),
});

const status = (s: Partial<AgentUpdateStatus> = {}): AgentUpdateStatus => ({
  configured: true,
  releases: [],
  general_version: "1.1.0",
  recent: [],
  rings: [],
  states: [],
  ...s,
});

describe("versions", () => {
  it("orders dotted numbers as numbers", () => {
    const sorted = ["1.10.0", "1.9.2", "v1.2.0", "1.2.0-rc1"].sort(
      compareVersions,
    );
    expect(sorted).toEqual(["v1.2.0", "1.2.0-rc1", "1.9.2", "1.10.0"]);
    expect(compareVersions("1.2.0", "1.2.0")).toBe(0);
  });

  it("offers newer releases, newest first, never what every ring already has", () => {
    const s = status({
      general_version: "1.1.0",
      releases: [
        { version: "1.0.0", platforms: [] },
        { version: "1.1.0", platforms: [] },
        { version: "1.3.0", platforms: [] },
        { version: "1.2.0", platforms: [] },
      ],
      rings: [ring(0, "pilot", "1.1.0", []), ring(4, "general", "1.1.0", [])],
    });
    expect(startableVersions(s)).toEqual(["1.3.0", "1.2.0"]);
    // Before any update reached the general ring, the fleet's version can
    // still be offered (to finish a fleet that is partly on it).
    expect(
      startableVersions({
        ...s,
        rings: [ring(0, "pilot", "", []), ring(4, "general", "", [])],
      }),
    ).toEqual(["1.3.0", "1.2.0", "1.1.0"]);
  });
});

describe("rings", () => {
  it("counts each ring on its offered version, and lists what it runs", () => {
    const rows = agentRingRows(
      status({
        rings: [
          ring(0, "pilot", "1.2.0", [
            ["1.2.0", 3],
            ["1.1.0", 1],
          ]),
          ring(1, "canary", "", [
            ["1.1.0", 5],
            ["", 1],
          ]),
          ring(2, "early", "", []),
        ],
      }),
    );
    expect(rows[0]).toMatchObject({
      name: "pilot",
      target: "1.2.0",
      onTarget: 3,
      devices: 4,
      percent: 75,
      versions: "3 on 1.2.0 · 1 on 1.1.0",
    });
    expect(rows[1]).toMatchObject({
      target: "",
      onTarget: 0,
      versions: "5 on 1.1.0 · 1 not reported",
    });
    expect(rows[2]).toMatchObject({ percent: 0, versions: "no devices" });
  });

  it("counts the devices a package manager updates, per version", () => {
    const s = status({
      states: [
        { state: "managed", target: "1.2.0", devices: 4 },
        { state: "managed", target: "1.1.0", devices: 2 },
        { state: "failed", target: "1.2.0", devices: 1 },
      ],
    });
    expect(managedFor(s, "1.2.0")).toBe(4);
    expect(managedFor(s, "1.3.0")).toBe(0);
  });
});

describe("states", () => {
  it("says a package install is updated by its package manager, not failed", () => {
    expect(updateStateLabel("managed")).toBe("updated by package manager");
    expect(updateStateTone("managed")).toBe("neutral");
    expect(updateStateTone("failed")).toBe("critical");
    expect(updateStateLabel(undefined)).toBe("no update offered yet");
  });

  it("tells one device's story in a line", () => {
    const d = (x: Partial<DeviceAgentUpdate>): DeviceAgentUpdate => ({
      agent_version: "1.1.0",
      ring: 1,
      ring_name: "canary",
      ...x,
    });
    expect(deviceUpdateLine(d({}))).toBe(
      "Running 1.1.0. No agent update has reached the canary ring.",
    );
    expect(deviceUpdateLine(d({ offered: "1.1.0" }))).toBe(
      "Running 1.1.0, the version its ring is offered.",
    );
    expect(
      deviceUpdateLine(
        d({ offered: "1.2.0", state: "managed", target: "1.2.0" }),
      ),
    ).toMatch(
      /updated by package manager, so it takes it from your package repository/,
    );
    expect(
      deviceUpdateLine(
        d({ offered: "1.2.0", state: "downloading", target: "1.2.0" }),
      ),
    ).toBe("Running 1.1.0. Its ring is offered 1.2.0: downloading.");
    expect(deviceUpdateLine(d({ agent_version: "" }))).toMatch(
      /^No version reported yet/,
    );
  });

  it("reads an assessment the way a bundle rollout's reads", () => {
    const a = (x: Partial<AgentUpdateAssessment>): AgentUpdateAssessment => ({
      ring: 0,
      health: {
        ring: 0,
        devices: 0,
        on_version: 0,
        updating: 0,
        failed: 0,
        silent: 0,
        refused: 0,
        crashed_devices: 0,
        total_crashes: 0,
        verdict_timeouts: 0,
        others: 0,
        others_crashed: 0,
      },
      promote: false,
      unhealthy: false,
      soaked: false,
      soak_ends_at: "",
      awaiting_approval: false,
      reason: "soaking for another 40m0s",
      ...x,
    });
    expect(agentUpdateState(undefined).tone).toBe("info");
    expect(
      agentUpdateState(a({ unhealthy: true, reason: "3 of 4 failed" })),
    ).toMatchObject({
      tone: "error",
    });
    expect(
      agentUpdateState(
        a({
          promote: true,
          awaiting_approval: true,
          reason: "3 healthy — waiting for someone to widen it",
        }),
      ).text,
    ).toMatch(
      /^Ready for the next ring: 3 healthy\. This is a cautious update/,
    );
    expect(
      agentUpdateState(a({ promote: true, reason: "3 healthy" })).text,
    ).toBe("Ready to widen: 3 healthy.");
    expect(agentUpdateState(a({})).text).toBe(
      "Waiting: soaking for another 40m0s.",
    );
  });
});

describe("devices the rings leave out", () => {
  it("says how many devices not seen for 60 days are not counted, and says nothing when none are", () => {
    expect(notSeenRingNote({ not_seen_devices: 2 })).toBe(
      "2 devices not seen for 60 days are not counted in the rings; they rejoin, and are offered the update, when they check in again.",
    );
    expect(notSeenRingNote({ not_seen_devices: 1 })).toMatch(
      /^1 device not seen for 60 days is not counted/,
    );
    expect(notSeenRingNote({ not_seen_devices: 0 })).toBeUndefined();
    expect(notSeenRingNote({})).toBeUndefined();
  });
});

describe("agent promote confirmation", () => {
  const rings = [
    { ring: 0, name: "pilot", devices: 2, target: "1.2.0", versions: [] },
    { ring: 1, name: "canary", devices: 3, target: "", versions: [] },
    { ring: 2, name: "early", devices: 0, target: "", versions: [] },
  ];
  const row = {
    id: "u",
    version: "1.2.0",
    rollback: false,
    ring: 0,
    ring_name: "pilot",
    status: "rolling",
    speed: "standard",
    auto_promote: true,
    started_at: "",
    ring_entered_at: "",
    files: {},
    rollback_to: "1.1.0",
    assessment: {
      ring: 0,
      health: {
        ring: 0,
        devices: 2,
        on_version: 2,
        updating: 0,
        failed: 0,
        silent: 0,
        refused: 0,
        crashed_devices: 0,
        total_crashes: 0,
        verdict_timeouts: 0,
        others: 0,
        others_crashed: 0,
      },
      promote: false,
      unhealthy: false,
      soaked: false,
      soak_ends_at: "",
      awaiting_approval: false,
      reason: "",
    },
  } as never;

  it("names the ring, the devices it offers it to, the evidence and the way back", () => {
    const i = agentPromoteImpact(rings, row);
    expect(i.title).toBe("Promote agent 1.2.0 to the canary ring?");
    expect(i.body).toContain("3 devices are in that ring");
    expect(i.body).toContain("2 of 2 devices run 1.2.0");
    expect(i.body).toContain("its soak is not over");
    expect(i.body).toContain("offers 1.1.0 to every ring again");
    expect(i.confirmLabel).toBe("Promote to canary");
  });

  it("says a forced promote is an override, and names every ring for promote all", () => {
    expect(agentPromoteImpact(rings, row, { force: true }).body).toContain(
      "recorded as an override",
    );
    const all = agentPromoteImpact(rings, row, { all: true });
    expect(all.title).toBe("Promote agent 1.2.0 through every remaining ring?");
    expect(all.body).toContain("through the canary, early rings");
  });
});
