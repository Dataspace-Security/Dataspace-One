import { describe, expect, it } from "vitest";
import {
  describeDeviceInfo,
  deviceActions,
  isUninstalled,
  liveQuarantined,
  nextMenuIndex,
  uptimeText,
} from "./deviceActions";

const active = { RetiredAt: null, RolloutRing: 3 };
const pilot = { RetiredAt: null, RolloutRing: 0 };
const retired = { RetiredAt: "2026-09-01T00:00:00Z", RolloutRing: 3 };

const ids = (items: { id: string }[]) => items.map((i) => i.id);

describe("deviceActions", () => {
  it("gives an administrator the full set on a live machine", () => {
    expect(ids(deviceActions(active, "admin"))).toEqual([
      "details",
      "copy-id",
      "query",
      "pilot",
      "revoke",
      "remove-agent",
      "retire",
    ]);
    expect(ids(deviceActions(active, "owner"))).toEqual(
      ids(deviceActions(active, "admin")),
    );
  });

  it("marks the destructive items and separates them", () => {
    const items = deviceActions(active, "admin");
    const retire = items.find((i) => i.id === "retire");
    const revoke = items.find((i) => i.id === "revoke");
    expect(retire?.danger).toBe(true);
    expect(items.find((i) => i.id === "remove-agent")?.danger).toBe(true);
    expect(revoke?.dividerBefore).toBe(true);
    expect(items.find((i) => i.id === "query")?.danger).toBeUndefined();
  });

  it("does not offer uninstall once the agent has reported it left", () => {
    expect(
      ids(
        deviceActions(
          {
            RetiredAt: null,
            UninstalledAt: "2026-12-02T00:00:00Z",
            RolloutRing: 3,
          },
          "admin",
        ),
      ),
    ).not.toContain("remove-agent");
  });

  it("offers only reinstate on a retired machine", () => {
    expect(ids(deviceActions(retired, "admin"))).toEqual([
      "details",
      "copy-id",
      "reinstate",
    ]);
    // Nothing to query and nothing to reinstate for a non-admin.
    expect(ids(deviceActions(retired, "analyst"))).toEqual([
      "details",
      "copy-id",
    ]);
  });

  it("lets an analyst read and query, never retire", () => {
    expect(ids(deviceActions(active, "analyst"))).toEqual([
      "details",
      "copy-id",
      "query",
    ]);
  });

  it("gives an auditor only the read items", () => {
    expect(ids(deviceActions(active, "auditor"))).toEqual([
      "details",
      "copy-id",
    ]);
  });

  it("flips the pilot label with the ring", () => {
    expect(
      deviceActions(active, "admin").find((i) => i.id === "pilot")?.label,
    ).toBe("Make a pilot machine");
    expect(
      deviceActions(pilot, "admin").find((i) => i.id === "pilot")?.label,
    ).toBe("Remove from pilot");
  });
});

describe("nextMenuIndex", () => {
  it("moves with the arrows and wraps", () => {
    expect(nextMenuIndex("ArrowDown", -1, 3)).toBe(0);
    expect(nextMenuIndex("ArrowDown", 2, 3)).toBe(0);
    expect(nextMenuIndex("ArrowUp", 0, 3)).toBe(2);
    expect(nextMenuIndex("ArrowUp", -1, 3)).toBe(2);
    expect(nextMenuIndex("Home", 2, 3)).toBe(0);
    expect(nextMenuIndex("End", 0, 3)).toBe(2);
  });

  it("ignores other keys and an empty menu", () => {
    expect(nextMenuIndex("Enter", 1, 3)).toBeUndefined();
    expect(nextMenuIndex("ArrowDown", 0, 0)).toBeUndefined();
  });
});

describe("liveQuarantined", () => {
  const fleet = [
    { ID: "a", RetiredAt: null },
    { ID: "b", RetiredAt: null },
    { ID: "c", RetiredAt: "2026-11-11T10:00:00Z" },
  ];

  // Regression: the Devices page said "2 quarantined" and warned that 2
  // devices had not checked in, while the dashboard said 1 -- the second was
  // a machine retired while quarantined.
  it("leaves out a machine that was retired while quarantined", () => {
    expect(liveQuarantined(fleet, new Set(["b", "c"]))).toBe(1);
  });

  it("counts every quarantined machine still in the fleet", () => {
    expect(liveQuarantined(fleet, new Set(["a", "b"]))).toBe(2);
    expect(liveQuarantined(fleet, new Set())).toBe(0);
  });

  it("ignores a quarantined id that is not in the list", () => {
    expect(liveQuarantined(fleet, new Set(["zzz"]))).toBe(0);
  });
});

describe("describeDeviceInfo", () => {
  it("reads the agent's device_info answer as a sentence", () => {
    expect(
      describeDeviceInfo({
        os: "linux",
        mode: "monitor",
        hostname: "ACME-1",
        agent_version: "0.0.0-dev",
        bundle_version: 2,
        uptime_seconds: 680,
      }),
    ).toBe(
      "linux · monitor mode · agent 0.0.0-dev · policy bundle v2 · up 11 min",
    );
  });
  it("says so when no bundle has arrived", () => {
    expect(describeDeviceInfo({ bundle_version: 0 })).toContain(
      "no policy bundle yet",
    );
  });
  it("never hides a field it does not know", () => {
    expect(describeDeviceInfo({ os: "linux", gpu: "none" })).toBe(
      'linux · {"gpu":"none"}',
    );
  });
  it("falls back to JSON for anything that is not an object", () => {
    expect(describeDeviceInfo("odd")).toBe('"odd"');
    expect(describeDeviceInfo(null)).toBe("null");
  });
  it("formats uptime", () => {
    expect([30, 600, 7500, 7200, 200000].map(uptimeText)).toEqual([
      "30 s",
      "10 min",
      "2 h 5 min",
      "2 h",
      "2 d 7 h",
    ]);
  });
});

describe("isUninstalled", () => {
  it("is true only for a tombstoned device that is not retired", () => {
    expect(
      isUninstalled({ UninstalledAt: "2026-11-26T10:00:00Z", RetiredAt: null }),
    ).toBe(true);
    expect(isUninstalled({ UninstalledAt: null, RetiredAt: null })).toBe(false);
    expect(isUninstalled({ UninstalledAt: undefined })).toBe(false);
    // A retired machine is shown as retired, whatever else it reported.
    expect(
      isUninstalled({
        UninstalledAt: "2026-11-26T10:00:00Z",
        RetiredAt: "2026-11-26T11:00:00Z",
      }),
    ).toBe(false);
  });
});
