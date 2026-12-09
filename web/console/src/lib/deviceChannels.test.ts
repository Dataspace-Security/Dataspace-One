import { describe, expect, it } from "vitest";
import type { DeviceProtection } from "./coverage";
import { deviceChannels, osKey } from "./deviceChannels";

function prot(over: {
  os?: string;
  mode?: string;
  can_block?: boolean;
  emergency_stop?: boolean;
  reporting?: boolean;
}): DeviceProtection {
  return {
    device: {
      id: "d",
      hostname: "h",
      os: over.os ?? "windows",
      retired: false,
      quarantined: false,
    },
    enforcement: {
      mode: over.mode ?? "enforce",
      hook_attached: !!over.can_block,
      can_block: over.can_block ?? true,
      emergency_stop: !!over.emergency_stop,
    },
    extension: {
      reporting: over.reporting ?? true,
      browsers: [],
      inventory_reported: true,
    },
  } as unknown as DeviceProtection;
}

const chips = (p: DeviceProtection) =>
  Object.fromEntries(deviceChannels(p).map((r) => [r.key, r.chip]));

describe("channels on this PC", () => {
  it("maps reported systems onto the enforcement table", () => {
    expect(osKey("Windows")).toBe("windows");
    expect(osKey("darwin")).toBe("macos");
    expect(osKey("linux")).toBe("linux");
    expect(osKey("plan9")).toBeUndefined();
  });

  it("reads Windows in enforce: the browser and the print gate block, file channels record", () => {
    expect(chips(prot({}))).toEqual({
      browser: "Can block",
      email: "Can block",
      cloud: "Records only",
      usb: "Records only",
      print: "Can block",
    });
    // The print gate is user mode: it holds jobs without the kernel hook.
    expect(chips(prot({ can_block: false })).print).toBe("Can block");
  });

  it("lets Linux block USB only with the hook attached", () => {
    expect(chips(prot({ os: "linux" })).usb).toBe("Can block");
    expect(chips(prot({ os: "linux", can_block: false })).usb).toBe(
      "Records only",
    );
    expect(chips(prot({ os: "linux" })).print).toBe("Can block");
  });

  it("blocks nothing in monitor mode or under the emergency stop", () => {
    for (const p of [
      prot({ mode: "monitor" }),
      prot({ emergency_stop: true }),
    ]) {
      expect(Object.values(chips(p))).not.toContain("Can block");
    }
  });

  it("says the browser rows are not watched without the extension", () => {
    const c = chips(prot({ reporting: false }));
    expect(c.browser).toBe("Not watched");
    expect(c.email).toBe("Not watched");
    expect(c.usb).toBe("Records only");
  });

  it("gives every row a tooltip", () => {
    for (const r of deviceChannels(prot({ os: "macos" })))
      expect(r.hint).not.toBe("");
  });
});
