import { describe, expect, it } from "vitest";
import {
  deviceTamperHeadline,
  hasUninstallCode,
  OS_PROTECTION,
  protectionConfirm,
  rotateConfirm,
  rotationComplete,
  rotationRows,
  tamperKindLabel,
  tamperKindTone,
  type DeviceTamper,
  type RotationProgress,
} from "./agentSecurity";

const progress = (p: Partial<RotationProgress> = {}): RotationProgress => ({
  devices: 10,
  renewed: 0,
  codes_current: 0,
  settings_current: 0,
  ...p,
});

const device = (d: Partial<DeviceTamper> = {}): DeviceTamper => ({
  tamper_protection: true,
  current_generation: 2,
  reported: true,
  state: {
    settings_seq: 4,
    code_generation: 2,
    tamper_protected: true,
    tamper_detected: false,
  },
  reports: [],
  ...d,
});

describe("what the switch says", () => {
  it("names every platform, with what it does not stop", () => {
    expect(OS_PROTECTION.map((p) => p.os)).toEqual([
      "Windows",
      "macOS",
      "Linux",
    ]);
    for (const p of OS_PROTECTION) {
      expect(p.does).toMatch(/code/);
      expect(p.doesNot.length).toBeGreaterThan(20);
    }
    expect(OS_PROTECTION[2]!.doesNot).toMatch(/systemctl stop/);
  });

  it("asks once, naming what each direction does", () => {
    expect(protectionConfirm(true).body).toMatch(/uninstall code/);
    expect(protectionConfirm(true).confirm).toBe("Turn on");
    expect(protectionConfirm(false).body).toMatch(/without a code/);
    expect(protectionConfirm(false).confirm).toBe("Turn off");
  });
});

describe("rotation", () => {
  it("names what it changes, and how it is applied", () => {
    const direct = rotateConfirm({
      approval_mode: "direct",
      progress: progress(),
    });
    expect(direct).toMatch(/codes already handed out stop working/);
    expect(direct).toMatch(/all 10 active devices/);
    expect(direct).toMatch(/cannot be undone/);
    const gated = rotateConfirm({
      approval_mode: "two_person",
      progress: progress({ devices: 1 }),
    });
    expect(gated).toMatch(/the 1 active device/);
    expect(gated).toMatch(/second person/);
  });

  it("counts renewed / total only once there has been a rotation", () => {
    expect(rotationRows(progress())).toEqual([]);
    const rows = rotationRows(
      progress({
        rotated_at: "2026-11-24T08:00:00Z",
        renewed: 4,
        codes_current: 5,
        settings_current: 10,
      }),
    );
    expect(rows.map((r) => [r.label, r.done, r.total, r.percent])).toEqual([
      ["Certificates renewed", 4, 10, 40],
      ["Uninstall codes current", 5, 10, 50],
      ["Signed settings current", 10, 10, 100],
    ]);
    expect(
      rotationRows(progress({ rotated_at: "x", devices: 0 }))[0]!.percent,
    ).toBe(100);
  });

  it("is complete when every active device has caught up", () => {
    const at = "2026-11-24T08:00:00Z";
    expect(rotationComplete(progress())).toBe(false);
    expect(
      rotationComplete(
        progress({
          rotated_at: at,
          renewed: 10,
          codes_current: 10,
          settings_current: 9,
        }),
      ),
    ).toBe(false);
    expect(
      rotationComplete(
        progress({
          rotated_at: at,
          renewed: 10,
          codes_current: 10,
          settings_current: 10,
        }),
      ),
    ).toBe(true);
  });
});

describe("reports", () => {
  it("reads each kind, and an authorised uninstall is not a warning", () => {
    expect(tamperKindLabel("config_tampered")).toBe("Settings file changed");
    expect(tamperKindLabel("something_new")).toBe("something new");
    expect(tamperKindTone("uninstall_authorized")).toBe("info");
    expect(tamperKindTone("uninstall_refused")).toBe("warning");
    expect(tamperKindTone("service_tampered")).toBe("critical");
    expect(tamperKindLabel("session_helper_missing")).toBe(
      "Clipboard helper not running",
    );
    expect(tamperKindTone("session_helper_missing")).toBe("warning");
  });
});

describe("one device", () => {
  it("leads with tampering, then protection, then whether it has caught up", () => {
    expect(
      deviceTamperHeadline(
        device({
          state: {
            ...device().state,
            tamper_detected: true,
            tamper_reason: "config.json edited",
          },
        }),
        "windows",
      ),
    ).toMatchObject({ tone: "critical", label: "Tampering detected" });
    expect(
      deviceTamperHeadline(device({ tamper_protection: false }), "linux").label,
    ).toBe("Not protected");
    expect(
      deviceTamperHeadline(device({ reported: false }), "linux").label,
    ).toBe("Not yet reported");
    expect(
      deviceTamperHeadline(device({ current_generation: 3 }), "linux").label,
    ).toBe("Catching up");
    const win = deviceTamperHeadline(device(), "windows");
    expect(win).toMatchObject({ tone: "good", label: "Protected" });
    expect(win.note).toMatch(/cannot stop or delete the service/);
    // Linux and macOS never report the service hardened, and are not
    // told off for it.
    const linux = deviceTamperHeadline(
      device({ state: { ...device().state, tamper_protected: false } }),
      "linux",
    );
    expect(linux.label).toBe("Protected");
    expect(linux.note).toMatch(/Root can still stop/);
  });

  it("has a code to show once the workspace has a key", () => {
    expect(hasUninstallCode({ current_generation: 0 })).toBe(false);
    expect(hasUninstallCode({ current_generation: 1 })).toBe(true);
  });
});
