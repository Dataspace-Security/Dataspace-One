import { describe, expect, it } from "vitest";
import {
  extensionInstallWords,
  protectionItems,
  type DeviceProtection,
} from "./coverage";

// Named for what it tests rather than coverage.test.ts, which .gitignore's
// "coverage.*" rule would silently leave out of the repository.

function device(
  extension: Partial<DeviceProtection["extension"]>,
  gaps: DeviceProtection["gaps"] = [],
): DeviceProtection {
  return {
    device: {
      id: "d1",
      hostname: "pune-07",
      os: "windows",
      retired: false,
      quarantined: false,
    },
    policy: {
      running: 1,
      due: 1,
      latest: 1,
      scope: "All devices",
      ring: 2,
      ring_name: "broad",
      waiting_on_ring: false,
    },
    enforcement: {
      mode: "monitor",
      hook_attached: false,
      can_block: false,
      emergency_stop: false,
    },
    extension: {
      reporting: false,
      browsers: ["Chrome"],
      inventory_reported: true,
      ...extension,
    },
    content: { running: 0, distributing: 0, rejected: false },
    health: {
      reported: true,
      last_seen_at: "2026-11-24T10:00:00Z",
      enrolled_at: "2026-11-01T10:00:00Z",
      spool_depth: 0,
      spool_bytes: 0,
      events_dropped: 0,
      crashes: 0,
      verdict_timeouts: 0,
      user_mode: false,
      insecure_transport: false,
    },
    gaps,
    silent_hours: 24,
    applies: {
      bundle_version: 1,
      source: "running",
      contents_recorded: true,
      policies: [],
    },
  };
}

function extensionItem(p: DeviceProtection) {
  return protectionItems(p, new Date("2026-11-24T10:05:00Z")).find(
    (i) => i.key === "extension",
  )!;
}

describe("a spool that cannot accept another event", () => {
  it("says the queue is still there", () => {
    const p = device({});
    p.health.spool_depth = 40;
    p.health.spool_blocked = true;
    const item = protectionItems(p, new Date("2026-11-24T10:05:00Z")).find(
      (i) => i.key === "delivery",
    );
    expect(item?.value).toBe("40 queued, cannot accept another");
    expect(item?.tone).toBe("warning");
    expect(item?.note).toContain("Nothing was deleted");
  });
});

describe("the browser extension's install state", () => {
  it("says which browsers have the policy and the native host", () => {
    const p = device({
      install: {
        policy: ["chrome", "edge"],
        native_host: ["brave", "chrome", "chromium", "edge"],
        managed: "no",
      },
    });
    expect(extensionInstallWords(p)).toBe(
      "Install policy: Chrome and Edge. Native host: Brave, Chrome, Chromium and Edge.",
    );
    expect(extensionItem(p).note).toContain("Install policy: Chrome and Edge.");
  });

  it("says a per-user install cannot write policy", () => {
    expect(
      extensionInstallWords(
        device({ install: { native_host: ["chrome"], user_scope: true } }),
      ),
    ).toBe(
      "Install policy: none (a per-user install cannot write it). Native host: Chrome.",
    );
  });

  it("says nothing for an agent that does not report it", () => {
    const p = device({});
    expect(extensionInstallWords(p)).toBeUndefined();
    expect(extensionItem(p).note).toBe(
      "Uploads and pastes in the browser are not inspected on this machine.",
    );
  });

  // The server's gap carries the reason; the item shows it as the fix.
  it("shows the unmanaged-Windows hint as the fix when the extension is silent", () => {
    const fix =
      "Not domain/MDM-managed: Chrome ignores off-store force-install (and so does Edge), so the policy for Chrome and Edge has no effect on this machine. Use the Chrome Web Store listing (pending) or enrol the machine (Active Directory, Entra ID, Intune or Chrome Browser Cloud Management).";
    const p = device(
      {
        install: {
          policy: ["chrome", "edge"],
          native_host: ["chrome"],
          managed: "no",
        },
      },
      [
        {
          kind: "extension_missing",
          severity: "warning",
          title: "Browser extension not reporting",
          detail: "",
          fix,
        },
      ],
    );
    const item = extensionItem(p);
    expect(item.value).toBe("Not reporting");
    expect(item.fix).toBe(fix);
  });

  it("keeps the setup line when the extension is reporting", () => {
    const item = extensionItem(
      device({
        reporting: true,
        install: { policy: ["chrome"], native_host: ["chrome"] },
      }),
    );
    expect(item.value).toBe("Reporting");
    expect(item.note).toBe("Install policy: Chrome. Native host: Chrome.");
  });
});
