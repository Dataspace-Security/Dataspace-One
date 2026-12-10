import { describe, expect, it } from "vitest";
import {
  canIgnoreWindow,
  countsSummary,
  deadlineText,
  downloadPercent,
  installableCount,
  isInstallable,
  localToRFC3339,
  overdueCount,
  parseRings,
  prestageStateLabel,
  prestageStateTone,
  rolloutActions,
  targetFailureLine,
  targetStateLabel,
  targetStateTone,
  vendorSignatureLabel,
  vendorSignatureTone,
} from "./patch";

const now = new Date("2026-10-01T09:00:00Z");

describe("targetFailureLine", () => {
  it("names the class, the agent text, and the recovery limit", () => {
    expect(
      targetFailureLine(
        "failed",
        "package hash mismatch",
        "no uninstall command",
      ),
    ).toBe("Hash. package hash mismatch Recovery: no uninstall command");
  });
  it("does not leave a failed row blank", () => {
    expect(targetFailureLine("failed", "", "")).toBe(
      "No reason reported. The agent did not report a reason. Recovery: this package can be rolled back.",
    );
  });
  it("says nothing for a device that is still installing", () => {
    expect(targetFailureLine("installing", "", "")).toBeUndefined();
  });
});

describe("targetStateLabel and targetStateTone", () => {
  it("words the two-phase states", () => {
    expect(targetStateLabel("staged")).toBe("Staged");
    expect(targetStateLabel("pending_reboot")).toBe("Waiting for reboot");
  });
  it("treats the legacy downloaded state as staged", () => {
    expect(targetStateLabel("downloaded")).toBe("Staged");
    expect(targetStateTone("downloaded")).toBe("info");
  });
  it("colours outcomes", () => {
    expect(targetStateTone("installed")).toBe("good");
    expect(targetStateTone("failed")).toBe("critical");
    expect(targetStateTone("deferred")).toBe("warning");
  });
  it("passes an unknown state through readably", () => {
    expect(targetStateLabel("some_new_state")).toBe("some new state");
    expect(targetStateLabel("")).toBe("Unknown");
  });
});

describe("deadlineText", () => {
  it("says so when there is no deadline", () => {
    expect(deadlineText("", false, now)).toBe("No deadline");
  });
  it("counts forward to a future deadline", () => {
    expect(deadlineText("2026-10-04T09:00:00Z", false, now)).toBe("Due in 3d");
    expect(deadlineText("2026-10-01T11:00:00Z", false, now)).toBe("Due in 2h");
  });
  it("flags an overdue target with how far", () => {
    expect(deadlineText("2026-10-01T07:00:00Z", true, now)).toBe(
      "Overdue by 2h",
    );
  });
  it("does not call a passed deadline overdue when the server did not", () => {
    expect(deadlineText("2026-10-01T07:00:00Z", false, now)).toBe(
      "Passed 2h ago",
    );
  });
  it("survives a malformed value", () => {
    expect(deadlineText("not a date", false, now)).toBe("Invalid deadline");
  });
});

describe("downloadPercent", () => {
  it("rounds down and caps at 100", () => {
    expect(downloadPercent(1, 3)).toBe(33);
    expect(downloadPercent(5, 3)).toBe(100);
  });
  it("is undefined when the size is unknown", () => {
    expect(downloadPercent(10, 0)).toBeUndefined();
  });
});

describe("install-now eligibility", () => {
  const targets = [
    { state: "staged", overdue: true },
    { state: "deferred", overdue: false },
    { state: "downloaded", overdue: false },
    { state: "downloading", overdue: false },
    { state: "installed", overdue: false },
  ];
  it("only staged and deferred targets qualify", () => {
    expect(isInstallable({ state: "downloading" })).toBe(false);
    expect(isInstallable({ state: "pending" })).toBe(false);
    expect(installableCount(targets)).toBe(3);
  });
  it("counts overdue targets", () => {
    expect(overdueCount(targets)).toBe(1);
  });
  it("offers the window override only when the deployment allows it", () => {
    expect(canIgnoreWindow({ ignore_windows: true })).toBe(true);
    expect(canIgnoreWindow({ ignore_windows: false })).toBe(false);
  });
});

describe("vendor signature wording", () => {
  it("does not call an unverified signature valid", () => {
    expect(vendorSignatureLabel({ status: "unverified", signer: "" })).toBe(
      "Not verified",
    );
    expect(vendorSignatureTone("unverified")).toBe("warning");
  });
  it("names the verified signer", () => {
    expect(vendorSignatureLabel({ status: "valid", signer: "Contoso" })).toBe(
      "Valid, signed by Contoso",
    );
    expect(vendorSignatureTone("valid")).toBe("good");
    expect(vendorSignatureTone("invalid")).toBe("critical");
  });
});

describe("countsSummary", () => {
  it("lists non-zero counts in pipeline order", () => {
    expect(
      countsSummary({ failed: 1, staged: 3, pending: 0, installed: 2 }),
    ).toBe("3 staged, 2 installed, 1 failed");
  });
  it("is empty without counts", () => {
    expect(countsSummary(undefined)).toBe("");
  });
});

describe("parseRings", () => {
  it("reads name and groups, skipping blank lines", () => {
    expect(parseRings("Pilot: it, qa\n\nAll: everyone")).toEqual([
      { name: "Pilot", groups: ["it", "qa"] },
      { name: "All", groups: ["everyone"] },
    ]);
  });
  it("names a bare line's ring after its group", () => {
    expect(parseRings("finance")).toEqual([
      { name: "finance", groups: ["finance"] },
    ]);
  });
  it("drops a ring with no name", () => {
    expect(parseRings(": a")).toEqual([]);
  });
});

describe("localToRFC3339", () => {
  it("is empty for empty or invalid input", () => {
    expect(localToRFC3339("")).toBe("");
    expect(localToRFC3339("nope")).toBe("");
  });
  it("produces an RFC 3339 UTC timestamp", () => {
    expect(localToRFC3339("2026-10-01T09:00")).toMatch(
      /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/,
    );
  });
});

// Regression: the Deploy page offered New deployment, Details and Install
// staged now -- and nothing to pause, resume, cancel or advance a rollout, so
// one that was going wrong could only be stopped with a raw API call.
describe("rolloutActions", () => {
  const rings = [{}, {}, {}];
  const names = (d: Parameters<typeof rolloutActions>[0]) =>
    rolloutActions(d).map((a) => a.action);

  it("offers pause, advance and cancel on an active deployment", () => {
    expect(names({ state: "active", current_ring: 0, rings })).toEqual([
      "pause",
      "advance",
      "cancel",
    ]);
  });

  it("offers advance through all remaining rings once the first ring passed", () => {
    expect(names({ state: "active", current_ring: 1, rings })).toEqual([
      "pause",
      "advance",
      "advance-all",
      "cancel",
    ]);
  });

  it("stops offering advance on the last ring", () => {
    expect(names({ state: "active", current_ring: 2, rings })).toEqual([
      "pause",
      "cancel",
    ]);
  });

  it("offers resume and cancel on a paused one", () => {
    expect(names({ state: "paused", current_ring: 1, rings })).toEqual([
      "resume",
      "cancel",
    ]);
  });

  it("lets a deployment still awaiting approval be cancelled, only", () => {
    expect(
      names({ state: "pending_approval", current_ring: 0, rings }),
    ).toEqual(["cancel"]);
  });

  it("offers nothing once a deployment is over", () => {
    for (const state of ["completed", "cancelled", "rejected", "failed"]) {
      expect(names({ state, current_ring: 0, rings })).toEqual([]);
    }
  });

  it("asks for a reason on everything but advance", () => {
    const byAction = Object.fromEntries(
      rolloutActions({ state: "active", current_ring: 0, rings }).map((a) => [
        a.action,
        a.needsReason,
      ]),
    );
    expect(byAction).toEqual({ pause: true, advance: false, cancel: true });
  });
});

describe("prestageStateLabel and prestageStateTone", () => {
  it("says a downloaded package is waiting for approval", () => {
    expect(prestageStateLabel("downloaded", true)).toBe(
      "Downloaded — waiting for approval",
    );
    expect(prestageStateTone("downloaded")).toBe("good");
  });
  it("shows download progress and the states around it", () => {
    expect(prestageStateLabel("downloading", true, 50, 200)).toBe(
      "Downloading 25%",
    );
    expect(prestageStateLabel("downloading", true)).toBe("Downloading");
    expect(prestageStateLabel("pending", false)).toBe("Waiting for the device");
    expect(prestageStateLabel("pending", true)).toBe("Download starting");
    expect(prestageStateLabel("failed", true)).toBe("Download failed");
    expect(prestageStateTone("failed")).toBe("critical");
    expect(prestageStateLabel("discarded", true)).toBe("Discarded");
  });
});
