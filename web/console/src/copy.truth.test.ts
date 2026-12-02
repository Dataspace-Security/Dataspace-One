import { beforeAll, describe, expect, it } from "vitest";
import { runTargetLabel, RUN_LIST_LIMIT } from "./pages/Scripts";

// Copy that has to say what the code and the server actually do (the
// e0ad329 review, U7–U18). Read as text: these are sentences, and the
// point is which sentence ships.
let read: (p: string) => string = () => "";
beforeAll(async () => {
  const fs = await import("node:" + "fs");
  read = (p) => fs.readFileSync(new URL(p, import.meta.url), "utf8") as string;
});

describe("copy that matches the product", () => {
  it("U7: a template opens switched off in Simulate, not in Monitor", () => {
    const src = read("./pages/Policies.tsx");
    expect(src).not.toContain(
      "it begins in Monitor and blocks nothing until you publish it",
    );
    expect(src).toContain("it opens switched off in Simulate");
  });

  it("U8: File integrity sends no hashes and no process", () => {
    const src = read("./pages/Fim.tsx");
    expect(src).not.toMatch(/hashes and the process/);
    expect(src).toContain("path, kind, count and times");
  });

  it("U9/U10: Esc is forwarded, and recording retention has no console control", () => {
    const src = read("./pages/RemoteSession.tsx");
    expect(src).not.toContain("Esc is never forwarded");
    expect(src).toContain("Esc included");
    expect(src).not.toContain("set under Security controls");
  });

  it("U11/U18: unattended sessions do not ask, and each consent says what happened", () => {
    const src = read("./pages/RemoteSessions.tsx");
    expect(src).toContain("unless the device is tagged server or kiosk");
    expect(src).not.toContain(
      "unattended devices, recording and who may connect",
    );
    // One sentence per consent (the CONSENT_HINT map).
    expect(src).toMatch(/\n  pending: \(\) =>/);
    expect(src).toMatch(/\n  unavailable: \(\) =>/);
    expect(src).toMatch(/\n  approval_denied: \(\) =>/);
  });

  it("U12: agent versions are fixed on Rollout, a gap is never 'Record outside', Report packs take no uploads", () => {
    const src = read("./pages/Compliance.tsx");
    expect(src).toMatch(/agent_versions_current: \{ to: "\/rollout"/);
    expect(src).not.toContain('"Record outside"');
    expect(src).not.toContain("filed in Report packs");
  });

  it("U13: Test a sample promises a paste box only where it has one", () => {
    // The built-in tester exists since gaps-p6 (POST /api/v1/classifiers/test):
    // the copy is true while the page has the sample box that runs it.
    const src = read("./pages/Classifiers.tsx");
    if (src.includes("Paste text to see what would match and why.")) {
      expect(src).toContain('id="sample-text"');
      expect(src).toContain("p6Api.testClassifiers");
    }
  });

  it("U14: the SLA figure has no seven-day window", () => {
    expect(read("./pages/Notifications.tsx")).not.toContain(
      "older than the policy allows, over seven days",
    );
  });

  it("U16: Software says when it shows only the first installs read", () => {
    const src = read("./pages/Software.tsx");
    expect(src).not.toContain(
      '"Downloads every app, version and device as CSV."',
    );
    expect(src).toContain("apps in the first ${SOFTWARE_LIMIT} installs");
    // The limit is the server's own (GET /software/summary max_rows), read
    // from its answer, never a number the page assumes.
    expect(src).toContain("summary.data?.max_rows");
  });

  it("U17: Ticketing's figure depends on auto-file and never reads a failed fetch as 0", () => {
    const src = read("./pages/Ticketing.tsx");
    expect(src).toContain("Auto-file is off on every destination");
    // A failed incidents read reaches the threshold card as "unknown", and
    // the shared Integrations band shows a dash for a failed read.
    expect(src).toContain(
      "openIncidents={incidentsFailed ? undefined : openIncidents}",
    );
    expect(read("./pages/integrationsUi.tsx")).toContain('"—"');
  });
});

describe("U15: a script run's target", () => {
  it("counts devices only when the run names some (the column is never null)", () => {
    expect(
      runTargetLabel({ target_device_ids: [], target_group_ids: ["g1"] }),
    ).toBe("1 group");
    expect(
      runTargetLabel({ target_device_ids: [], target_group_ids: [] }),
    ).toBe("All devices");
    expect(runTargetLabel({ target_device_ids: ["d1"] })).toBe("1 device");
    expect(
      runTargetLabel({
        target_device_ids: ["d1", "d2"],
        target_group_ids: ["g"],
      }),
    ).toBe("2 devices");
  });

  it("knows the server returns the newest 50 runs", () => {
    expect(RUN_LIST_LIMIT).toBe(50);
  });
});

describe("review nits", () => {
  it("N2: Patch posture's error carries the server's message", () => {
    expect(read("./pages/Dashboard.tsx")).toContain(
      '<ErrorState what="patch compliance" hint={error} onRetry={onRetry} />',
    );
  });

  it("N4: the incident timeline keeps the full destination in its title", () => {
    expect(read("./components/IncidentWork.tsx")).toContain(
      "<span title={fullDestination(event) || undefined}>",
    );
  });

  it("N9: All for this target says it keeps the window and filters; Clear names the target filter", () => {
    const src = read("./pages/Audit.tsx");
    expect(src).not.toContain('"Shows every entry about this target."');
    expect(src).toContain("within the time window and filters already set");
    expect(src).toContain(
      "Clears the search, actor, action type, result and target filters",
    );
  });

  it("N12: a switched-off SIEM destination is not counted as connected", () => {
    // The count moved to the Integrations band every tab shares.
    expect(read("./pages/integrationsUi.tsx")).toMatch(
      /d\.enabled && d\.last_ok_at && !d\.last_error/,
    );
  });

  it("N13: the Templates tooltip does not name only three of the templates", () => {
    expect(read("./pages/Policies.tsx")).not.toContain(
      "ready-made policy for Aadhaar, PAN or card numbers;",
    );
  });

  it("N15: a failed snapshot read is not 'no snapshot'", () => {
    expect(read("./pages/Compliance.tsx")).toContain(
      "Couldn't read the daily snapshots",
    );
  });
});
