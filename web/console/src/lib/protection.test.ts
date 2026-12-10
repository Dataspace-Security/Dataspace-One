import { describe, expect, it } from "vitest";
import {
  ApiError,
  type BundleChange,
  type BundleScope,
  type BundleSummary,
} from "./api";
import {
  canPublish,
  changeBreakdown,
  changeLabel,
  compactDiff,
  deleteConsequence,
  emergencyStop,
  writeErrorText,
  lineDiff,
  nextVersion,
  pendingHeadline,
  policyStatus,
  publishSentence,
  ruleText,
  scopesLine,
  supersedeWarning,
} from "./protection";

function bundle(version: number, over: Partial<BundleSummary> = {}) {
  return {
    id: `b${version}`,
    version,
    policy_count: 1,
    compiled_at: "2026-11-20T10:00:00Z",
    ...over,
  };
}

function scope(over: Partial<BundleScope> = {}): BundleScope {
  return {
    name: "All devices",
    contents_recorded: true,
    pending: 0,
    ...over,
  };
}

describe("fleet mode and the emergency stop", () => {
  it("says engaged or not engaged, never on/off", () => {
    expect(emergencyStop({ disabled: true })).toMatchObject({
      label: "Engaged",
      tone: "critical",
    });
    expect(emergencyStop({ disabled: false })?.label).toBe("Not engaged");
  });
});

describe("policy status", () => {
  it("reads each state against the live version", () => {
    expect(policyStatus({ state: "live", live_version: 2 }).label).toBe("Live");
    expect(
      policyStatus({ state: "changed", live_version: 2, in_bundle: 1 }),
    ).toMatchObject({ label: "Changed since v2", tone: "warning" });
    expect(policyStatus({ state: "unpublished" }).label).toBe(
      "Not in the live bundle",
    );
    const off = policyStatus({ state: "disabled_pending", live_version: 3 });
    expect(off.label).toBe("Disabled since v3");
    expect(off.title).toContain("still enforce");
    expect(policyStatus({ state: "disabled" }).label).toBe("Disabled");
    expect(policyStatus({ state: "unknown" }).label).toBe("Unknown");
    expect(policyStatus(undefined).label).toBe("—");
  });
});

describe("the pending bar", () => {
  it("lists what is live in each scope", () => {
    expect(
      scopesLine([
        scope({ live: bundle(2) }),
        scope({ name: "branch-laptops", live: bundle(1) }),
      ]),
    ).toBe("All devices: v2 · branch-laptops: v1");
    expect(scopesLine([scope()])).toBe("All devices: nothing published");
  });

  it("disables publish only when nothing is pending", () => {
    expect(pendingHeadline(scope({ live: bundle(2), pending: 0 }))).toBe(
      "Everything is live",
    );
    expect(canPublish(scope({ live: bundle(2), pending: 0 }))).toBe(false);
    expect(pendingHeadline(scope({ pending: 0 }))).toBe(
      "Nothing to publish yet",
    );
    expect(pendingHeadline(scope({ pending: 1 }))).toBe(
      "1 change not published",
    );
    expect(pendingHeadline(scope({ pending: 3 }))).toBe(
      "3 changes not published",
    );
    expect(canPublish(scope({ pending: 3 }))).toBe(true);
    // Unknown contents: publishing is how they get recorded.
    const unknown = scope({ live: bundle(4), pending: null });
    expect(pendingHeadline(unknown)).toContain("v4");
    expect(canPublish(unknown)).toBe(true);
  });

  it("counts policies and classifiers apart", () => {
    const c = (kind: BundleChange["kind"]): BundleChange => ({
      kind,
      id: kind,
      name: kind,
      change: "added",
    });
    expect(changeBreakdown([c("policy"), c("policy"), c("detector")])).toBe(
      "2 policies, 1 classifier",
    );
    expect(changeBreakdown([c("fingerprint")])).toBe("1 classifier");
    expect(changeBreakdown([])).toBe("no changes");
  });

  it("labels a policy change with its versions", () => {
    expect(
      changeLabel({
        kind: "policy",
        id: "p",
        name: "p",
        change: "changed",
        from_version: 1,
        to_version: 2,
      }).label,
    ).toBe("Changed v1 → v2");
    // A rename changes the rule without a new version.
    expect(
      changeLabel({
        kind: "policy",
        id: "p",
        name: "p",
        change: "changed",
        from_version: 2,
        to_version: 2,
      }).label,
    ).toBe("Changed (v2)");
    expect(
      changeLabel({ kind: "label", id: "l", name: "l", change: "removed" }),
    ).toMatchObject({ label: "Removed", tone: "serious" });
  });
});

describe("the publish confirmation", () => {
  it("predicts the next version across every scope", () => {
    expect(nextVersion([])).toBe(1);
    expect(
      nextVersion([bundle(2), bundle(5, { device_group_id: "g" }), bundle(4)]),
    ).toBe(6);
  });

  it("says what will happen", () => {
    expect(
      publishSentence({ version: 3, policyCount: 2, scopeName: "All devices" }),
    ).toBe(
      "Publish v3 with 2 policies to All devices. It starts at the pilot ring, then canary, and widens ring by ring while the fleet stays healthy.",
    );
    expect(
      publishSentence({
        version: 7,
        policyCount: 1,
        scopeName: "branch-laptops",
        restoredFrom: 4,
      }),
    ).toContain("Publish v7 with v4's content to branch-laptops");
  });

  it("warns before superseding a rollout in progress", () => {
    expect(supersedeWarning(undefined, 3)).toBeUndefined();
    expect(
      supersedeWarning(
        { rollout_id: "r", version: 2, ring: 1, ring_name: "canary" },
        3,
      ),
    ).toContain("v2 is still rolling out, now at the canary ring");
  });
});

describe("rule diff", () => {
  it("marks removed and added lines around what stayed", () => {
    const before = ruleText({ action: { verdict: "block" }, name: "a" });
    const after = ruleText({ action: { verdict: "warn" }, name: "a" });
    const diff = lineDiff(before, after);
    expect(diff.filter((l) => l.op === "-").map((l) => l.text.trim())).toEqual([
      '"verdict": "block"',
    ]);
    expect(diff.filter((l) => l.op === "+").map((l) => l.text.trim())).toEqual([
      '"verdict": "warn"',
    ]);
    expect(diff.filter((l) => l.op === " ").length).toBeGreaterThan(0);
  });

  it("ignores key order, which the database does not keep", () => {
    const stored = { verdict: "warn", name: "a", match: { b: 1, a: 2 } };
    const compiled = { name: "a", match: { a: 2, b: 1 }, verdict: "warn" };
    expect(
      lineDiff(ruleText(stored), ruleText(compiled)).every((l) => l.op === " "),
    ).toBe(true);
  });

  it("treats a missing side as all-added or all-removed", () => {
    expect(lineDiff("", "a\nb").map((l) => l.op)).toEqual(["+", "+"]);
    expect(lineDiff("a", "").map((l) => l.op)).toEqual(["-"]);
  });

  it("keeps only context around changes", () => {
    const lines = "1\n2\n3\n4\n5\n6\n7\n8\n9".split("\n");
    const changed = [...lines];
    changed[7] = "eight";
    const compact = compactDiff(
      lineDiff(lines.join("\n"), changed.join("\n")),
      1,
    );
    expect(compact.map((l) => l.text)).toEqual(["…", "7", "8", "eight", "9"]);
  });
});

describe("writeErrorText", () => {
  it("turns the rate limit into a sentence with the wait, and keeps other messages", () => {
    expect(
      writeErrorText(
        new ApiError(
          429,
          "too many requests; try again later",
          undefined,
          undefined,
          12,
        ),
        "Could not save",
      ),
    ).toBe(
      "The server is handling too many requests right now. Wait about 12 seconds and try again; what you entered is still here.",
    );
    expect(
      writeErrorText(new ApiError(429, "too many requests"), "Could not save"),
    ).toMatch(/Wait a moment/);
    expect(writeErrorText(new Error("name taken"), "Could not save")).toBe(
      "name taken",
    );
    expect(writeErrorText("x", "Could not save")).toBe("Could not save");
  });

  it("drops the document field a server refusal starts with", () => {
    expect(
      writeErrorText(
        new ApiError(
          400,
          "action.verdict: warn shows the employee a notice or asks them why",
        ),
        "Could not save",
      ),
    ).toBe("Warn shows the employee a notice or asks them why");
    // A plain message, or one with no field path, is kept as it is.
    expect(
      writeErrorText(new Error("Note: kept as written"), "Could not save"),
    ).toBe("Note: kept as written");
  });
});

describe("deleteConsequence", () => {
  it("says devices keep enforcing only a policy the live bundle carries", () => {
    expect(deleteConsequence({ state: "live", live_version: 3 })).toMatch(
      /keep enforcing this policy until the next publish/,
    );
    expect(deleteConsequence({ state: "disabled_pending" })).toMatch(
      /keep enforcing/,
    );
    expect(deleteConsequence({ state: "unpublished" })).toMatch(
      /does not carry this policy, so no device is enforcing it/,
    );
    expect(deleteConsequence({ state: "disabled" }, 0, "rule")).toMatch(
      /does not carry this rule/,
    );
  });

  it("stays general when the state is unknown or groups have their own bundle", () => {
    expect(deleteConsequence(undefined)).toMatch(
      /running a bundle that carries/,
    );
    expect(deleteConsequence({ state: "unpublished" }, 2)).toMatch(
      /running a bundle that carries/,
    );
  });
});
