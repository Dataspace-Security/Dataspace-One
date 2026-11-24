import { describe, expect, it } from "vitest";
import {
  blankDraft,
  draftProblem,
  isPending,
  modesFor,
  outcomeTone,
  reasonProblem,
  runBlocked,
  runRequirement,
  summaryLine,
  type Library,
  type RunSummary,
} from "./scripts";
import { actionLabel, paramsLine } from "./changeApprovals";
import type { ChangeApproval } from "./api";
import { SECTIONS, allItems } from "./nav";

function summary(
  over: Partial<RunSummary>,
  mode: RunSummary["run"]["mode"],
): RunSummary {
  return {
    run: { mode } as RunSummary["run"],
    pending: 0,
    compliant: 0,
    would_fix: 0,
    fixed: 0,
    succeeded: 0,
    failed: 0,
    skipped: 0,
    done: true,
    ...over,
  };
}

const lib = (over: Partial<Library>): Library => ({
  scripts: [],
  rules: [],
  settings: { allow_user_installs: false, output_retention_days: 30 },
  capability: { name: "script.run", enabled: true, wired: true },
  can_run: true,
  can_sign: true,
  is_owner: false,
  ...over,
});

describe("script library wording", () => {
  it("counts a dry run by what would be fixed", () => {
    expect(
      summaryLine(
        summary({ would_fix: 3, compliant: 5, pending: 2 }, "dry_run"),
      ),
    ).toBe("3 devices would be fixed · 5 compliant · 2 waiting");
    expect(summaryLine(summary({ would_fix: 1 }, "dry_run"))).toBe(
      "1 device would be fixed · 0 compliant",
    );
    expect(
      summaryLine(summary({ fixed: 2, compliant: 7, failed: 1 }, "detect_fix")),
    ).toBe("2 fixed · 7 already compliant · 1 failed");
    expect(summaryLine(summary({ succeeded: 4, skipped: 1 }, "run"))).toBe(
      "4 succeeded · 1 not sent",
    );
  });

  it("says what each tier asks for", () => {
    expect(runRequirement("high")).toMatch(/second factor/);
    expect(runRequirement("high")).toMatch(/second person/);
    expect(runRequirement("read_only")).not.toMatch(/second person/);
  });

  it("offers a dry run only for a detect/fix pair", () => {
    expect(modesFor("single")).toEqual(["run"]);
    expect(modesFor("detect_fix")).toEqual(["detect_fix", "dry_run"]);
  });

  it("tones outcomes", () => {
    expect(outcomeTone("fixed")).toBe("good");
    expect(outcomeTone("would_fix")).toBe("warning");
    expect(outcomeTone("refused")).toBe("critical");
    expect(outcomeTone("queued")).toBe("info");
  });
});

describe("script library checks", () => {
  it("checks a draft as the server does", () => {
    expect(draftProblem(blankDraft())).toMatch(/name/);
    expect(draftProblem({ ...blankDraft(), name: "x" })).toMatch(/script/);
    expect(
      draftProblem({ ...blankDraft("detect_fix"), name: "x", body: "exit 0" }),
    ).toMatch(/fix/);
    expect(
      draftProblem({
        ...blankDraft(),
        name: "x",
        body: "exit 0",
        timeout_seconds: 2,
      }),
    ).toMatch(/timeout/);
    expect(draftProblem({ ...blankDraft(), name: "x", body: "exit 0" })).toBe(
      undefined,
    );
  });

  it("wants a reason of at least ten characters", () => {
    expect(reasonProblem("short")).toBeDefined();
    expect(reasonProblem("   checking disks  ")).toBeUndefined();
  });

  it("says why nothing can run", () => {
    expect(
      runBlocked(
        lib({
          capability: { name: "script.run", enabled: false, wired: false },
        }),
      ),
    ).toMatch(/script\.run in Settings, Security controls/);
    expect(runBlocked(lib({ can_run: false }))).toMatch(/permission/);
    expect(runBlocked(lib({ can_sign: false }))).toMatch(/key encryption key/);
    expect(runBlocked(lib({}))).toBeUndefined();
  });

  it("tells a 202 from a run", () => {
    expect(isPending({ approval_id: "a", status: "pending" })).toBe(true);
  });
});

describe("script library placement", () => {
  it("is a tab under Devices, not a sidebar section", () => {
    const devices = SECTIONS.find((s) => s.id === "devices");
    expect(devices?.items.some((i) => i.to === "/scripts")).toBe(true);
    expect(SECTIONS.some((s) => s.to === "/scripts")).toBe(false);
    expect(allItems().filter((i) => i.to === "/scripts")).toHaveLength(1);
  });

  it("names a high-tier run in the change approvals queue", () => {
    expect(actionLabel("script.run.high")).toBe("Run a high-tier script");
    expect(
      paramsLine({
        params: {
          script_name: "Clear cache",
          version: 2,
          mode: "run",
          devices: 3,
          reason: "x",
        },
      } as unknown as ChangeApproval),
    ).toBe("run Clear cache v2 on 3 devices");
  });
});
