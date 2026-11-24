import { describe, expect, it } from "vitest";
import type { ReportPack, RetentionClass } from "./api";
import {
  capLabel,
  cappedByPlan,
  daysLabel,
  defaultPeriod,
  generateProblem,
  packAuthor,
  packDelivery,
  parseRecipients,
  scheduleProblem,
} from "./reportPacks";
import { groupOf, groupsFor, SECTIONS, SETTINGS_GROUPS, allItems } from "./nav";

const pack = (over: Partial<ReportPack> = {}): ReportPack => ({
  id: "p1",
  framework_id: "rbi-csf",
  framework_name: "RBI",
  period_from: "2026-10-01",
  period_to: "2026-10-31",
  generated_at: "2026-11-01T00:00:00Z",
  trigger: "on_demand",
  summary: { total: 6, satisfied: 3, gaps: 1, manual: 2, unknown: 0 },
  size_bytes: 1000,
  sha256: "ab",
  emailed_to: [],
  ...over,
});

describe("report packs", () => {
  it("default to the last 30 days, today included", () => {
    expect(defaultPeriod(new Date("2026-11-24T10:00:00Z"))).toEqual({
      from: "2026-10-26",
      to: "2026-11-24",
    });
  });

  it("refuse a request without a framework or with a backwards period", () => {
    expect(generateProblem([], "2026-01-01", "2026-01-31")).toMatch(
      /framework/,
    );
    expect(generateProblem(["dpdp"], "2026-02-01", "2026-01-31")).toMatch(
      /start before/,
    );
    expect(generateProblem(["dpdp"], "2026-01-01", "2026-01-31")).toBe(
      undefined,
    );
  });

  it("need a recipient to email and a valid address for each", () => {
    const base = {
      name: "Monthly RBI",
      framework_ids: ["rbi-csf"],
      cadence: "monthly" as const,
      delivery: "email" as const,
      recipients: [],
    };
    expect(scheduleProblem(base)).toMatch(/recipient/);
    expect(scheduleProblem({ ...base, recipients: ["ciso"] })).toMatch(
      /not an email/,
    );
    expect(
      scheduleProblem({ ...base, recipients: ["ciso@bank.example"] }),
    ).toBe(undefined);
    expect(scheduleProblem({ ...base, delivery: "download" })).toBe(undefined);
  });

  it("split typed recipients on commas, semicolons and spaces", () => {
    expect(parseRecipients("A@x.example, b@y.example;c@z.example  ")).toEqual([
      "a@x.example",
      "b@y.example",
      "c@z.example",
    ]);
  });

  it("say who produced a pack and where it went", () => {
    expect(packAuthor(pack({ generated_by_email: "a@x.example" }))).toBe(
      "a@x.example",
    );
    expect(
      packAuthor(pack({ trigger: "scheduled", schedule_name: "Monthly" })),
    ).toBe("Schedule: Monthly");
    expect(packDelivery(pack())).toBe("Saved for download");
    expect(packDelivery(pack({ emailed_to: ["a@x.example"] }))).toBe(
      "Emailed to a@x.example",
    );
    expect(packDelivery(pack({ email_error: "relay down" }))).toMatch(
      /failed: relay down/,
    );
  });

  it("are a Reports tab, not a section of their own", () => {
    expect(SECTIONS).toHaveLength(6);
    expect(groupOf("/report-packs")).toBe("reports");
    const sees = (role: string) =>
      groupsFor(role)
        .flatMap((s) => s.items)
        .some((i) => i.to === "/report-packs");
    expect(sees("auditor")).toBe(true);
    expect(sees("analyst")).toBe(false);
  });
});

describe("retention settings", () => {
  const cls = (over: Partial<RetentionClass>): RetentionClass => ({
    key: "events",
    label: "Events",
    description: "",
    set_days: null,
    default_days: 400,
    effective_days: 400,
    plan_cap_days: 0,
    note: "",
    ...over,
  });

  it("read null as indefinite and whole years as years", () => {
    expect(daysLabel(null)).toBe("Kept indefinitely");
    expect(daysLabel(730)).toBe("730 days (2 years)");
    expect(daysLabel(90)).toBe("90 days");
    expect(capLabel(0)).toBe("No cap");
    expect(capLabel(30)).toBe("30 days");
  });

  it("flag a window the plan cuts short", () => {
    expect(cappedByPlan(cls({ plan_cap_days: 30, effective_days: 30 }))).toBe(
      true,
    );
    expect(cappedByPlan(cls({}))).toBe(false);
  });

  it("live under Settings, Data & privacy, after Security controls", () => {
    expect(groupOf("/settings/retention")).toBe("settings");
    expect(groupOf("/settings/employee-notice")).toBe("settings");
    const i = SETTINGS_GROUPS.indexOf("Data & privacy");
    expect(SETTINGS_GROUPS[i - 1]).toBe("Security controls");
    for (const to of ["/settings/retention", "/settings/employee-notice"])
      expect(allItems().find((it) => it.to === to)?.group).toBe(
        "Data & privacy",
      );
  });
});
