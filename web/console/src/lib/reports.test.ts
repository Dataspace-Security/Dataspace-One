import { describe, expect, it } from "vitest";
import {
  aggregateId,
  aggregatesFor,
  cellText,
  changeLabel,
  exportURL,
  filterValue,
  formatFigure,
  lastDays,
  parseRecipients,
  periodProblem,
  specProblem,
  trendOf,
  type MetricValue,
  type ReportDataset,
} from "./reports";
import { SECTIONS, groupOf } from "./nav";

const now = new Date("2026-12-10T15:00:00Z");

describe("periods", () => {
  it("opens on the last 30 days, today included, compared", () => {
    expect(lastDays(30, now)).toEqual({
      from: "2026-11-11",
      to: "2026-12-10",
      compare: true,
    });
    expect(lastDays(1, now).from).toBe("2026-12-10");
  });

  it("refuses what the server refuses", () => {
    expect(
      periodProblem({ from: "2026-12-01", to: "2026-12-10" }, 400, now),
    ).toBeUndefined();
    expect(
      periodProblem({ from: "2026-12-05", to: "2026-12-01" }, 400, now),
    ).toMatch(/starts after/);
    expect(
      periodProblem({ from: "2026-12-01", to: "2026-12-11" }, 400, now),
    ).toMatch(/future/);
    expect(
      periodProblem({ from: "2024-01-01", to: "2026-12-01" }, 400, now),
    ).toMatch(/400 days/);
    expect(periodProblem({ from: "", to: "2026-12-01" }, 400, now)).toMatch(
      /start and an end/,
    );
  });
});

describe("comparison", () => {
  const m = (over: Partial<MetricValue>): MetricValue => ({
    id: "x",
    label: "X",
    value: 10,
    ...over,
  });

  it("says whether a change is good news from the metric's sense of better", () => {
    expect(trendOf(m({ delta: 4, better: "down" }))).toBe("worse");
    expect(trendOf(m({ delta: -4, better: "down" }))).toBe("better");
    expect(trendOf(m({ delta: 4, better: "up" }))).toBe("better");
    expect(trendOf(m({ delta: 4 }))).toBe("neutral");
    expect(trendOf(m({ delta: 0, better: "up" }))).toBe("neutral");
    expect(trendOf(m({ delta: null, better: "up" }))).toBe("neutral");
  });

  it("labels changes, in points for percentages", () => {
    expect(changeLabel(m({ delta: 4, delta_pct: 50 }))).toBe("+4 (+50%)");
    expect(changeLabel(m({ delta: -2.5, unit: "%" }))).toBe("-2.5 pts");
    expect(changeLabel(m({ delta: 3 }))).toBe("+3");
    expect(changeLabel(m({}))).toBe("");
  });

  it("formats figures and cells", () => {
    expect(formatFigure(1234567)).toBe("12,34,567");
    expect(formatFigure(12.345, "%")).toBe("12.35%");
    expect(formatFigure(null)).toBe("–");
    expect(cellText(true, "bool")).toBe("Yes");
    expect(cellText(null, "string")).toBe("");
    expect(cellText("2026-12-01T10:20:00Z", "time")).toBe("2026-12-01 10:20");
  });
});

describe("the builder's values", () => {
  it("types filter values the way the server checks them", () => {
    expect(filterValue("string", "in", "windows, linux ,")).toEqual([
      "windows",
      "linux",
    ]);
    expect(filterValue("number", "gt", "5")).toBe(5);
    expect(filterValue("time", "within_days", "7")).toBe(7);
    expect(filterValue("number", "gt", "lots")).toBe("lots");
    expect(filterValue("bool", "is_true", "anything")).toBeUndefined();
    expect(filterValue("string", "contains", "=cmd")).toBe("=cmd");
  });

  const ds: ReportDataset = {
    id: "incidents",
    label: "Incidents",
    description: "",
    columns: [
      { id: "severity", label: "Severity", type: "string" },
      { id: "risk_score", label: "Risk", type: "number" },
    ],
    default_columns: ["severity"],
  };

  it("catches an incomplete spec before sending it", () => {
    expect(
      specProblem({ dataset: "incidents", columns: ["severity"] }, ds),
    ).toBeUndefined();
    expect(specProblem({ dataset: "incidents", columns: [] }, ds)).toMatch(
      /column/,
    );
    expect(specProblem({ dataset: "x" }, undefined)).toMatch(/dataset/);
    expect(
      specProblem(
        {
          dataset: "incidents",
          columns: ["severity"],
          filters: [{ column: "severity", op: "eq", value: "" }],
        },
        ds,
      ),
    ).toMatch(/value/);
    expect(
      specProblem(
        { dataset: "incidents", aggregates: [{ fn: "count" }], chart: "bar" },
        ds,
      ),
    ).toMatch(/group-by/);
    expect(
      specProblem(
        { dataset: "incidents", group_by: ["severity"], chart: "pie" },
        ds,
      ),
    ).toBeUndefined();
  });

  it("names aggregates as the server does and offers only those that apply", () => {
    expect(aggregateId({ fn: "count" })).toBe("count");
    expect(aggregateId({ fn: "avg", column: "risk_score" })).toBe(
      "avg_risk_score",
    );
    const cat = {
      aggregates: {
        count: null,
        sum: ["number" as const],
        avg: ["number" as const],
        pct_true: ["bool" as const],
        count_distinct: ["string" as const, "number" as const],
      },
    };
    expect(aggregatesFor(cat, "number")).toEqual([
      "avg",
      "count_distinct",
      "sum",
    ]);
    expect(aggregatesFor(cat, "bool")).toEqual(["pct_true"]);
  });

  it("cleans recipients", () => {
    expect(parseRecipients("A@x.in, b@y.in\nA@x.in; ")).toEqual([
      "a@x.in",
      "b@y.in",
    ]);
  });

  it("builds export links with the period", () => {
    expect(
      exportURL(
        { builtin: "posture" },
        { from: "2026-11-01", to: "2026-11-30", compare: true },
        "xlsx",
      ),
    ).toBe(
      "/api/v1/reports/builtin/posture/export?format=xlsx&from=2026-11-01&to=2026-11-30&compare=true",
    );
    expect(
      exportURL(
        { saved: "r 1" },
        { from: "a", to: "b", compare: false },
        "pdf",
      ),
    ).toMatch(/^\/api\/v1\/reports\/saved\/r%201\/export\?format=pdf/);
  });
});

describe("navigation", () => {
  it("lists Reports under Reports for the roles the server allows", () => {
    expect(groupOf("/reports")).toBe("reports");
    const item = SECTIONS.find((s) => s.id === "reports")!.items.find(
      (i) => i.to === "/reports",
    );
    expect(item?.roles).toEqual(["owner", "admin", "auditor"]);
  });
});
