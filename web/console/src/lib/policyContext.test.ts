import { describe, expect, it } from "vitest";
import {
  buildDocument,
  emptyEditorState,
  stateFromDetail,
  stepProblems,
  type PolicyDetail,
} from "./policyForm";
import {
  contextSummary,
  findingsFor,
  fromLocalInput,
  toLocalInput,
} from "./policyContext";
import type { PolicyDocument } from "./api";

function detail(document: Record<string, unknown>): PolicyDetail {
  return {
    Name: "p",
    Severity: "high",
    EvalOrder: 10,
    Enabled: true,
    document: document as unknown as PolicyDocument,
  };
}

describe("context conditions in the guided form", () => {
  it("writes each context clause and reads it back unchanged", () => {
    const s = emptyEditorState();
    s.channels = ["usb"];
    s.businessHours = "outside";
    s.timeWindows = [{ days: ["sat", "sun"], start: "00:00", end: "00:00" }];
    s.network = "not_on";
    s.locationCountries = ["in"];
    s.minRisk = "high";
    s.complianceChecks = ["disk_encryption"];
    s.complianceMode = "fails";
    s.ownerUsers = ["cfo@acme.in"];
    s.ownerGroups = ["g-finance"];
    s.activeFrom = "2027-01-01T00:00:00Z";
    s.verdict = "block";

    const doc = buildDocument(s) as unknown as Record<string, unknown>;
    const all = (doc.match as { all: Record<string, unknown>[] }).all;
    expect(all).toContainEqual({
      time: {
        business_hours: false,
        windows: [{ days: ["sat", "sun"], start: "00:00", end: "00:00" }],
      },
    });
    expect(all).toContainEqual({ not: { network: { corporate: true } } });
    expect(all).toContainEqual({ location: { countries: ["IN"] } });
    expect(all).toContainEqual({ risk: { min_band: "high" } });
    expect(all).toContainEqual({
      compliance: { checks: ["disk_encryption"], compliant: false },
    });
    expect(all).toContainEqual({
      owner: { users: ["cfo@acme.in"], groups: ["g-finance"] },
    });
    expect(doc.active_from).toBe("2027-01-01T00:00:00Z");
    expect(doc.active_until).toBeUndefined();

    const back = stateFromDetail(detail(doc));
    expect(back.passthrough.kept).toEqual([]);
    expect(back.network).toBe("not_on");
    expect(back.businessHours).toBe("outside");
    expect(back.minRisk).toBe("high");
    expect(back.activeFrom).toBe("2027-01-01T00:00:00Z");
    expect(buildDocument(back)).toEqual(buildDocument(s));
  });

  it("keeps a context clause it cannot show, and does not mistake other nots", () => {
    const doc = {
      match: {
        all: [
          { channel: ["usb"] },
          { not: { destination: { kinds: ["removable"] } } },
          { network: { corporate: true, extra: 1 } },
        ],
      },
      action: { verdict: "block" },
    };
    const s = stateFromDetail(detail(doc));
    expect(s.destinationMode).toBe("allow");
    expect(s.network).toBe("");
    expect(s.passthrough.kept).toEqual(["match: network.corporate+extra"]);
    expect((buildDocument(s) as unknown as { match: unknown }).match).toEqual(
      doc.match,
    );
  });

  it("flags bad windows, countries and a backwards schedule before saving", () => {
    const s = emptyEditorState();
    s.channels = ["usb"];
    s.timeWindows = [{ days: [], start: "9am", end: "17:00" }];
    s.locationCountries = ["India"];
    s.activeFrom = "2027-02-01T00:00:00Z";
    s.activeUntil = "2027-01-01T00:00:00Z";
    const where = stepProblems(s)
      .filter((p) => p.step === "where")
      .map((p) => p.message);
    expect(where.some((m) => m.includes("HH:MM"))).toBe(true);
    expect(where.some((m) => m.includes("two-letter"))).toBe(true);
    expect(where.some((m) => m.includes("ends before it starts"))).toBe(true);
  });

  it("summarises the context in words", () => {
    const s = emptyEditorState();
    s.businessHours = "outside";
    s.network = "off";
    s.minRisk = "critical";
    expect(contextSummary(s)).toEqual([
      "outside business hours",
      "off the corporate network",
      "user risk critical or higher",
    ]);
  });
});

describe("schedule inputs and findings", () => {
  it("round-trips a local date-time through RFC 3339", () => {
    const rfc = fromLocalInput("2027-03-04T05:06");
    expect(rfc).toMatch(/^2027-03-0\dT\d\d:\d\d:00Z$/);
    expect(toLocalInput(rfc)).toBe("2027-03-04T05:06");
    expect(fromLocalInput("")).toBe("");
  });

  it("picks the findings that involve a policy", () => {
    const f = [
      {
        kind: "shadowed",
        policy_id: "a",
        policy_name: "A",
        other_id: "b",
        other_name: "B",
        message: "m1",
      },
      {
        kind: "contradictory",
        policy_id: "c",
        policy_name: "C",
        other_id: "d",
        other_name: "D",
        message: "m2",
      },
    ] as const;
    expect(findingsFor([...f], "b").map((x) => x.message)).toEqual(["m1"]);
    expect(findingsFor([...f], "x")).toEqual([]);
  });
});
