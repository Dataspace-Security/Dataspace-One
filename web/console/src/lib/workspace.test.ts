import { describe, expect, it } from "vitest";
import type { LicenseState, SessionInfo } from "./api";
import { workspaceSummary } from "./workspace";

const session: SessionInfo = {
  user_id: "u1",
  tenant_id: "acme-india",
  email: "samiran@acme.in",
  role: "owner",
  may_view_evidence: true,
};

function licensed(over: Partial<LicenseState> = {}): LicenseState {
  return {
    licensed: true,
    customer: "Acme India",
    edition: "private",
    deployment: "d",
    bound: true,
    status: "valid",
    in_grace: false,
    seats_used: 100,
    seats_max: 500,
    over_seats: false,
    clock_behind: false,
    ...over,
  };
}

describe("workspaceSummary", () => {
  it("names the tenant and nothing else on the multi-tenant service", () => {
    const s = workspaceSummary(session, { ...licensed(), licensed: false });
    expect(s).toEqual({
      name: "acme-india",
      meta: "",
      tone: "neutral",
      title: "Workspace acme-india",
    });
    expect(workspaceSummary(session, null).name).toBe("acme-india");
  });

  it("prefers the tenant's display name over its identifier", () => {
    expect(workspaceSummary(session, null, "Acme India").name).toBe(
      "Acme India",
    );
    expect(workspaceSummary(session, null, "  ").name).toBe("acme-india");
    // The licence's customer name still wins where there is one.
    expect(workspaceSummary(session, licensed(), "Other").name).toBe(
      "Acme India",
    );
  });

  it("shows the customer, edition and seats on a licensed deployment", () => {
    const s = workspaceSummary(session, licensed());
    expect(s.name).toBe("Acme India");
    expect(s.meta).toBe("Private · 100/500");
    expect(s.tone).toBe("neutral");
    expect(s.title).toBe("Acme India: 400 of 500 seats free");
  });

  it("turns amber within ten seats of the cap, and when over it", () => {
    expect(workspaceSummary(session, licensed({ seats_used: 490 })).tone).toBe(
      "warn",
    );
    expect(workspaceSummary(session, licensed({ seats_used: 489 })).tone).toBe(
      "neutral",
    );
    const over = workspaceSummary(
      session,
      licensed({ seats_used: 503, over_seats: true }),
    );
    expect(over.tone).toBe("warn");
    expect(over.title).toBe("Acme India: 3 devices over the 500-seat licence");
  });

  it("falls back to the tenant id when the licence has no customer name", () => {
    const s = workspaceSummary(session, licensed({ customer: "  " }));
    expect(s.name).toBe("acme-india");
  });

  it("omits seats when the licence does not count them", () => {
    const s = workspaceSummary(
      session,
      licensed({ seats_max: 0, seats_used: 0 }),
    );
    expect(s.meta).toBe("Private");
    expect(s.tone).toBe("neutral");
  });
});
