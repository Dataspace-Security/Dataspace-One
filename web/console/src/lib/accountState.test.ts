import { describe, expect, it } from "vitest";
import type { AccountState, PlatformStatus, StatusComponent } from "./api";
import {
  accountBanner,
  accountGate,
  bannerDismissKey,
  degradedNotice,
  gateExempt,
  isGated,
} from "./accountState";

function state(over: Partial<AccountState> = {}): AccountState {
  return {
    mode: "active",
    banner: null,
    write_allowed: true,
    enroll_allowed: true,
    plan: "team",
    dunning_step: 0,
    ...over,
  };
}

describe("accountBanner", () => {
  it("is silent when the server sent no banner", () => {
    expect(accountBanner(undefined)).toBeNull();
    expect(accountBanner(state())).toBeNull();
  });

  it("maps the server's tone and resolves the action to a route", () => {
    const s = state({
      mode: "trial",
      plan: "trial",
      banner: {
        tone: "warn",
        text: "Trial ends in 4 days.",
        action: "Choose a plan",
        audience: "all",
      },
    });
    expect(accountBanner(s)).toEqual({
      tone: "warning",
      text: "Trial ends in 4 days.",
      action: { label: "Choose a plan", to: "/billing" },
    });
  });

  it("sends a suspended account to support rather than billing", () => {
    const s = state({
      mode: "suspended",
      banner: {
        tone: "crit",
        text: "Suspended for a legal request.",
        action: "Contact support",
        audience: "all",
      },
    });
    const b = accountBanner(s);
    expect(b?.tone).toBe("error");
    expect(b?.action?.to).toMatch(/^mailto:/);
  });

  it("dismisses per day and per step, never per trial", () => {
    const s = state({ mode: "trial", plan: "trial" });
    const monday = new Date("2026-10-05T09:00:00Z");
    const tuesday = new Date("2026-10-06T09:00:00Z");
    expect(bannerDismissKey(s, monday)).not.toBe(bannerDismissKey(s, tuesday));
    expect(bannerDismissKey(s, monday)).toBe(bannerDismissKey(s, monday));
    expect(
      bannerDismissKey(state({ mode: "dunning", dunning_step: 2 }), monday),
    ).not.toBe(
      bannerDismissKey(state({ mode: "dunning", dunning_step: 3 }), monday),
    );
  });
});

describe("gate", () => {
  it("only replaces the page in the three stopped states", () => {
    expect(isGated(undefined)).toBe(false);
    for (const mode of ["active", "trial", "dunning"] as const) {
      expect(isGated(state({ mode }))).toBe(false);
    }
    for (const mode of ["trial_ended", "read_only", "suspended"] as const) {
      expect(isGated(state({ mode }))).toBe(true);
    }
    expect(accountGate(state({ mode: "dunning" }), "Acme")).toBeNull();
  });

  it("keeps the way out reachable", () => {
    expect(gateExempt("/billing")).toBe(true);
    expect(gateExempt("/billing/invoices")).toBe(true);
    expect(gateExempt("/settings")).toBe(true);
    expect(gateExempt("/policies")).toBe(false);
    expect(gateExempt("/")).toBe(false);
  });

  it("writes the trial-ended gate from the board", () => {
    const g = accountGate(
      state({
        mode: "trial_ended",
        plan: "trial",
        write_allowed: false,
        enroll_allowed: false,
        trial_ends_at: "2026-10-15T00:00:00Z",
        data_kept_until: "2026-11-14T00:00:00Z",
      }),
      "Acme India",
    );
    expect(g?.tone).toBe("warning");
    expect(g?.title).toMatch(/^Your trial ended on /);
    expect(g?.body).toContain("keep running the last published bundle");
    expect(g?.body).toContain("read-only until a plan is chosen");
    expect(g?.body).toContain("Nothing has been deleted");
    expect(g?.rows.map((r) => [r.label, r.value])).toEqual([
      ["Still works", "Agents, enforcement, audit log"],
      ["Read-only", "Policies, rollout, members"],
      ["Stopped", "Enrollment, integrations"],
    ]);
    expect(g?.primary).toEqual({ label: "Choose a plan", to: "/billing" });
    expect(g?.secondary.label).toBe("Export my data instead");
    expect(g?.note).toBeUndefined();
  });

  it("writes the read-only gate with the days overdue and the update-card action", () => {
    const now = new Date("2026-10-16T09:00:00Z");
    const g = accountGate(
      state({
        mode: "read_only",
        write_allowed: false,
        enroll_allowed: false,
        dunning_step: 4,
        payment_failed_at: "2026-10-01T09:00:00Z",
      }),
      "Acme India",
      now,
    );
    expect(g?.tone).toBe("critical");
    expect(g?.title).toBe("Read-only: payment 15 days overdue");
    expect(g?.primary).toEqual({ label: "Update card", to: "/billing" });
  });

  it("writes the cancelled-subscription gate with the choose-a-plan action", () => {
    const g = accountGate(
      state({
        mode: "read_only",
        plan: "cancelled",
        write_allowed: false,
        enroll_allowed: false,
        read_only_since: "2026-10-01T09:00:00Z",
        data_kept_until: "2026-10-31T09:00:00Z",
      }),
      "Acme India",
    );
    expect(g?.tone).toBe("warning");
    expect(g?.title).toMatch(/^Your subscription ended on /);
    expect(g?.title).not.toContain("payment");
    expect(g?.body).toContain("read-only until a plan is chosen");
    expect(g?.primary).toEqual({ label: "Choose a plan", to: "/billing" });
    expect(g?.secondary.label).toBe("Export my data instead");
  });

  it("names the suspension reason and its footnote", () => {
    const base = {
      mode: "suspended" as const,
      write_allowed: false,
      enroll_allowed: false,
      suspended_at: "2026-10-01T09:00:00Z",
    };
    const pay = accountGate(
      state({ ...base, suspended_reason: "non_payment" }),
      "Acme India",
    );
    expect(pay?.title).toBe("Acme India is suspended");
    expect(pay?.body).toContain("for non-payment.");
    expect(pay?.body).toContain(
      "Sign-in is limited to owners, who can read and export.",
    );
    expect(pay?.note).toContain(
      "Lifts automatically within a minute of a successful charge",
    );
    expect(pay?.primary.label).toBe("Contact support");
    expect(pay?.secondary.label).toBe("Export everything");

    const terms = accountGate(
      state({ ...base, suspended_reason: "terms" }),
      "Acme India",
    );
    expect(terms?.body).toContain("for a terms-of-service review.");
    expect(terms?.note).toContain("2 business days");

    const hold = accountGate(
      state({ ...base, suspended_reason: "legal_hold" }),
      "",
    );
    expect(hold?.title).toBe("This workspace is suspended");
    expect(hold?.body).toContain("for a legal request.");
    expect(hold?.note).toContain("suspended because of a legal request");
    expect(hold?.note).toContain("Only owners can sign in");
    // A platform suspension writes no legal_holds row: nothing is frozen.
    expect(hold?.note).not.toMatch(/frozen|queue behind/);
    expect(hold?.note).toContain("does not pause retention");
  });
});

describe("degradedNotice", () => {
  const component = (
    name: string,
    status: StatusComponent["status"],
  ): StatusComponent => ({
    name,
    note: "",
    status,
    uptime_90d: null,
    history: [],
  });
  const platform = (over: Partial<PlatformStatus> = {}): PlatformStatus => ({
    overall: "ok",
    updated_at: "2026-09-30T10:00:00Z",
    region: "India · ap-south-1",
    components: [component("Console", "ok"), component("Agent API", "ok")],
    incidents: [],
    ...over,
  });

  it("is silent without a status, or with a healthy one", () => {
    expect(degradedNotice(undefined)).toBeNull();
    expect(degradedNotice(platform())).toBeNull();
  });

  it("names what is degraded, in the status page's words", () => {
    const n = degradedNotice(
      platform({
        overall: "degraded",
        components: [
          component("Console", "ok"),
          component("Agent API", "degraded"),
          component("Sign-in", "degraded"),
        ],
      }),
    );
    expect(n?.tone).toBe("warning");
    expect(n?.text).toContain("Degraded performance in India · ap-south-1.");
    expect(n?.text).toContain("Affected: Agent API, Sign-in.");
    expect(n?.text).toContain("agents keep enforcing from their cached bundle");
    expect(n?.text).not.toMatch(/replica|fail(ed)? over/);
    expect(n?.action).toEqual({ label: "Status page", to: "/status" });
  });

  it("escalates the tone for an outage and copes without a region", () => {
    const n = degradedNotice(
      platform({
        overall: "outage",
        region: "",
        components: [component("Console", "outage")],
      }),
    );
    expect(n?.tone).toBe("error");
    expect(n?.text).toContain("Partial outage. Affected: Console.");
  });
});
