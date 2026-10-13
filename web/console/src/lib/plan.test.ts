import { describe, expect, it } from "vitest";
import { planIncludes, planNoticeText } from "./plan";

describe("planIncludes", () => {
  const starter = {
    features: {
      ai_prompt: false,
      edm: false,
      siem: false,
      ticketing: false,
      sso: false,
    },
  };

  it("reads the account's answer", () => {
    expect(planIncludes(starter, "edm")).toBe(false);
    expect(
      planIncludes({ features: { ...starter.features, edm: true } }, "edm"),
    ).toBe(true);
  });

  it("assumes included until the server says otherwise", () => {
    expect(planIncludes(undefined, "siem")).toBe(true);
    expect(planIncludes({}, "siem")).toBe(true);
  });
});

describe("planNoticeText", () => {
  it("tells an owner what is kept, and anyone else who can upgrade", () => {
    expect(planNoticeText("siem", true)).toBe(
      "SIEM export is on the Team plan. Anything already set up here is kept but paused.",
    );
    expect(planNoticeText("siem", false)).toMatch(
      /An owner can upgrade under Billing & plan\.$/,
    );
  });

  it("does not call a working sign-in provider paused", () => {
    // SSO set up before a downgrade keeps signing people in on purpose.
    expect(planNoticeText("sso", true)).toBe(
      "Single sign-on is on the Team plan. A sign-in provider already set up keeps working; it cannot be changed.",
    );
  });
});
