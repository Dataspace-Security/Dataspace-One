import { describe, expect, it } from "vitest";
import { activeLoginTab } from "./login";

describe("activeLoginTab", () => {
  it("shows the chosen tab when the deployment offers it", () => {
    expect(activeLoginTab("otp", ["sso", "otp", "token"])).toBe("otp");
  });

  it("falls back to the first offered tab when the choice is not offered", () => {
    expect(activeLoginTab("token", ["sso", "otp"])).toBe("sso");
    expect(activeLoginTab("sso", ["otp"])).toBe("otp");
  });

  it("falls back to single sign-on when nothing is offered", () => {
    expect(activeLoginTab("otp", [])).toBe("sso");
  });

  // Regression: recovery is a panel, never a tab in the strip. Treating it
  // like an unoffered tab sent every click on "Owner recovery" straight back
  // to the first tab, so the SSO break-glass form could not be opened at all.
  it("keeps owner recovery, which is never in the tab strip", () => {
    expect(activeLoginTab("recovery", ["sso", "otp", "token"])).toBe(
      "recovery",
    );
    expect(activeLoginTab("recovery", ["sso"])).toBe("recovery");
    expect(activeLoginTab("recovery", [])).toBe("recovery");
  });
});
