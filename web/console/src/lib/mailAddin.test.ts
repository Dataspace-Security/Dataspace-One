import { describe, expect, it } from "vitest";
import { addinStatus } from "./mailAddin";

describe("the Outlook add-in's status line", () => {
  it("says when nothing is issued", () => {
    expect(addinStatus({ token: null, origin: "https://one.example" })).toMatch(
      /^No token issued/,
    );
  });

  it("names the token by its hint, never in full, and whether it is in use", () => {
    const line = addinStatus({
      origin: "https://one.example",
      token: {
        id: "t",
        hint: "ABC234",
        device_id: "d",
        created_at: "2026-11-24T09:00:00Z",
      },
    });
    expect(line).toContain("dsdlp_mail_ABC234…");
    expect(line).toContain("not used yet");
  });

  it("is empty while loading", () => {
    expect(addinStatus(undefined)).toBe("");
  });
});
