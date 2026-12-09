import { describe, expect, it } from "vitest";
import {
  API_KEY_SCOPES,
  canCreate,
  expiryState,
  keyPrefixDisplay,
  directorySync,
  scimBaseUrl,
  scopeNote,
  scopesLabel,
  toggleScope,
} from "./apiKeys";

const now = new Date("2026-10-01T09:00:00Z");

describe("keyPrefixDisplay", () => {
  it("shows the fixed prefix, the stored characters and an ellipsis", () => {
    expect(keyPrefixDisplay("7f3a91bc")).toBe("dsdlp_sat_7f3a91bc…");
  });
  it("invents nothing for a key minted before the prefix was stored", () => {
    expect(keyPrefixDisplay("")).toBe("dsdlp_sat_…");
  });
});

describe("scopesLabel", () => {
  it("joins scopes with a space, as the board does", () => {
    expect(scopesLabel(["policies:read", "policies:write"])).toBe(
      "policies:read policies:write",
    );
  });
  it("says what an unscoped legacy token can do rather than going blank", () => {
    expect(scopesLabel([], "analyst")).toBe("all (analyst role)");
    expect(scopesLabel([])).toBe("all");
  });
});

describe("toggleScope", () => {
  it("adds and removes, keeping vocabulary order", () => {
    expect(toggleScope(["incidents:read"], "events:read")).toEqual([
      "events:read",
      "incidents:read",
    ]);
    expect(
      toggleScope(["events:read", "incidents:read"], "events:read"),
    ).toEqual(["incidents:read"]);
  });
});

describe("scopeNote", () => {
  it("carries the board's notes and nothing for the plain ones", () => {
    expect(scopeNote("events:read")).toBe("pull events, no contents");
    expect(scopeNote("policies:write")).toBe("admins only");
    expect(scopeNote("devices:read")).toBe("");
    expect(scopeNote("scim")).toContain("Okta");
    expect(API_KEY_SCOPES).toHaveLength(9);
  });
});

describe("expiryState", () => {
  it("is green well before expiry", () => {
    expect(
      expiryState(
        { expires_at: "2027-01-12T00:00:00Z", revoked_at: null },
        now,
      ),
    ).toEqual({
      tone: "good",
      label: "2027-01-12",
    });
  });
  it("is amber inside thirty days", () => {
    expect(
      expiryState(
        { expires_at: "2026-10-20T00:00:00Z", revoked_at: null },
        now,
      ),
    ).toEqual({
      tone: "warning",
      label: "2026-10-20",
    });
  });
  it("is amber when the key never expires", () => {
    expect(expiryState({ expires_at: null, revoked_at: null }, now)).toEqual({
      tone: "warning",
      label: "Never",
    });
  });
  it("is critical once the date has passed", () => {
    expect(
      expiryState({ expires_at: "2026-09-30T00:00:00Z", revoked_at: null }, now)
        .tone,
    ).toBe("critical");
  });
  it("reads revoked over everything else", () => {
    expect(
      expiryState(
        { expires_at: null, revoked_at: "2026-09-01T00:00:00Z" },
        now,
      ),
    ).toEqual({ tone: "neutral", label: "Revoked" });
  });
});

describe("canCreate", () => {
  it("needs a name and at least one scope", () => {
    expect(canCreate("  ", ["events:read"])).toBe(false);
    expect(canCreate("splunk-pull", [])).toBe(false);
    expect(canCreate("splunk-pull", ["events:read"])).toBe(true);
  });
});

describe("scimBaseUrl", () => {
  it("is the console's origin plus /scim/v2, without a doubled slash", () => {
    expect(scimBaseUrl("https://dlp.bank.example")).toBe(
      "https://dlp.bank.example/scim/v2",
    );
    expect(scimBaseUrl("https://dlp.bank.example/")).toBe(
      "https://dlp.bank.example/scim/v2",
    );
  });
});

describe("directorySync", () => {
  it("names the usable SCIM keys and ignores revoked or other keys", () => {
    expect(
      directorySync([
        { name: "okta-scim", scopes: ["scim"], usable: true },
        { name: "old-scim", scopes: ["scim"], usable: false },
        { name: "splunk-pull", scopes: ["events:read"], usable: true },
      ]),
    ).toEqual(["okta-scim"]);
    expect(directorySync([])).toEqual([]);
  });
});
