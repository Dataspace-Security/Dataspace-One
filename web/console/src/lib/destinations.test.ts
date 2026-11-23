import { describe, expect, it } from "vitest";
import { SUGGESTED_GROUPS, parseDomains, slugFor } from "./destinations";

describe("parseDomains", () => {
  it("accepts lines, commas, pasted URLs and wildcards", () => {
    expect(
      parseDomains(
        "https://Mail.Google.com/mail/u/0\n*.dropbox.com, wetransfer.com:443\n\nwetransfer.com",
      ),
    ).toEqual(["mail.google.com", "*.dropbox.com", "wetransfer.com"]);
  });
  it("is empty for blank input", () => {
    expect(parseDomains("  \n , ")).toEqual([]);
  });
});

describe("slugFor", () => {
  it("makes a slug the server accepts", () => {
    expect(slugFor("Personal webmail")).toBe("personal-webmail");
    expect(slugFor("2024 vendors")).toBe("g-2024-vendors");
    expect(slugFor("  ")).toBe("");
  });
  it("keeps the suggested groups valid", () => {
    for (const g of SUGGESTED_GROUPS) {
      expect(g.slug).toMatch(/^[a-z][a-z0-9_-]{1,62}$/);
      expect(parseDomains(g.domains.join("\n"))).toEqual(g.domains);
    }
  });
});
