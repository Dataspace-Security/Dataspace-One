import { describe, expect, it } from "vitest";
import {
  durationWords,
  isException,
  kindLabel,
  parseDomains,
} from "./exceptions";

describe("parseDomains", () => {
  it("reads one per line, or comma and space separated, lower-cased and de-duplicated", () => {
    expect(
      parseDomains(
        "Company.com\n*.company.co.in, company.com  partner.example.",
      ),
    ).toEqual({
      domains: ["company.com", "*.company.co.in", "partner.example"],
      invalid: [],
    });
  });

  it("names what is not a domain", () => {
    expect(parseDomains("company.com https://x.example/ localhost")).toEqual({
      domains: ["company.com"],
      invalid: ["https://x.example/", "localhost"],
    });
  });
});

describe("request kinds", () => {
  it("treats a request with no kind as an approval, as older servers sent", () => {
    expect(isException({})).toBe(false);
    expect(kindLabel({ kind: "exception" })).toBe("Exception");
    expect(kindLabel({ kind: "approval" })).toBe("Approval");
  });

  it("reads a time box as words", () => {
    expect(durationWords("1h")).toBe("1 hour");
    expect(durationWords("1w")).toBe("1 week");
    expect(durationWords(undefined)).toBe("");
  });
});
