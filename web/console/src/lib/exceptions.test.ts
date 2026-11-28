import { describe, expect, it } from "vitest";
import {
  durationWords,
  durationsUpTo,
  grantScope,
  isException,
  kindLabel,
  parseDomains,
  timeLeft,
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

describe("granting an exception", () => {
  it("offers the time box asked for or shorter, never longer", () => {
    expect(durationsUpTo("1w")).toEqual(["1h", "1d", "1w"]);
    expect(durationsUpTo("1d")).toEqual(["1h", "1d"]);
    expect(durationsUpTo("1h")).toEqual(["1h"]);
    expect(durationsUpTo(undefined)).toEqual(["1h"]);
    expect(durationsUpTo("30d")).toEqual(["1h"]);
  });

  it("says how long is left, coarsely", () => {
    const now = new Date("2026-11-24T10:00:00Z");
    expect(timeLeft("2026-11-24T10:40:00Z", now)).toBe("40 min left");
    expect(timeLeft("2026-11-24T10:00:30Z", now)).toBe("1 min left");
    expect(timeLeft("2026-11-24T15:30:00Z", now)).toBe("5 h left");
    expect(timeLeft("2026-11-27T10:00:00Z", now)).toBe("3 days left");
    expect(timeLeft("2026-11-24T09:59:00Z", now)).toBe("ended");
    expect(timeLeft("not a date", now)).toBe("ended");
  });

  it("says who and where an exception covers", () => {
    expect(
      grantScope({
        actor_user: "alice",
        hostname: "LAPTOP-7",
        destination: "drive.google.com",
        source: "request",
      }),
    ).toBe("alice on LAPTOP-7, to drive.google.com");
    expect(grantScope({ hostname: "LAPTOP-7", source: "offline_code" })).toBe(
      "anyone on LAPTOP-7 (offline code)",
    );
  });
});
