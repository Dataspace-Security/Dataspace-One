import { describe, expect, it } from "vitest";
import { formatBytes } from "./format";
import {
  expiryInfo,
  fileName,
  foundChips,
  hoursWords,
  idpButton,
  onceWindowWords,
  outcomeOf,
  sizeWords,
  ssoHint,
  type RequestP3,
} from "./api-p3";

const base = {
  id: "r",
  device_id: "d",
  dedupe_key: "k",
  channel: "browser_upload",
  message: "m",
  requested_at: "2026-11-26T20:10:00Z",
  status: "approved",
} as RequestP3;

describe("expiryInfo", () => {
  it("reads time left, the share of the window gone and the tone", () => {
    const r = {
      requested_at: "2026-11-26T20:00:00Z",
      expires_at: "2026-11-28T20:00:00Z",
    };
    const e = expiryInfo(r, new Date("2026-11-28T02:00:00Z"))!;
    expect(e.left).toBe("18 h left");
    expect(e.tone).toBe("warning");
    expect(e.pct).toBe(63);
    expect(expiryInfo(r, new Date("2026-11-28T15:00:00Z"))!.tone).toBe(
      "danger",
    );
    expect(expiryInfo(r, new Date("2026-11-28T19:30:00Z"))!.left).toBe(
      "30 min left",
    );
    expect(expiryInfo(r, new Date("2026-11-29T00:00:00Z"))!.left).toBe(
      "expiring",
    );
  });

  it("says nothing when the server sent no expiry", () => {
    expect(
      expiryInfo({ requested_at: "2026-11-26T20:00:00Z" }),
    ).toBeUndefined();
  });
});

describe("request context words", () => {
  it("draws found chips largest first, with short names", () => {
    expect(
      foundChips({ aadhaar: 12, pan: 88, zero: 0 }).map((c) => c.text),
    ).toEqual(["PAN ×88", "Aadhaar ×12"]);
    expect(foundChips(undefined)).toEqual([]);
  });

  it("names the file and its size", () => {
    expect(fileName("C:\\Users\\v\\customer-master.csv")).toBe(
      "customer-master.csv",
    );
    expect(fileName("/home/v/a.txt")).toBe("a.txt");
    // The same words formatBytes gives everywhere else (decimal units).
    expect(sizeWords(421888)).toBe("422 KB");
    expect(sizeWords(500_000)).toBe(formatBytes(500_000));
    expect(sizeWords(undefined)).toBe("");
  });

  it("reads the outcome as the decided table's badge", () => {
    expect(outcomeOf({ ...base, granted_once: true }).text).toBe(
      "Approved once",
    );
    expect(outcomeOf({ ...base, granted_duration: "1w" }).text).toBe(
      "Approved 1 week",
    );
    expect(outcomeOf({ ...base, status: "denied" })).toEqual({
      text: "Denied",
      tone: "danger",
    });
    expect(outcomeOf({ ...base, status: "expired" })).toEqual({
      text: "Expired",
      tone: "neutral",
    });
  });

  it("words a single-use window and an expiry setting", () => {
    expect(onceWindowWords("1w")).toBe("the next 24 hours");
    expect(onceWindowWords("1h")).toBe("the next hour");
    expect(hoursWords(48)).toBe("48 h");
    expect(hoursWords(168)).toBe("7 days");
    expect(hoursWords(24)).toBe("24 h");
  });
});

describe("email-first sign-in words", () => {
  it("offers a branded button only for Google and Microsoft", () => {
    expect(idpButton("microsoft")?.label).toBe("Continue with Microsoft");
    expect(idpButton("google")?.label).toBe("Continue with Google");
    expect(idpButton("okta")).toBeUndefined();
    expect(idpButton("generic")).toBeUndefined();
    expect(idpButton(undefined)).toBeUndefined();
  });

  it("mentions the email code only while it works", () => {
    expect(ssoHint("acme.in", "microsoft", true, false)).toBe(
      "acme.in uses Microsoft sign-in. Continue takes you there; email and a code also work while SSO isn't required.",
    );
    expect(ssoHint("acme.in", "microsoft", false, false)).toBe(
      "acme.in uses Microsoft sign-in. Continue takes you there.",
    );
    expect(ssoHint("acme.in", undefined, true, true)).toBe(
      "acme.in uses single sign-on. Continue takes you there.",
    );
  });
});
