import { describe, expect, it } from "vitest";
import { licenseNotice } from "./LicenseBanner";
import type { LicenseState } from "../lib/api";

/**
 * The wording is the feature. Everything below is about whether an operator
 * reading one sentence learns the thing that makes them act -- and, just as
 * much, about not interrupting them when there is nothing to do.
 */

const day = 86_400_000;

function state(over: Partial<LicenseState> = {}): LicenseState {
  return {
    licensed: true,
    id: "DS-TEST",
    customer: "Alpha Bank Ltd",
    edition: "private",
    deployment: "00000000-0000-0000-0000-000000000001",
    bound: true,
    status: "valid",
    in_grace: false,
    seats_used: 100,
    seats_max: 500,
    over_seats: false,
    clock_behind: false,
    not_before: new Date(Date.now() - 200 * day).toISOString(),
    expires_at: new Date(Date.now() + 200 * day).toISOString(),
    ...over,
  };
}

describe("licenseNotice", () => {
  it("says nothing about a healthy licence", () => {
    expect(licenseNotice(state())).toBeNull();
  });

  it("says nothing on an unlicensed deployment", () => {
    // The multi-tenant service has no licence by design. A permanent
    // "unlicensed" strip there is noise that teaches people to ignore the strip.
    expect(licenseNotice(state({ licensed: false }))).toBeNull();
  });

  it("warns before expiry, not after", () => {
    const soon = licenseNotice(
      state({ expires_at: new Date(Date.now() + 20 * day).toISOString() }),
    );
    expect(soon?.headline).toContain("20 days");
    expect(soon?.level).toBe("warn");
  });

  it("names the date enrollment stops, not just that the licence expired", () => {
    // "Expired" on its own tells an operator nothing they can plan around. The
    // grace window is the whole reason expiry is not a cliff, and it is useless
    // if the console does not say when it ends.
    const expiry = new Date(Date.now() - 2 * day);
    const n = licenseNotice(
      state({
        status: "expired",
        in_grace: true,
        expires_at: expiry.toISOString(),
        grace_ends_at: new Date(expiry.getTime() + 30 * day).toISOString(),
      }),
    );
    expect(n?.level).toBe("urgent");
    expect(n?.detail).toContain("stop enrolling on");
    // And it must say what is *not* affected, or somebody reads "expired" and
    // starts an incident about the endpoints.
    expect(n?.detail).toContain("Nothing already deployed is affected");
  });

  it("does not imply protection has stopped once grace has ended", () => {
    const n = licenseNotice(
      state({
        status: "expired",
        in_grace: false,
        expires_at: new Date(Date.now() - 90 * day).toISOString(),
      }),
    );
    expect(n?.detail).toContain("keeps protecting data");
    expect(n?.detail).toContain("can");
  });

  it("counts remaining seats rather than a percentage", () => {
    // "94% of seats" is a number somebody has to do arithmetic on before they
    // know whether tomorrow's rollout of forty laptops will fit.
    const n = licenseNotice(state({ seats_used: 497, seats_max: 500 }));
    expect(n?.headline).toBe("3 licence seats left.");
  });

  it("gets the singular right", () => {
    const n = licenseNotice(state({ seats_used: 499, seats_max: 500 }));
    expect(n?.headline).toBe("1 licence seat left.");
  });

  it("does not nag a fleet with plenty of room", () => {
    expect(
      licenseNotice(state({ seats_used: 100, seats_max: 500 })),
    ).toBeNull();
  });

  it("does not warn a brand new two-seat pilot that it has two seats left", () => {
    // Found by starting one and looking at it. An absolute floor of five seats
    // meant every small licence showed a seat warning from its first minute,
    // with nothing enrolled -- a warning that is true on day one is furniture,
    // and furniture is what people stop reading.
    expect(licenseNotice(state({ seats_used: 0, seats_max: 2 }))).toBeNull();
  });

  it("warns a small licence once it is nearly full", () => {
    const n = licenseNotice(state({ seats_used: 1, seats_max: 2 }));
    expect(n?.headline).toBe("1 licence seat left.");
  });

  it("leaves a half-full small licence alone", () => {
    expect(licenseNotice(state({ seats_used: 5, seats_max: 10 }))).toBeNull();
  });

  it("says how to free a seat", () => {
    const n = licenseNotice(
      state({ seats_used: 501, seats_max: 500, over_seats: true }),
    );
    expect(n?.detail).toContain("Retiring");
  });

  it("puts a wrong clock above everything else", () => {
    // The most urgent thing on the page, because every other number shown -- the
    // status, the days remaining -- is derived from a clock that is lying.
    const n = licenseNotice(
      state({
        clock_behind: true,
        status: "expired",
        in_grace: false,
        over_seats: true,
      }),
    );
    expect(n?.headline).toContain("clock is wrong");
  });

  it("explains a licence that has not started yet", () => {
    // Not a forgery and not a lapse: somebody installed next year's licence
    // early, and saying so is the difference between a phone call and an
    // afternoon.
    const n = licenseNotice(
      state({
        status: "not_yet_valid",
        not_before: new Date(Date.now() + 10 * day).toISOString(),
      }),
    );
    expect(n?.headline).toContain("not started yet");
    expect(n?.detail).toContain("takes effect on");
  });

  it("never renders the string undefined at a reader", () => {
    // Dates come from the server and an older one may not send all of them.
    const n = licenseNotice(
      state({
        status: "expired",
        in_grace: true,
        expires_at: undefined,
        grace_ends_at: undefined,
      }),
    );
    expect(`${n?.headline} ${n?.detail}`).not.toContain("undefined");
    expect(`${n?.headline} ${n?.detail}`).not.toContain("Invalid Date");
  });
});
