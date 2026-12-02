import { describe, expect, it } from "vitest";
import {
  addinDeployment,
  bucketByLocalDay,
  localDayKey,
  shortLag,
  twoStepLabel,
} from "./api-p9";

describe("bucketByLocalDay", () => {
  it("groups hours into the reader's last N days, oldest first, zero-filled", () => {
    const now = new Date(2026, 10, 27, 15, 0, 0);
    const at = (d: number, h: number) => new Date(2026, 10, d, h).toISOString();
    const rows = [
      { hour: at(27, 9), calls: 5 },
      { hour: at(27, 10), calls: 2 },
      { hour: at(25, 23), calls: 4 },
      { hour: at(10, 1), calls: 99 }, // outside the window
    ];
    const days = bucketByLocalDay(rows, 7, (r) => r.calls, undefined, now);
    expect(days).toHaveLength(7);
    expect(days[6]!.key).toBe(localDayKey(now));
    expect(days[6]!.value).toBe(7);
    expect(days[4]!.value).toBe(4);
    expect(days.reduce((n, d) => n + d.value, 0)).toBe(11);
  });
});

describe("addinDeployment", () => {
  const now = Date.parse("2026-11-27T12:00:00Z");
  it("reads the token's last mail check, not just whether one was issued", () => {
    expect(addinDeployment(null, now).state).toBe("not_set_up");
    expect(addinDeployment({}, now).state).toBe("not_seen");
    expect(
      addinDeployment({ last_used_at: "2026-11-27T11:58:00Z" }, now).state,
    ).toBe("deployed");
    expect(
      addinDeployment({ last_used_at: "2026-11-01T00:00:00Z" }, now).state,
    ).toBe("idle");
  });
});

describe("twoStepLabel and shortLag", () => {
  it("names enrolled factors and says when there are none", () => {
    expect(twoStepLabel(undefined)).toBeUndefined();
    expect(twoStepLabel({ totp: false, passkeys: 0 })?.label).toBe("No 2-step");
    expect(twoStepLabel({ totp: true, passkeys: 2 })?.detail).toBe(
      "Second factor: authenticator app and 2 passkeys.",
    );
    expect(shortLag(4)).toBe("4 s");
    expect(shortLag(180)).toBe("3 min");
    expect(shortLag(-1)).toBe("—");
  });
});
