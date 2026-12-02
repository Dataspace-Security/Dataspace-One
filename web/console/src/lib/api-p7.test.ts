import { describe, expect, it } from "vitest";
import {
  dayTime,
  dayWords,
  diskWords,
  encryptionWords,
  personOf,
  shortHash,
  softwareStatus,
  type DeviceFacts,
  type SoftwareApp,
} from "./api-p7";

const facts = (over: Partial<DeviceFacts>): DeviceFacts => ({
  device_id: "d1",
  reported: true,
  primary_user: "sanjay.b",
  ip_address: "10.20.4.118",
  disk_encryption: "on",
  disk_encryption_method: "BitLocker",
  disk_free_bytes: 212 * 1024 ** 3,
  disk_total_bytes: 476 * 1024 ** 3,
  ...over,
});

describe("device facts words", () => {
  it("says nothing for an agent that never reported, rather than inventing", () => {
    const old = facts({
      reported: false,
      primary_user: "",
      disk_total_bytes: 0,
    });
    expect(diskWords(old)).toBeUndefined();
    expect(encryptionWords(old)).toBeUndefined();
    expect(personOf(old)).toBeUndefined();
  });
  it("reads the reported facts", () => {
    expect(diskWords(facts({}))).toEqual({
      text: "212 GB free of 476 GB",
      freePct: 45,
    });
    expect(encryptionWords(facts({}))).toEqual({
      label: "On",
      tone: "success",
    });
    expect(encryptionWords(facts({ disk_encryption: "off" }))?.label).toBe(
      "Off",
    );
    expect(encryptionWords(facts({ disk_encryption: "" }))?.label).toBe(
      "Unknown",
    );
    expect(personOf(facts({}))).toBe("sanjay.b");
    expect(personOf(facts({ primary_user: "" }))).toBeUndefined();
  });
});

const app = (over: Partial<SoftwareApp>): SoftwareApp => ({
  name: "Google Chrome",
  publisher: "Google LLC",
  devices: 13,
  versions: [],
  newest: "131.0.6778.86",
  outdated: 0,
  oses: ["windows"],
  first_seen: "2026-11-01T00:00:00Z",
  installs: [],
  ...over,
});

describe("softwareStatus", () => {
  it("puts a blocked app first, then outdated installs, then approved", () => {
    expect(
      softwareStatus(
        app({
          policy: { status: "blocked", category: "Remote access" } as never,
        }),
      ).label,
    ).toBe("Unapproved");
    expect(softwareStatus(app({ outdated: 1 })).label).toBe("1 outdated");
    expect(
      softwareStatus(
        app({ policy: { status: "approved", category: "" } as never }),
      ).label,
    ).toBe("Approved");
    expect(softwareStatus(app({})).label).toBe("Up to date");
  });
});

describe("FIM words", () => {
  it("shortens hashes and names days", () => {
    expect(shortHash("3f9a" + "0".repeat(56) + "0c21")).toBe("3f9a…0c21");
    expect(shortHash(undefined)).toBe("—");
    const now = new Date(2026, 10, 27, 12, 0);
    expect(dayWords("2026-11-27", now)).toBe("Today");
    expect(dayWords("2026-11-26", now)).toBe("Yesterday");
    expect(dayWords("2026-11-25", now)).toBe("25 Nov");
    expect(dayTime(new Date(2026, 10, 27, 10, 42).toISOString(), now)).toBe(
      "Today, 10:42",
    );
    expect(dayTime(new Date(2026, 10, 25, 16, 31).toISOString(), now)).toBe(
      "25 Nov, 16:31",
    );
  });
});

import { shortUser } from "./api-p7";
describe("shortUser", () => {
  it("drops the domain for the list cell", () => {
    expect(shortUser("ACME\\sanjay.b")).toBe("sanjay.b");
    expect(shortUser("root")).toBe("root");
  });
});
