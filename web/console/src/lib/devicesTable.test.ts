import { describe, expect, it } from "vitest";
import type { Device, PatchNeeded } from "./api";
import {
  lastSeenWords,
  pageCount,
  pageSlice,
  patchCell,
  sortDevices,
  statusKey,
} from "./devicesTable";

const NOW = Date.parse("2026-11-28T12:00:00Z");
const ago = (ms: number) => new Date(NOW - ms).toISOString();

function dev(over: Partial<Device>): Device {
  return {
    ID: "d",
    Hostname: "h",
    OS: "windows",
    LastSeenAt: ago(60_000),
    ...over,
  } as Device;
}

function needed(over: Partial<PatchNeeded>): PatchNeeded {
  return {
    needed: [],
    approved_packages: [],
    total_endpoints: 1,
    total_needed: 0,
    total_approved: 1,
    inventory_unreported: 0,
    ...over,
  };
}

describe("devices table helpers", () => {
  it("words last seen as the mock does", () => {
    expect(lastSeenWords(ago(10_000), NOW)).toBe("just now");
    expect(lastSeenWords(ago(2 * 60_000), NOW)).toBe("2 min ago");
    expect(lastSeenWords(ago(31 * 3_600_000), NOW)).toBe("31 h ago");
    expect(lastSeenWords(ago(63 * 86_400_000), NOW)).toBe("63 d ago");
    expect(lastSeenWords(null, NOW)).toBe("never");
  });

  it("reads status in the column's order", () => {
    expect(statusKey(dev({ RetiredAt: ago(1) }), true, NOW)).toBe("retired");
    expect(statusKey(dev({}), true, NOW)).toBe("not_seen");
    expect(statusKey(dev({}), false, NOW)).toBe("online");
    expect(
      statusKey(dev({ LastSeenAt: ago(2 * 86_400_000) }), false, NOW),
    ).toBe("offline");
  });

  it("fills the Patches cell honestly", () => {
    const d = dev({ ID: "a" });
    expect(patchCell(d, needed({ total_approved: 0 })).label).toBe(
      "No catalogue yet",
    );
    expect(patchCell(d, needed({})).label).toBe("Up to date");
    const pkgs = [
      { title: "KB1" },
      { title: "KB2" },
    ] as PatchNeeded["needed"][0]["packages"];
    expect(
      patchCell(
        d,
        needed({
          needed: [
            { endpoint_id: "a", inventory_at: "x", packages: pkgs } as never,
          ],
        }),
      ).label,
    ).toBe("2 missing");
    expect(
      patchCell(
        d,
        needed({
          needed: [
            { endpoint_id: "a", inventory_at: "", packages: pkgs } as never,
          ],
        }),
      ).label,
    ).toBe("Unconfirmed");
    expect(patchCell(dev({ RetiredAt: ago(1) }), needed({})).kind).toBe("out");
    expect(patchCell(d, undefined).kind).toBe("loading");
  });

  it("sorts by status, patches and hostname, ties by hostname", () => {
    const rows = [
      dev({ ID: "1", Hostname: "b", LastSeenAt: ago(3 * 86_400_000) }),
      dev({ ID: "2", Hostname: "a" }),
      dev({ ID: "3", Hostname: "c" }),
    ];
    const q = new Set<string>();
    expect(
      sortDevices(rows, "status", "desc", { quarantined: q, now: NOW }).map(
        (d) => d.Hostname,
      ),
    ).toEqual(["a", "c", "b"]);
    expect(
      sortDevices(rows, "device", "desc", { quarantined: q }).map(
        (d) => d.Hostname,
      ),
    ).toEqual(["c", "b", "a"]);
    const n = needed({
      needed: [
        { endpoint_id: "3", inventory_at: "x", packages: [{}, {}] } as never,
      ],
    });
    expect(
      sortDevices(rows, "patches", "desc", { quarantined: q, needed: n })[0]!
        .Hostname,
    ).toBe("c");
    expect(sortDevices(rows, undefined, "asc", { quarantined: q })).toBe(rows);
  });

  it("pages and clamps", () => {
    const xs = Array.from({ length: 23 }, (_, i) => i);
    expect(pageCount(23, 10)).toBe(3);
    expect(pageCount(0, 10)).toBe(1);
    expect(pageSlice(xs, 2, 10)).toEqual([20, 21, 22]);
    expect(pageSlice(xs, 9, 10)).toEqual([20, 21, 22]);
  });
});
