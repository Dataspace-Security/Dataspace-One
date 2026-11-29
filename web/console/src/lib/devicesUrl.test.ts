import { describe, expect, it } from "vitest";
import { readDevicesUrl, writeDevicesUrl } from "./devicesUrl";

const p = (s: string) => new URLSearchParams(s);

describe("the Devices view in the address", () => {
  it("is the plain list with nothing set", () => {
    expect(readDevicesUrl(p(""))).toEqual({
      q: "",
      status: [],
      os: [],
      protection: [],
      group: [],
      sort: undefined,
      page: 0,
      pageSize: 10,
    });
    expect(writeDevicesUrl(p(""), readDevicesUrl(p(""))).toString()).toBe("");
  });

  it("round-trips every filter, the search, sort, page and size", () => {
    const s =
      "q=mum&status=not_seen%2Coffline&os=windows&protection=attention" +
      "&group=g1%2C__none__&sort=last_seen&dir=desc&page=2&size=25";
    const v = readDevicesUrl(p(s));
    expect(v).toEqual({
      q: "mum",
      status: ["not_seen", "offline"],
      os: ["windows"],
      protection: ["attention"],
      group: ["g1", "__none__"],
      sort: { key: "last_seen", dir: "desc" },
      page: 1,
      pageSize: 25,
    });
    expect(readDevicesUrl(writeDevicesUrl(p(""), v))).toEqual(v);
  });

  it("keeps the older ?q= and ?coverage=gaps links working", () => {
    expect(readDevicesUrl(p("q=ACME-MUM-004")).q).toBe("ACME-MUM-004");
    expect(readDevicesUrl(p("coverage=gaps")).protection).toEqual(["gap"]);
    // Writing it back moves it to ?protection=, so clearing the facet
    // does not bring the old parameter back.
    const cleared = writeDevicesUrl(p("coverage=gaps"), {
      ...readDevicesUrl(p("coverage=gaps")),
      protection: [],
    });
    expect(cleared.has("coverage")).toBe(false);
    expect(readDevicesUrl(cleared).protection).toEqual([]);
  });

  it("drops values it does not know and keeps other parameters", () => {
    const v = readDevicesUrl(
      p("status=bogus,online&os=beos&sort=nope&page=-3&size=7"),
    );
    expect(v.status).toEqual(["online"]);
    expect(v.os).toEqual([]);
    expect(v.sort).toBeUndefined();
    expect(v.page).toBe(0);
    expect(v.pageSize).toBe(10);
    expect(writeDevicesUrl(p("device=abc"), v).get("device")).toBe("abc");
  });
});
