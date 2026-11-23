import { describe, expect, it } from "vitest";
import { SECTIONS } from "./nav";
import {
  PHONE_BELOW,
  PHONE_QUERY,
  PHONE_TABS,
  TABLET_MAX,
  TABLET_QUERY,
  activeTab,
  layoutFor,
  phoneTabsFor,
} from "./responsive";

/**
 * The small-screen shell's rules, without a browser. Where a phone ends and
 * a tablet begins, which tab lights for a page, and what the More sheet
 * lists for a role are the decisions that make the phone layout feel like
 * the same console rather than a second one.
 */

describe("layoutFor", () => {
  it("calls everything below 900px a phone", () => {
    expect(layoutFor(320)).toBe("phone");
    expect(layoutFor(390)).toBe("phone");
    expect(layoutFor(PHONE_BELOW - 1)).toBe("phone");
  });

  it("calls 900px through 1180px a tablet, inclusive at both ends", () => {
    expect(layoutFor(PHONE_BELOW)).toBe("tablet");
    expect(layoutFor(1024)).toBe("tablet");
    expect(layoutFor(TABLET_MAX)).toBe("tablet");
  });

  it("calls anything wider a desktop", () => {
    expect(layoutFor(TABLET_MAX + 1)).toBe("desktop");
    expect(layoutFor(1440)).toBe("desktop");
  });

  it("writes the media queries from the same two numbers", () => {
    // A fractional phone edge so a 900px window matches exactly one query.
    expect(PHONE_QUERY).toBe("(max-width: 899.98px)");
    expect(TABLET_QUERY).toBe("(min-width: 900px) and (max-width: 1180px)");
  });
});

describe("PHONE_TABS", () => {
  it("are the six sections, the same as the sidebar", () => {
    expect(PHONE_TABS.map((t) => t.label)).toEqual([
      "Home",
      "Incidents",
      "Protect",
      "Devices",
      "Reports",
      "Settings",
    ]);
    for (const s of SECTIONS) {
      expect(PHONE_TABS.find((t) => t.id === s.id)?.icon).toBe(s.icon);
    }
  });

  it("keep Home exact so it does not light on every page", () => {
    expect(PHONE_TABS[0]!.end).toBe(true);
  });

  it("are the same six for every role, with no More sheet", () => {
    for (const role of ["owner", "analyst", "auditor"]) {
      expect(phoneTabsFor(role).map((t) => t.id)).toEqual(
        SECTIONS.map((s) => s.id),
      );
    }
  });
});

describe("activeTab", () => {
  it("lights the section a page belongs to", () => {
    expect(activeTab("/")).toBe("home");
    expect(activeTab("/welcome")).toBe("home");
    expect(activeTab("/approvals")).toBe("incidents");
    expect(activeTab("/data-types/fingerprints")).toBe("protect");
    expect(activeTab("/enrollment")).toBe("devices");
    expect(activeTab("/devices/abc")).toBe("devices");
    expect(activeTab("/audit")).toBe("reports");
    expect(activeTab("/settings")).toBe("settings");
    expect(activeTab("/siem")).toBe("settings");
  });

  it("lights nothing for a path no section holds", () => {
    expect(activeTab("/nowhere")).toBeUndefined();
    expect(activeTab("/my-activity")).toBeUndefined();
  });
});
