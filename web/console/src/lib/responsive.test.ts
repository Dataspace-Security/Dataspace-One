import { describe, expect, it } from "vitest";
import { GROUPS, PINNED, groupsFor, type NavContext } from "./nav";
import {
  MORE_TAB,
  PHONE_BELOW,
  PHONE_QUERY,
  PHONE_TABS,
  TABLET_MAX,
  TABLET_QUERY,
  activeTab,
  layoutFor,
  moreSheetGroups,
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
  it("are the pinned pages and the fleet, under the board's labels", () => {
    expect(PHONE_TABS.map((t) => t.to)).toEqual([
      "/",
      "/incidents",
      "/approvals",
      "/devices",
    ]);
    expect(PHONE_TABS.map((t) => t.label)).toEqual([
      "Overview",
      "Incidents",
      "Approvals",
      "Fleet",
    ]);
  });

  it("borrow the sidebar's own icons for the pinned pages", () => {
    for (const item of PINNED) {
      expect(PHONE_TABS.find((t) => t.to === item.to)?.icon).toBe(item.icon);
    }
  });

  it("keep the dashboard exact so it does not light on every page", () => {
    expect(PHONE_TABS[0]!.end).toBe(true);
  });
});

describe("activeTab", () => {
  it("lights a tab for its own page and its nested routes", () => {
    expect(activeTab("/")).toBe("/");
    expect(activeTab("/incidents")).toBe("/incidents");
    expect(activeTab("/approvals")).toBe("/approvals");
    expect(activeTab("/devices")).toBe("/devices");
    expect(activeTab("/devices/abc")).toBe("/devices");
  });

  it("lights Fleet for every page in the Fleet group", () => {
    expect(activeTab("/events")).toBe("/devices");
    expect(activeTab("/enrollment")).toBe("/devices");
    expect(activeTab("/inventory")).toBe("/devices");
  });

  it("lights More for pages the sheet lists, and nothing for strangers", () => {
    expect(activeTab("/policies")).toBe(MORE_TAB);
    expect(activeTab("/audit")).toBe(MORE_TAB);
    expect(activeTab("/settings")).toBe(MORE_TAB);
    expect(activeTab("/my-activity")).toBe(MORE_TAB);
    expect(activeTab("/nowhere")).toBeUndefined();
  });
});

// Stage 4 product-gated the Patches nav group on the tenant's per-product
// entitlement (account.products). These invariants are about role and layout,
// not purchase state, so they run against a tenant that holds the patcher
// product and the DLP paid features -- one that sees every group the sidebar can
// show (a group with no visible item is not shown at all).
const patcher: NavContext = {
  products: { dlp: { siem: true, ticketing: true }, patcher: {} },
};

describe("moreSheetGroups", () => {
  it("lists every page the sidebar would, minus the ones with a tab", () => {
    const tabbed = new Set(PHONE_TABS.map((t) => t.to));
    for (const role of ["owner", "admin", "analyst", "auditor"]) {
      const listed = moreSheetGroups(role, patcher).flatMap((g) =>
        g.items.map((i) => i.to),
      );
      const expected = groupsFor(role)
        .flatMap((g) => g.items.map((i) => i.to))
        .filter((to) => !tabbed.has(to));
      expect(listed).toEqual(expected);
      for (const to of tabbed) expect(listed).not.toContain(to);
    }
  });

  it("keeps sidebar order and group labels", () => {
    const ids = moreSheetGroups("owner", patcher).map((g) => g.id);
    expect(ids).toEqual(GROUPS.map((g) => g.id));
    expect(moreSheetGroups("owner", patcher).map((g) => g.label)).toEqual(
      GROUPS.map((g) => g.label),
    );
  });

  it("hides Organization from analysts and auditors, like the sidebar", () => {
    for (const role of ["analyst", "auditor"]) {
      expect(moreSheetGroups(role).map((g) => g.id)).not.toContain(
        "organization",
      );
    }
    expect(moreSheetGroups("admin").map((g) => g.id)).toContain("organization");
  });

  it("never shows an empty group heading", () => {
    for (const g of moreSheetGroups("owner")) {
      expect(g.items.length).toBeGreaterThan(0);
    }
  });
});
