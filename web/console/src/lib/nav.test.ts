import { describe, expect, it } from "vitest";
import {
  SECTIONS,
  SETTINGS_GROUPS,
  allItems,
  groupOf,
  groupsFor,
  holdsRequirement,
  itemFor,
  itemState,
  matches,
  pageTitle,
  sectionOf,
  showsGroup,
  showsItem,
  visibleItems,
  type NavContext,
} from "./nav";

/**
 * The navigation's rules, without the sidebar: six sections, who sees which
 * page, which section and tab a path lights, and what a plan that does not
 * include a page shows instead of it.
 */

const section = (id: string) => SECTIONS.find((s) => s.id === id)!;
const item = (to: string) => allItems().find((i) => i.to === to)!;

describe("the six jobs", () => {
  it("are Home, Incidents, Protect, Devices, Reports and Settings", () => {
    expect(SECTIONS.map((s) => s.label)).toEqual([
      "Home",
      "Incidents",
      "Protect",
      "Devices",
      "Reports",
      "Settings",
    ]);
  });

  it("have no 'More' anywhere", () => {
    for (const s of SECTIONS) {
      expect(s.label).not.toMatch(/more/i);
      for (const i of s.items) expect(i.label).not.toMatch(/^more$/i);
    }
  });

  it("list every page once, so each is two clicks from anywhere", () => {
    // A section is one click; its tab is the second. Tabs inside a page
    // (Data types, Patches) are the same page's own content.
    const paths = SECTIONS.flatMap((s) => s.items.map((i) => i.to));
    expect(new Set(paths).size).toBe(paths.length);
    for (const to of [
      "/",
      "/incidents",
      "/events",
      "/approvals",
      "/policies",
      "/rollout",
      "/data-types",
      "/device-control",
      "/destinations",
      "/policy-templates",
      "/devices",
      "/patches/needed",
      "/software",
      "/inventory",
      "/compliance",
      "/audit",
      "/data-flow",
      "/members",
      "/roles",
      "/settings/sign-in",
      "/scim-groups",
      "/siem",
      "/ticketing",
      "/notifications",
      "/change-approvals",
      "/break-glass",
      "/developers",
      "/billing",
      "/usage",
    ]) {
      expect(paths).toContain(to);
    }
  });

  it("keep every old address on the page that replaced it", () => {
    const moved: Record<string, string> = {
      "/enrollment": "/devices",
      "/classifiers": "/data-types",
      "/fingerprints": "/data-types",
      "/detectors": "/data-types",
      "/datasets": "/data-types",
      "/bundles": "/policies",
      "/welcome": "/",
    };
    for (const [old, now] of Object.entries(moved)) {
      const s = sectionOf(old)!;
      expect(itemFor(s.items, old)?.to).toBe(now);
    }
  });

  it("put the four data-type pages under one Data types page", () => {
    expect(item("/data-types").children!.map((c) => c.to)).toEqual([
      "/data-types",
      "/data-types/fingerprints",
      "/data-types/detectors",
      "/data-types/datasets",
    ]);
  });

  it("put exception requests with incidents and change approvals in Settings", () => {
    expect(groupOf("/approvals")).toBe("incidents");
    expect(groupOf("/events")).toBe("incidents");
    expect(groupOf("/change-approvals")).toBe("settings");
    expect(groupOf("/break-glass")).toBe("settings");
  });
});

describe("groupsFor", () => {
  it("keeps admin-only settings from analysts and auditors", () => {
    for (const role of ["analyst", "auditor", "viewer"]) {
      const settings = groupsFor(role).find((s) => s.id === "settings")!;
      const to = settings.items.map((i) => i.to);
      expect(to).not.toContain("/members");
      expect(to).not.toContain("/settings/sign-in");
      expect(to).not.toContain("/billing");
      // ...but leaves them what they can use.
      expect(to).toContain("/change-approvals");
      expect(to).toContain("/break-glass");
    }
  });

  it("shows owners and admins every section and page", () => {
    for (const role of ["owner", "admin"]) {
      expect(groupsFor(role).map((s) => s.id)).toEqual(
        SECTIONS.map((s) => s.id),
      );
      expect(groupsFor(role).flatMap((s) => s.items)).toHaveLength(
        SECTIONS.flatMap((s) => s.items).length,
      );
    }
  });
});

describe("entitlements", () => {
  const both: NavContext = {
    products: {
      dlp: { core: true, siem: true, ticketing: false },
      patcher: { inventory: true },
    },
  };
  const dlpOnly: NavContext = {
    products: { dlp: { core: true, siem: true, ticketing: false } },
  };

  it("shows a module the plan lacks greyed, with the plan that has it", () => {
    expect(itemState(item("/patches/needed"), dlpOnly)).toBe("locked");
    expect(item("/patches/needed").locked).toBe("Available with Patcher");
    expect(itemState(item("/ticketing"), dlpOnly)).toBe("locked");
    expect(item("/ticketing").locked).toBe("Available on Team");
    // Greyed is still listed.
    expect(showsItem(item("/ticketing"), dlpOnly)).toBe(true);
  });

  it("opens the module once the tenant holds it", () => {
    expect(itemState(item("/patches/needed"), both)).toBe("open");
    expect(itemState(item("/siem"), dlpOnly)).toBe("open");
  });

  it("shows nothing for a gated page until the account has loaded", () => {
    expect(itemState(item("/patches/needed"), {})).toBe("hidden");
    expect(visibleItems(section("devices"), {}).map((i) => i.to)).toEqual([
      "/devices",
      "/software",
      "/scripts",
      "/inventory",
      "/fim",
      "/remote",
    ]);
  });

  it("never gates an ungated page", () => {
    expect(itemState(item("/devices"), {})).toBe("open");
    expect(showsGroup(section("home"), {})).toBe(true);
  });

  it("holdsRequirement needs the product, then the feature", () => {
    expect(holdsRequirement({ product: "patcher" }, both)).toBe(true);
    expect(holdsRequirement({ product: "patcher" }, dlpOnly)).toBe(false);
    expect(holdsRequirement({ product: "dlp", feature: "siem" }, dlpOnly)).toBe(
      true,
    );
    expect(
      holdsRequirement({ product: "dlp", feature: "ticketing" }, dlpOnly),
    ).toBe(false);
    expect(holdsRequirement(undefined, {})).toBe(true);
  });
});

describe("matches, itemFor and sectionOf", () => {
  it("treats Home as exact so it does not light for every page", () => {
    const home = item("/");
    expect(matches(home, "/")).toBe(true);
    expect(matches(home, "/devices")).toBe(false);
    expect(sectionOf("/")?.id).toBe("home");
  });

  it("lights a page for routes nested under it, not for look-alikes", () => {
    const devices = item("/devices");
    expect(matches(devices, "/devices")).toBe(true);
    expect(matches(devices, "/devices/add")).toBe(true);
    expect(matches(devices, "/devices-old")).toBe(false);
  });

  it("picks the most specific tab", () => {
    const dt = item("/data-types");
    expect(itemFor(dt.children!, "/data-types")?.label).toBe("All data types");
    expect(itemFor(dt.children!, "/data-types/fingerprints")?.label).toBe(
      "Your documents",
    );
    expect(itemFor(dt.children!, "/fingerprints")?.label).toBe(
      "Your documents",
    );
  });

  it("finds the section a path belongs to", () => {
    expect(groupOf("/audit")).toBe("reports");
    expect(groupOf("/settings")).toBe("settings");
    expect(groupOf("/settings/sign-in")).toBe("settings");
    expect(groupOf("/patches/deploy")).toBe("devices");
    expect(groupOf("/data-types/datasets")).toBe("protect");
    expect(groupOf("/nowhere")).toBeUndefined();
  });
});

// Regression: document.title was "DSS ONE" on every route.
describe("pageTitle", () => {
  it("is the product name on Home", () => {
    expect(pageTitle("/")).toBe("DSS ONE");
  });
  it("names a page by its label, or its title where the tab is short", () => {
    expect(pageTitle("/incidents")).toBe("Incidents · DSS ONE");
    expect(pageTitle("/events")).toBe("Events · DSS ONE");
    // The Requests tab's page keeps the mockup's longer name.
    expect(pageTitle("/approvals")).toBe("Exception requests · DSS ONE");
    expect(pageTitle("/inventory")).toBe("Data at rest · DSS ONE");
  });
  it("names a tab inside a page with the page", () => {
    // Patches is one page now; its old sub-pages redirect into its filters.
    expect(pageTitle("/patches/deploy")).toBe("Patches · DSS ONE");
    expect(pageTitle("/patches/needed")).toBe("Patches · DSS ONE");
    expect(pageTitle("/data-types/datasets")).toBe(
      "Your records · Data types · DSS ONE",
    );
    expect(pageTitle("/data-types")).toBe("Data types · DSS ONE");
  });
  it("covers a detail path under a listed page", () => {
    expect(pageTitle("/devices/abc")).toBe("Devices · DSS ONE");
  });
  it("covers the pages no section lists", () => {
    expect(pageTitle("/settings")).toBe("Settings · DSS ONE");
    expect(pageTitle("/devices/add")).toBe("Add devices · DSS ONE");
    expect(pageTitle("/status")).toBe("Status · DSS ONE");
  });
  it("falls back to the product name for a path it does not know", () => {
    expect(pageTitle("/nowhere")).toBe("DSS ONE");
  });
});

describe("Risk scoring (SEG-1)", () => {
  it("is a Settings page every role reads, under its own heading, with its own title", () => {
    expect(groupOf("/settings/risk-scoring")).toBe("settings");
    expect(item("/settings/risk-scoring").group).toBe("Risk scoring");
    expect(SETTINGS_GROUPS).toContain("Risk scoring");
    expect(pageTitle("/settings/risk-scoring")).toBe("Risk scoring · DSS ONE");
    for (const role of ["owner", "admin", "analyst", "auditor"])
      expect(
        groupsFor(role)
          .flatMap((s) => s.items)
          .some((i) => i.to === "/settings/risk-scoring"),
      ).toBe(true);
  });
});

describe("Security controls", () => {
  it("is a Settings page under its own heading, after change approvals", () => {
    expect(groupOf("/settings/security")).toBe("settings");
    expect(item("/settings/security").group).toBe("Security controls");
    const i = SETTINGS_GROUPS.indexOf("Security controls");
    expect(SETTINGS_GROUPS[i - 1]).toBe("Change approvals & break-glass");
    expect(SECTIONS).toHaveLength(6);
  });

  it("is read by owners, admins and auditors, as the API allows", () => {
    const sees = (role: string) =>
      groupsFor(role)
        .flatMap((s) => s.items)
        .some((i) => i.to === "/settings/security");
    expect(sees("owner")).toBe(true);
    expect(sees("admin")).toBe(true);
    expect(sees("auditor")).toBe(true);
    expect(sees("analyst")).toBe(false);
  });
});
