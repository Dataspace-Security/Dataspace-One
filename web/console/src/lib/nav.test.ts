import { describe, expect, it } from "vitest";
import {
  GROUPS,
  PINNED,
  groupOf,
  groupsFor,
  holdsRequirement,
  isGroupOpen,
  matches,
  pageTitle,
  showsGroup,
  showsItem,
  visibleItems,
  type NavContext,
} from "./nav";

/**
 * The sidebar's rules, without the sidebar. Who sees which group, which
 * group a path lights up, and when a group shows its pages are the three
 * decisions that make the navigation feel right or wrong, and all three are
 * plain functions here.
 */

const byId = (id: string) => GROUPS.find((g) => g.id === id)!;

describe("groupsFor", () => {
  it("hides Organization from analysts and auditors", () => {
    for (const role of ["analyst", "auditor", "viewer"]) {
      expect(groupsFor(role).map((g) => g.id)).not.toContain("organization");
    }
  });

  it("shows every group to owners and admins, in sidebar order", () => {
    const all = GROUPS.map((g) => g.id);
    expect(groupsFor("owner").map((g) => g.id)).toEqual(all);
    expect(groupsFor("admin").map((g) => g.id)).toEqual(all);
  });

  it("lists every console route exactly once across pinned and groups", () => {
    const paths = [
      ...PINNED.map((i) => i.to),
      ...GROUPS.flatMap((g) => g.items.map((i) => i.to)),
    ];
    expect(new Set(paths).size).toBe(paths.length);
    for (const expected of [
      "/",
      "/incidents",
      "/approvals",
      "/devices",
      "/enrollment",
      "/events",
      "/inventory",
      "/policies",
      "/rollout",
      "/classifiers",
      "/fingerprints",
      "/compliance",
      "/audit",
      "/siem",
      "/ticketing",
      "/settings",
      "/software",
      "/datasets",
      "/data-flow",
      "/my-activity",
    ]) {
      expect(paths).toContain(expected);
    }
  });
});

describe("showsItem", () => {
  const organization = byId("organization");
  const welcome = organization.items.find((i) => i.to === "/welcome")!;
  const members = organization.items.find((i) => i.to === "/members")!;

  it("keeps Get started only while the checklist is open", () => {
    expect(
      showsItem(welcome, { onboarding: { complete: false, dismissed: false } }),
    ).toBe(true);
    expect(
      showsItem(welcome, { onboarding: { complete: true, dismissed: false } }),
    ).toBe(false);
    expect(
      showsItem(welcome, { onboarding: { complete: false, dismissed: true } }),
    ).toBe(false);
  });

  it("holds Get started back until the server has answered", () => {
    expect(showsItem(welcome, {})).toBe(false);
  });

  it("never touches any other page", () => {
    expect(showsItem(members, {})).toBe(true);
    expect(
      showsItem(members, { onboarding: { complete: true, dismissed: true } }),
    ).toBe(true);
  });

  it("filters a group in place, keeping the order", () => {
    const kept = visibleItems(organization, {
      onboarding: { complete: true, dismissed: false },
    }).map((i) => i.to);
    expect(kept).toEqual(
      organization.items.map((i) => i.to).filter((to) => to !== "/welcome"),
    );
  });
});

describe("product and feature gating", () => {
  const patches = byId("patches");
  const siem = byId("integrations").items.find((i) => i.to === "/siem")!;
  const ticketing = byId("integrations").items.find(
    (i) => i.to === "/ticketing",
  )!;

  // A DLP tenant that holds Patcher too.
  const both: NavContext = {
    products: {
      dlp: { core: true, siem: true, ticketing: false },
      patcher: { inventory: true, staged_rollout: true },
    },
  };
  // A DLP-only tenant: no patcher key, and one DLP feature it does not hold.
  const dlpOnly: NavContext = {
    products: { dlp: { core: true, siem: true, ticketing: false } },
  };

  it("hides the Patcher pillar without the Patcher product", () => {
    expect(showsGroup(patches, dlpOnly)).toBe(false);
    // ...and with no product data at all (account not yet loaded).
    expect(showsGroup(patches, {})).toBe(false);
  });

  // DSSONE-4: Integrations holds only SIEM and Ticketing, so on a plan with
  // neither (Starter, the default for a new sign-up) the heading opened onto
  // nothing.
  it("hides a group none of whose items the tenant may see", () => {
    const integrations = byId("integrations");
    const starter: NavContext = {
      products: { dlp: { core: true, siem: false, ticketing: false } },
    };
    expect(showsGroup(integrations, starter)).toBe(false);
    expect(showsGroup(integrations, {})).toBe(false);
  });

  it("shows that group as soon as one of its items is allowed", () => {
    const integrations = byId("integrations");
    expect(showsGroup(integrations, dlpOnly)).toBe(true);
    expect(
      showsGroup(integrations, {
        products: { dlp: { core: true, siem: false, ticketing: true } },
      }),
    ).toBe(true);
  });

  it("shows the Patcher pillar when the tenant holds Patcher", () => {
    expect(showsGroup(patches, both)).toBe(true);
  });

  it("hides a DLP paid item the tenant is not entitled to", () => {
    // siem is on for this tenant, ticketing is off: one shows, one hides.
    expect(showsItem(siem, dlpOnly)).toBe(true);
    expect(showsItem(ticketing, dlpOnly)).toBe(false);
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
    // No gate: always holds.
    expect(holdsRequirement(undefined, {})).toBe(true);
  });

  it("drops a gated group's items only when the gate holds", () => {
    // The pillar's items all share the group gate via the group, but each
    // item also passes showsItem on its own (no per-item requires), so with
    // the product held every page is listed.
    expect(visibleItems(patches, both).map((i) => i.to)).toEqual(
      patches.items.map((i) => i.to),
    );
  });
});

describe("matches and groupOf", () => {
  it("treats the dashboard as exact so it does not light for every page", () => {
    const dash = PINNED[0]!;
    expect(matches(dash, "/")).toBe(true);
    expect(matches(dash, "/devices")).toBe(false);
  });

  it("lights a section for routes nested under it, not for look-alikes", () => {
    const devices = byId("fleet").items[0]!;
    expect(matches(devices, "/devices")).toBe(true);
    expect(matches(devices, "/devices/abc")).toBe(true);
    expect(matches(devices, "/devices-old")).toBe(false);
  });

  it("finds the group a path belongs to, and none for pinned pages", () => {
    expect(groupOf("/audit")).toBe("governance");
    expect(groupOf("/settings")).toBe("organization");
    expect(groupOf("/my-activity")).toBe("more");
    expect(groupOf("/incidents")).toBeUndefined();
    expect(groupOf("/nowhere")).toBeUndefined();
  });
});

describe("isGroupOpen", () => {
  it("starts from the group's default when nothing was chosen", () => {
    expect(isGroupOpen(byId("fleet"), {}, "/")).toBe(true);
    expect(isGroupOpen(byId("governance"), {}, "/")).toBe(false);
  });

  it("honours an explicit fold or unfold", () => {
    expect(isGroupOpen(byId("fleet"), { fleet: true }, "/")).toBe(false);
    expect(isGroupOpen(byId("governance"), { governance: false }, "/")).toBe(
      true,
    );
  });

  it("never folds the group that holds the current page", () => {
    expect(
      isGroupOpen(byId("governance"), { governance: true }, "/audit"),
    ).toBe(true);
    expect(isGroupOpen(byId("fleet"), { fleet: true }, "/devices/x")).toBe(
      true,
    );
    // ...but leaves the other groups alone.
    expect(isGroupOpen(byId("fleet"), { fleet: true }, "/audit")).toBe(false);
  });
});

// Regression: document.title was "DSS ONE" on every route.
describe("pageTitle", () => {
  it("is the product name on the dashboard", () => {
    expect(pageTitle("/")).toBe("DSS ONE");
  });
  it("names a listed page by its sidebar label", () => {
    expect(pageTitle("/incidents")).toBe("Incidents · DSS ONE");
    expect(pageTitle("/inventory")).toBe("Data at rest · DSS ONE");
    expect(pageTitle("/patches/deploy")).toBe("Deploy · DSS ONE");
  });
  it("covers a detail path under a listed page", () => {
    expect(pageTitle("/devices/abc")).toBe("Devices · DSS ONE");
  });
  it("covers the pages the sidebar does not list", () => {
    expect(pageTitle("/notifications")).toBe("Notifications · DSS ONE");
    expect(pageTitle("/status")).toBe("Status · DSS ONE");
  });
  it("falls back to the product name for a path it does not know", () => {
    expect(pageTitle("/nowhere")).toBe("DSS ONE");
  });
});
