import { describe, expect, it } from "vitest";
import {
  GROUPS,
  PINNED,
  groupOf,
  groupsFor,
  isGroupOpen,
  matches,
  showsItem,
  visibleItems,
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
      "/bundles",
      "/rollout",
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
