import { describe, expect, it } from "vitest";
import { crumbsFor, isDetailPath } from "./shellLayout";

describe("detail crumbs", () => {
  it("knows the record pages, not the static Add devices page", () => {
    expect(isDetailPath("/devices/abc")).toBe(true);
    expect(isDetailPath("/incidents/abc")).toBe(true);
    expect(isDetailPath("/devices/add")).toBe(false);
    expect(isDetailPath("/devices")).toBe(false);
    expect(isDetailPath("/incidents")).toBe(false);
  });

  it("names the device or incident as the last crumb once it is known", () => {
    const plain = crumbsFor("/devices/abc", "Acme");
    const named = crumbsFor("/devices/abc", "Acme", "ACME-BLR-005");
    expect(named).toEqual([...plain.slice(0, -1), "ACME-BLR-005"]);
    expect(crumbsFor("/incidents/x", "Acme", "4 events on USB").at(-1)).toBe(
      "4 events on USB",
    );
  });

  it("keeps the usual label until the name is known, and off detail pages", () => {
    expect(crumbsFor("/devices/abc", "Acme", undefined)).toEqual(
      crumbsFor("/devices/abc", "Acme"),
    );
    expect(crumbsFor("/devices/abc", "Acme", "  ")).toEqual(
      crumbsFor("/devices/abc", "Acme"),
    );
    expect(crumbsFor("/devices", "Acme", "ACME-BLR-005")).toEqual(
      crumbsFor("/devices", "Acme"),
    );
  });
});

describe("the crumb strip", () => {
  it("names a page under a listed page by its own name, not its parent's twice", () => {
    expect(crumbsFor("/devices/add", "Acme")).toEqual(["Acme", "Devices", "Add devices"]);
    expect(crumbsFor("/notifications/settings", "Acme")).toEqual([
      "Acme",
      "Notifications",
      "Notification settings",
    ]);
    // A tab of the same page adds nothing.
    expect(crumbsFor("/patches/deployments", "Acme")).toEqual(["Acme", "Patches"]);
  });

  it("lets a page the sidebar lists stand alone, with the sidebar's label", () => {
    expect(crumbsFor("/events", "Acme")).toEqual(["Acme", "Events"]);
    expect(crumbsFor("/approvals", "Acme")).toEqual(["Acme", "Requests"]);
    expect(crumbsFor("/audit", "Acme")).toEqual(["Acme", "Audit log"]);
    expect(crumbsFor("/", "Acme")).toEqual(["Acme", "Overview"]);
  });

  it("shows another page of a section under the section's landing page", () => {
    expect(crumbsFor("/policy-templates", "Acme")).toEqual(["Acme", "Policies", "Templates"]);
    expect(crumbsFor("/data-flow", "Acme")).toEqual(["Acme", "Compliance", "Data flow"]);
    expect(crumbsFor("/settings/sign-in", "Acme")).toEqual(["Acme", "Settings", "Sign-in & SSO"]);
    expect(crumbsFor("/settings", "Acme")).toEqual(["Acme", "Settings"]);
    expect(crumbsFor("/data-types/fingerprints", "Acme")).toEqual([
      "Acme",
      "Data types",
      "Your documents",
    ]);
  });

  it("calls the guided first run Get started", () => {
    expect(crumbsFor("/welcome", "Acme")).toEqual(["Acme", "Get started"]);
  });
});

describe("leaf crumbs use the design's page names", () => {
  it("calls Software 'Software inventory' and Publish & rollout 'Rollout'", () => {
    expect(crumbsFor("/software", "Acme")).toEqual(["Acme", "Devices", "Software inventory"]);
    expect(crumbsFor("/rollout", "Acme")).toEqual(["Acme", "Policies", "Rollout"]);
  });
});
