import { describe, expect, it } from "vitest";
import { crumbsFor, crumbTrailFor, isDetailPath } from "./shellLayout";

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
    expect(crumbsFor("/devices/add", "Acme")).toEqual([
      "Acme",
      "Devices",
      "Add devices",
    ]);
    expect(crumbsFor("/notifications/settings", "Acme")).toEqual([
      "Acme",
      "Notifications",
      "Notification settings",
    ]);
    // A tab of the same page shows its child label under Patches.
    expect(crumbsFor("/patches/deployments", "Acme")).toEqual([
      "Acme",
      "Patches",
      "Deployments",
    ]);
  });

  it("lets a page the sidebar lists stand alone, with the sidebar's label", () => {
    expect(crumbsFor("/events", "Acme")).toEqual(["Acme", "Events"]);
    expect(crumbsFor("/requests", "Acme")).toEqual(["Acme", "Requests"]);
    expect(crumbsFor("/audit", "Acme")).toEqual(["Acme", "Audit log"]);
    expect(crumbsFor("/", "Acme")).toEqual(["Acme", "Overview"]);
  });

  it("shows another page of a section under the section's landing page", () => {
    expect(crumbsFor("/policy-templates", "Acme")).toEqual([
      "Acme",
      "Policies",
      "Templates",
    ]);
    expect(crumbsFor("/data-flow", "Acme")).toEqual([
      "Acme",
      "Compliance",
      "Data flow",
    ]);
    expect(crumbsFor("/settings/sign-in", "Acme")).toEqual([
      "Acme",
      "Settings",
      "Sign-in & SSO",
    ]);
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
    expect(crumbsFor("/software", "Acme")).toEqual([
      "Acme",
      "Devices",
      "Software inventory",
    ]);
    expect(crumbsFor("/rollout", "Acme")).toEqual([
      "Acme",
      "Policies",
      "Rollout",
    ]);
  });
});

describe("crumbTrailFor: ancestor crumbs open their pages", () => {
  it("links the tenant to Workspaces and leaves the page itself plain", () => {
    expect(crumbTrailFor("/events", "Acme")).toEqual([
      { label: "Acme", to: "/workspaces" },
      { label: "Events" },
    ]);
  });
  it("links a parent page and a section landing to their routes", () => {
    expect(crumbTrailFor("/devices/add", "Acme")).toEqual([
      { label: "Acme", to: "/workspaces" },
      { label: "Devices", to: "/devices" },
      { label: "Add devices" },
    ]);
    expect(crumbTrailFor("/policy-templates", "Acme")).toEqual([
      { label: "Acme", to: "/workspaces" },
      { label: "Policies", to: "/policies" },
      { label: "Templates" },
    ]);
  });
  it("names the record last, unlinked, under a linked list page", () => {
    expect(crumbTrailFor("/devices/abc", "Acme", "ACME-BLR-005")).toEqual([
      { label: "Acme", to: "/workspaces" },
      { label: "Devices", to: "/devices" },
      { label: "ACME-BLR-005" },
    ]);
  });
  it("never links the last crumb, even with no tenant", () => {
    expect(crumbTrailFor("/settings")).toEqual([{ label: "Settings" }]);
  });
});

describe("pages the mockup files under Settings (V-W1)", () => {
  it("puts Workspaces under Settings in the crumbs", () => {
    expect(crumbTrailFor("/workspaces", "Acme India")).toEqual([
      // The tenant crumb opens /workspaces, so here it is not a link.
      { label: "Acme India" },
      { label: "Settings", to: "/settings" },
      { label: "Workspaces" },
    ]);
  });
});

describe("a remote session's crumbs (R6)", () => {
  it("reads Remote sessions, then the session's device", () => {
    expect(isDetailPath("/remote/abc")).toBe(true);
    expect(crumbTrailFor("/remote/abc", "Acme India", "ACME-BLR-005")).toEqual([
      { label: "Acme India", to: "/workspaces" },
      { label: "Remote sessions", to: "/remote" },
      { label: "ACME-BLR-005" },
    ]);
  });
});

describe("the policy editor's own address (E-1)", () => {
  it("links the page crumb to the list, not to the editor's address", async () => {
    const { withChildCrumb, crumbTrailFor } = await import("./shellLayout");
    const trail = withChildCrumb(
      crumbTrailFor("/policies/abc-123", "Acme"),
      "/policies/abc-123",
      "Customer lists to USB",
    );
    expect(trail).toEqual([
      { label: "Acme", to: "/workspaces" },
      { label: "Policies", to: "/policies" },
      { label: "Customer lists to USB" },
    ]);
  });

  // Importing App transforms the whole console on a cold run, which can
  // pass 5 s on a busy machine; the test itself waits on nothing.
  it("keeps the list and its editor one page for the page transition", async () => {
    const { transitionKey } = await import("../App");
    expect(transitionKey("/policies")).toBe("/policies");
    expect(transitionKey("/policies/new")).toBe("/policies");
    expect(transitionKey("/policies/abc")).toBe("/policies");
    expect(transitionKey("/policy-templates")).toBe("/policy-templates");
  }, 30_000);
});
