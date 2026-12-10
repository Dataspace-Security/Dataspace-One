// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      members: vi.fn(),
      invitations: vi.fn(),
      approvals: vi.fn(async () => []),
    },
  };
});
vi.mock("../lib/integrations", async () => {
  const actual = await vi.importActual<typeof import("../lib/integrations")>(
    "../lib/integrations",
  );
  return { ...actual, integrationsApi: { playbooks: vi.fn() } };
});

import { api } from "../lib/api";
import { integrationsApi } from "../lib/integrations";
import { announceSettingsCountsChanged } from "../lib/navCounts";
import { SectionTabs } from "./SectionTabs";
import type { NavContext } from "../lib/nav";

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const dlpOnly: NavContext = {
  products: { dlp: { core: true, siem: false, ticketing: false } },
};

function tabs(
  path: string,
  role = "owner",
  nav: NavContext = dlpOnly,
  search = "",
) {
  return render(
    <MemoryRouter initialEntries={[path + search]}>
      <SectionTabs
        role={role}
        path={path}
        nav={nav}
        isOwner={role === "owner"}
      />
    </MemoryRouter>,
  );
}

describe("SectionTabs", () => {
  it("does not ask an auditor's browser for the invitations it is refused", async () => {
    vi.mocked(api.members).mockResolvedValue([] as never);
    tabs("/roles", "auditor");
    await act(async () => {});
    expect(api.members).toHaveBeenCalled();
    expect(api.invitations).not.toHaveBeenCalled();
  });

  it("shows the section's pages and marks the current one", () => {
    tabs("/events");
    // The tabs read as the sidebar names the pages.
    const current = screen.getByRole("link", { name: "Events" });
    expect(current.getAttribute("aria-current")).toBe("page");
    expect(screen.getByRole("link", { name: "Incidents" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Requests" })).toBeTruthy();
  });

  it("shows the tabs inside Data types under Protect's tabs", () => {
    tabs("/data-types/fingerprints");
    expect(
      screen
        .getByRole("link", { name: "Your documents" })
        .getAttribute("aria-current"),
    ).toBe("page");
    expect(
      screen
        .getByRole("link", { name: "Data types" })
        .getAttribute("aria-current"),
    ).toBe("page");
  });

  it("greys a module the plan lacks, without a link to it", () => {
    tabs("/devices");
    expect(screen.queryByRole("link", { name: /Patches/ })).toBeNull();
    // Patches and Infrastructure updates both need Patcher.
    expect(
      screen.getAllByText("Available with Patcher").length,
    ).toBeGreaterThan(0);
    // An owner is offered the plans instead.
    expect(
      screen.getAllByRole("link", { name: "See plans" }).length,
    ).toBeGreaterThan(0);
  });

  it("draws no strip or back link on Data retention and Security controls, as their mocks", () => {
    for (const path of ["/settings/retention", "/settings/security"]) {
      const { container, unmount } = tabs(path, "owner");
      expect(container.innerHTML).toBe("");
      unmount();
    }
  });

  it("shows nothing on Home, which has no other pages", () => {
    const { container } = tabs("/");
    expect(container.innerHTML).toBe("");
  });

  it("gives a setting's page the way back to Settings", () => {
    tabs("/siem", "analyst", {
      products: { dlp: { core: true, siem: true, ticketing: false } },
    });
    expect(screen.getByRole("link", { name: "All settings" })).toBeTruthy();
    expect(
      screen.getByRole("link", { name: "SIEM" }).getAttribute("aria-current"),
    ).toBe("page");
  });
});

describe("SectionTabs on a record's own page", () => {
  it("is absent on one incident, one device and one remote session, as in the design", () => {
    for (const path of ["/incidents/abc", "/devices/abc", "/remote/abc"]) {
      const { container } = tabs(path);
      expect(container.querySelector(".section-tabs")).toBeNull();
      cleanup();
    }
    // The static Add devices page is not a record: its tabs stay.
    const { container } = tabs("/devices/add");
    expect(container.querySelector(".section-tabs")).not.toBeNull();
  });

  it("draws text-only tabs, as in the design", () => {
    const { container } = tabs("/events");
    expect(container.querySelector(".section-tab svg")).toBeNull();
  });
});

describe("SectionTabs on the settings pages the design draws with tabs", () => {
  const withIntegrations: NavContext = {
    products: { dlp: { core: true, siem: true, ticketing: true } },
  };

  it("gives Members its four tabs with the member and invitation counts, and the way back", async () => {
    vi.mocked(api.members).mockResolvedValue(new Array(9).fill({}) as never);
    vi.mocked(api.invitations).mockResolvedValue([{}] as never);
    tabs("/members");
    const row = screen.getByRole("navigation", { name: "Settings pages" });
    expect(
      within(row)
        .getByRole("link", { name: "All settings" })
        .getAttribute("href"),
    ).toBe("/settings");
    const names = within(row)
      .getAllByRole("link")
      .slice(1)
      .map((a) => a.getAttribute("href"));
    expect(names).toEqual([
      "/members",
      "/roles",
      "/scim-groups",
      "/members?tab=invited",
    ]);
    const members = within(row).getByRole("link", { name: /^Members/ });
    expect(members.getAttribute("aria-current")).toBe("page");
    expect((await within(members).findByText("9")).className).toBe(
      "section-tab-count",
    );
    const invitations = within(row).getByRole("link", { name: /^Invitations/ });
    expect(await within(invitations).findByText("1")).toBeTruthy();
    expect(
      within(row).getByRole("link", { name: "Groups (SCIM)" }),
    ).toBeTruthy();
  });

  it("re-reads the counts after an invite or a playbook change, without a page change", async () => {
    vi.mocked(api.members).mockResolvedValue(new Array(3).fill({}) as never);
    vi.mocked(api.invitations).mockResolvedValue([] as never);
    tabs("/members");
    const invitations = screen.getByRole("link", { name: /^Invitations/ });
    expect(await within(invitations).findByText("0")).toBeTruthy();
    vi.mocked(api.invitations).mockResolvedValue([{}, {}] as never);
    await act(async () => {
      announceSettingsCountsChanged();
    });
    expect(await within(invitations).findByText("2")).toBeTruthy();
  });

  it("marks Invitations current on /members?tab=invited", async () => {
    vi.mocked(api.members).mockResolvedValue([]);
    vi.mocked(api.invitations).mockResolvedValue([]);
    tabs("/members", "owner", dlpOnly, "?tab=invited");
    expect(
      screen
        .getByRole("link", { name: /^Invitations/ })
        .getAttribute("aria-current"),
    ).toBe("page");
    expect(
      screen
        .getByRole("link", { name: /^Members/ })
        .getAttribute("aria-current"),
    ).toBeNull();
  });

  it("shows no count when a list cannot be read", async () => {
    vi.mocked(api.members).mockRejectedValue(new Error("403"));
    vi.mocked(api.invitations).mockRejectedValue(new Error("403"));
    const { container } = tabs("/roles");
    await vi.waitFor(() => expect(api.invitations).toHaveBeenCalled());
    await Promise.resolve();
    expect(container.querySelector(".section-tab-count")).toBeNull();
    expect(
      screen.getByRole("link", { name: "Roles" }).getAttribute("aria-current"),
    ).toBe("page");
  });

  it("gives the integrations SIEM, Ticketing, Playbooks with its count and Connected tools, then Notifications", async () => {
    vi.mocked(integrationsApi.playbooks).mockResolvedValue(
      new Array(4).fill({}) as never,
    );
    tabs("/siem", "owner", withIntegrations);
    const row = screen.getByRole("navigation", { name: "Settings pages" });
    expect(
      within(row)
        .getAllByRole("link")
        .slice(1)
        .map((a) => a.getAttribute("href")),
    ).toEqual([
      "/siem",
      "/ticketing",
      "/playbooks",
      "/integrations/tools",
      "/notifications/settings",
    ]);
    const playbooks = within(row).getByRole("link", { name: /^Playbooks/ });
    expect(await within(playbooks).findByText("4")).toBeTruthy();
    expect(api.members).not.toHaveBeenCalled();
  });

  it("opens the notification preferences from the integrations' Notifications tab, and marks it there", () => {
    vi.mocked(integrationsApi.playbooks).mockResolvedValue([] as never);
    tabs("/notifications/settings", "analyst", withIntegrations);
    const tab = screen.getByRole("link", { name: /^Notifications/ });
    expect(tab.getAttribute("href")).toBe("/notifications/settings");
    expect(tab.getAttribute("aria-current")).toBe("page");
  });
});

describe("the Detect strip's Requests count (S4)", () => {
  it("counts pending requests for a role that decides them, and asks nothing for an auditor", async () => {
    vi.mocked(api.approvals).mockResolvedValue([
      { id: "a", status: "pending" },
      { id: "b", status: "approved" },
    ] as never);
    tabs("/incidents", "admin");
    const requests = await screen.findByRole("link", { name: /Requests/ });
    await vi.waitFor(() => expect(requests.textContent).toBe("Requests1"));
    cleanup();
    vi.mocked(api.approvals).mockClear();
    tabs("/incidents", "auditor");
    expect(api.approvals).not.toHaveBeenCalled();
  });
});
