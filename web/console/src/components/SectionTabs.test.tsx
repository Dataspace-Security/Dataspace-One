// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { SectionTabs } from "./SectionTabs";
import type { NavContext } from "../lib/nav";

afterEach(cleanup);

const dlpOnly: NavContext = {
  products: { dlp: { core: true, siem: false, ticketing: false } },
};

function tabs(path: string, role = "owner", nav: NavContext = dlpOnly) {
  return render(
    <MemoryRouter>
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
  it("shows the section's pages and marks the current one", () => {
    tabs("/events");
    const current = screen.getByRole("link", { name: "All events" });
    expect(current.getAttribute("aria-current")).toBe("page");
    expect(screen.getByRole("link", { name: "Cases" })).toBeTruthy();
    expect(
      screen.getByRole("link", { name: "Exception requests" }),
    ).toBeTruthy();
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
    expect(screen.getByText("Available with Patcher")).toBeTruthy();
    // An owner is offered the plans instead.
    expect(screen.getByRole("link", { name: "See plans" })).toBeTruthy();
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
