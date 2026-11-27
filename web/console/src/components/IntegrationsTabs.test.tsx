// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import type { AccountState } from "../lib/api";
import { IntegrationsTabs } from "./IntegrationsTabs";
import { PlanContext } from "./PlanNotice";

function renderAt(
  path: string,
  products: Record<string, Record<string, boolean>> | undefined,
  isOwner = false,
) {
  render(
    <PlanContext.Provider
      value={{
        account: (products ? { products } : undefined) as
          | AccountState
          | undefined,
        isOwner,
      }}
    >
      <MemoryRouter initialEntries={[path]}>
        <IntegrationsTabs playbookCount={2} />
      </MemoryRouter>
    </PlanContext.Provider>,
  );
  return screen.getByRole("navigation", { name: "Integration pages" });
}

afterEach(() => {
  cleanup();
});

describe("IntegrationsTabs", () => {
  it("marks SIEM and Ticketing with the plan when the plan lacks them", () => {
    const nav = renderAt("/playbooks", { dlp: { siem: false, ticketing: false } }, true);
    expect(within(nav).queryByRole("link", { name: /SIEM/ })).toBeNull();
    expect(within(nav).getByTitle("SIEM: Available on Team")).toBeTruthy();
    expect(within(nav).getByTitle("Ticketing: Available on Team")).toBeTruthy();
    expect(within(nav).getAllByRole("link", { name: "See plans" })).toHaveLength(2);
    const playbooks = within(nav).getByRole("link", { name: /Playbooks/ });
    expect(playbooks.getAttribute("aria-current")).toBe("page");
  });

  it("links every tab when the plan includes them", () => {
    const nav = renderAt("/siem", { dlp: { siem: true, ticketing: true } });
    expect(within(nav).getAllByRole("link")).toHaveLength(3);
    expect(within(nav).queryByText("Available on Team")).toBeNull();
  });

  it("carries the slot the stylesheet keys on to hide the duplicate strip", () => {
    const nav = renderAt("/siem", undefined);
    expect(nav.getAttribute("data-slot")).toBe("integrations-tabs");
  });
});
