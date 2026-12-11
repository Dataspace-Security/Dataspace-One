// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

/*
 * All activity is the first stop under Investigate: everything the agents
 * saw (optionally one agent's), and People & risk, which used to be the
 * separate Insider risk page.
 */

vi.mock("../components/ActivityLog", () => ({
  ActivityLog: ({ deviceId }: { deviceId?: string }) => (
    <div data-testid="log">{deviceId ?? "fleet"}</div>
  ),
}));
vi.mock("./InsiderRisk", () => ({
  InsiderRisk: ({ embedded }: { embedded?: boolean }) => (
    <div data-testid="people">{embedded ? "embedded" : "page"}</div>
  ),
}));

import { AllActivity } from "./AllActivity";
import type { SessionInfo } from "../lib/api";

const at = (url: string, role = "admin") =>
  render(
    <MemoryRouter initialEntries={[url]}>
      <AllActivity session={{ role } as SessionInfo} />
    </MemoryRouter>,
  );

afterEach(cleanup);

describe("All activity", () => {
  it("shows every agent's activity first, and People & risk as a tab", () => {
    at("/activity");
    expect(screen.getByTestId("log").textContent).toBe("fleet");
    fireEvent.click(screen.getByRole("tab", { name: /People & risk/ }));
    expect(screen.getByTestId("people").textContent).toBe("embedded");
    expect(screen.queryByTestId("log")).toBeNull();
  });

  it("narrows to one agent with ?device=, and goes back to all of them", () => {
    at("/activity?device=abcdef1234");
    expect(screen.getByTestId("log").textContent).toBe("abcdef1234");
    fireEvent.click(screen.getByRole("button", { name: /Show all agents/ }));
    expect(screen.getByTestId("log").textContent).toBe("fleet");
  });

  it("opens People & risk from ?view=people, which /insider-risk redirects to", () => {
    at("/activity?view=people");
    expect(screen.getByTestId("people")).toBeTruthy();
  });

  it("keeps People & risk from roles that never saw Insider risk", () => {
    at("/activity?view=people", "viewer");
    expect(screen.queryByRole("tab")).toBeNull();
    expect(screen.getByTestId("log")).toBeTruthy();
  });
});
