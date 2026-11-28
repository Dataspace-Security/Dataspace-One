// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: { ...actual.api, workspaces: vi.fn(), switchWorkspace: vi.fn() },
  };
});

import { api, type WorkspaceRow } from "../lib/api";
import { Workspaces } from "./Workspaces";

const m = vi.mocked(api);

const row = (over: Partial<WorkspaceRow>): WorkspaceRow =>
  ({
    id: "w",
    slug: "acme-india",
    name: "Acme India",
    region: "ap-south-1",
    plan: "team",
    role: "owner",
    seats: { used: 14, max: 20 },
    reporting: 12,
    open_incidents: 0,
    overdue_incidents: 0,
    enforcement: "monitor",
    emergency_stop: false,
    current: false,
    ...over,
  }) as WorkspaceRow;

const rows = [
  row({ id: "1", current: true }),
  row({
    id: "2",
    slug: "acme-sg",
    name: "Acme Singapore",
    role: "auditor",
    open_incidents: 3,
    overdue_incidents: 1,
    emergency_stop: true,
  }),
];

const page = () =>
  render(
    <MemoryRouter>
      <Workspaces onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("All workspaces", () => {
  it("shows a card per workspace with every field and marks the current one", async () => {
    m.workspaces.mockResolvedValue({ workspaces: rows } as never);
    page();
    const current = await screen.findByRole("article", { name: "Acme India" });
    expect(current.getAttribute("aria-current")).toBe("true");
    const other = screen.getByRole("article", { name: "Acme Singapore" });
    expect(other.getAttribute("aria-current")).toBeNull();
    expect(other.textContent).toContain("3 · 1 overdue");
    expect(other.textContent).toContain("Emergency stop");
    expect(other.textContent).toContain("Auditor");
    expect(other.textContent).toContain("14 of 20");
    // The region by name, as sign-up offers it; the code stays in the tooltip.
    expect(current.textContent).toContain("India · Mumbai");
    expect(current.querySelector('[title="ap-south-1"]')).not.toBeNull();
    expect(screen.getAllByRole("img", { name: "14/20 seats used" }).length).toBe(2);
    expect(screen.getByRole("link", { name: "Current" }).getAttribute("href")).toBe("/");
    expect(
      screen.getAllByRole("link", { name: /Create a workspace/ })[0]!.getAttribute("href"),
    ).toBe("/signup");
    expect(screen.getByText(/Counts refresh every 60 s/)).toBeTruthy();
  });

  it("filters by tab", async () => {
    m.workspaces.mockResolvedValue({ workspaces: rows } as never);
    page();
    await screen.findByRole("article", { name: "Acme Singapore" });
    fireEvent.click(screen.getByRole("tab", { name: /I own/ }));
    expect(screen.queryByRole("article", { name: "Acme Singapore" })).toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: /Needs attention/ }));
    expect(screen.getByRole("article", { name: "Acme Singapore" })).toBeTruthy();
    // Both: Singapore has an overdue incident, and both are within 10 seats.
    expect(screen.getAllByRole("article").length).toBe(2);
  });

  it("switching calls the server and reports a failure", async () => {
    m.workspaces.mockResolvedValue({ workspaces: rows } as never);
    m.switchWorkspace.mockRejectedValue(new Error("not verified"));
    page();
    await screen.findByRole("article", { name: "Acme Singapore" });
    fireEvent.click(screen.getByRole("button", { name: "Switch" }));
    await waitFor(() => expect(m.switchWorkspace).toHaveBeenCalledWith("acme-sg"));
    expect(await screen.findByText("not verified")).toBeTruthy();
  });
});
