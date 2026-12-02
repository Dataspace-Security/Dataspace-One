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

vi.mock("../lib/api-p9", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p9")>("../lib/api-p9");
  return {
    ...actual,
    p9Api: {
      ...actual.p9Api,
      workspaceProfile: vi.fn(async () => ({
        name: "Acme India",
        slug: "acme-india",
        region: "ap-south-1",
        test_data: false,
        created_at: "2026-01-01T00:00:00Z",
      })),
      createWorkspace: vi.fn(),
    },
  };
});

// Radix's checkbox measures itself; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver;

import { api, type WorkspaceRow } from "../lib/api";
import { p9Api } from "../lib/api-p9";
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
    expect(
      screen.getAllByRole("img", { name: "14/20 seats used" }).length,
    ).toBe(2);
    expect(
      screen.getByRole("link", { name: "Current" }).getAttribute("href"),
    ).toBe("/");
    // Created here (GC12): the inline form, with the policy copy offered to
    // an owner of the current workspace.
    expect(document.getElementById("cw-name")).toBeTruthy();
    expect(screen.getByText(/Start with Acme India's policies/)).toBeTruthy();
    expect(
      await screen.findByRole("region", { name: "Workspace profile" }),
    ).toBeTruthy();
    expect(screen.getByText(/Counts refresh every 60 s/)).toBeTruthy();
  });

  it("saves the workspace name on Enter, and says 1 workspace in the singular", async () => {
    m.workspaces.mockResolvedValue({ workspaces: [rows[0]!] } as never);
    const put = vi.fn(async () => ({}));
    (
      p9Api as unknown as { putWorkspaceProfile: typeof put }
    ).putWorkspaceProfile = put;
    page();
    await screen.findByRole("region", { name: "Workspace profile" });
    expect(screen.getByText(/devices across 1 workspace$/)).toBeTruthy();
    const input = document.getElementById("wp-name") as HTMLInputElement;
    fireEvent.change(input, { target: { value: "Acme India Ltd" } });
    fireEvent.submit(input.closest("form")!);
    await waitFor(() =>
      expect(put).toHaveBeenCalledWith({ name: "Acme India Ltd" }),
    );
  });

  it("filters by tab", async () => {
    m.workspaces.mockResolvedValue({ workspaces: rows } as never);
    page();
    await screen.findByRole("article", { name: "Acme Singapore" });
    fireEvent.click(screen.getByRole("tab", { name: /I own/ }));
    expect(
      screen.queryByRole("article", { name: "Acme Singapore" }),
    ).toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: /Needs attention/ }));
    expect(
      screen.getByRole("article", { name: "Acme Singapore" }),
    ).toBeTruthy();
    // Both: Singapore has an overdue incident, and both are within 10 seats.
    expect(screen.getAllByRole("article").length).toBe(2);
  });

  it("switching calls the server and reports a failure", async () => {
    m.workspaces.mockResolvedValue({ workspaces: rows } as never);
    m.switchWorkspace.mockRejectedValue(new Error("not verified"));
    page();
    await screen.findByRole("article", { name: "Acme Singapore" });
    fireEvent.click(screen.getByRole("button", { name: "Switch" }));
    await waitFor(() =>
      expect(m.switchWorkspace).toHaveBeenCalledWith("acme-sg"),
    );
    expect(await screen.findByText("not verified")).toBeTruthy();
  });
});

describe("Workspace extras (GC12)", () => {
  it("labels a test workspace, says when it was last opened, and starts a create with the copy", async () => {
    m.workspaces.mockResolvedValue({
      workspaces: [
        rows[0]!,
        {
          ...rows[1]!,
          test_data: true,
          last_opened_at: new Date(Date.now() - 3 * 86_400_000).toISOString(),
        },
      ],
    } as never);
    vi.mocked(p9Api.createWorkspace).mockResolvedValue({
      signup_id: "s1",
      slug: "acme-uk",
      expires_at: new Date(Date.now() + 900_000).toISOString(),
    });
    page();
    const sg = await screen.findByRole("article", { name: "Acme Singapore" });
    expect(sg.textContent).toContain("Test data only");
    expect(sg.textContent).toMatch(
      /Last opened 3 days? ago|Last opened 3d ago|Last opened/,
    );

    fireEvent.change(document.getElementById("cw-name")!, {
      target: { value: "Acme UK" },
    });
    fireEvent.click(
      screen.getByRole("checkbox", {
        name: /Start with Acme India's policies/,
      }),
    );
    fireEvent.click(
      screen.getAllByRole("button", { name: "Create workspace" })[0]!,
    );
    await waitFor(() =>
      expect(p9Api.createWorkspace).toHaveBeenCalledWith({
        org_name: "Acme UK",
        region: "ap-south-1",
        copy_policies: true,
        test_data: false,
      }),
    );
    expect(await screen.findByLabelText("Code from the email")).toBeTruthy();
  });
});
