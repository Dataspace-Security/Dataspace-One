// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

Element.prototype.scrollIntoView = vi.fn();

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      rbacRoles: vi.fn(),
      rbacPending: vi.fn(),
      rbacPermissions: vi.fn(),
      rbacCreateRole: vi.fn(),
      rbacUpdateRole: vi.fn(),
      rbacDeleteRole: vi.fn(),
      rbacUserRoles: vi.fn(),
      rbacSetUserRoles: vi.fn(),
      users: vi.fn(),
    },
  };
});

import { MemoryRouter } from "react-router-dom";
import { api } from "../lib/api";
import { Roles } from "./Roles";

const m = api as unknown as {
  rbacRoles: ReturnType<typeof vi.fn>;
  rbacPending: ReturnType<typeof vi.fn>;
  rbacPermissions: ReturnType<typeof vi.fn>;
  rbacCreateRole: ReturnType<typeof vi.fn>;
  rbacUpdateRole: ReturnType<typeof vi.fn>;
  rbacDeleteRole: ReturnType<typeof vi.fn>;
  rbacUserRoles: ReturnType<typeof vi.fn>;
  rbacSetUserRoles: ReturnType<typeof vi.fn>;
  users: ReturnType<typeof vi.fn>;
};

const session = (role: string) => ({
  user_id: "u",
  tenant_id: "t",
  email: `${role}@acme.in`,
  role,
  may_view_evidence: false,
});

beforeEach(() => {
  m.rbacRoles.mockResolvedValue([]);
  m.rbacPending.mockResolvedValue([]);
  m.rbacPermissions.mockResolvedValue({
    permissions: [
      { name: "patch.approve", description: "Approve patches", group: "patch" },
      { name: "patch.deploy", description: "Deploy patches", group: "patch" },
    ],
    builtin: {},
  });
  m.users.mockResolvedValue([]);
  m.rbacUserRoles.mockResolvedValue(undefined);
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("the Roles page", () => {
  // Regression: a refused create closed the form and threw away the name,
  // description and permissions typed into it.
  it("keeps the form, with what was typed, when the server refuses", async () => {
    m.rbacCreateRole.mockRejectedValue(
      new Error("a role with this name already exists"),
    );
    render(
      <MemoryRouter>
        <Roles session={session("owner")} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );

    fireEvent.click(await screen.findByRole("button", { name: /New role/ }));
    fireEvent.change(await screen.findByLabelText("Name"), {
      target: { value: "patch-reviewer" },
    });
    fireEvent.change(screen.getByLabelText("Description"), {
      target: { value: "reviews patches" },
    });
    const form = screen.getByLabelText("Name").closest("form")!;
    fireEvent.click(within(form).getByText("patch.approve"));
    fireEvent.click(screen.getByRole("button", { name: "Create role" }));

    await screen.findByText("a role with this name already exists");
    expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe(
      "patch-reviewer",
    );
    expect(
      (screen.getByLabelText("Description") as HTMLInputElement).value,
    ).toBe("reviews patches");
  });

  // Regression: an admin was shown New role / Edit / Delete / Assign, and
  // every one of them answered 403 "insufficient permissions".
  it("offers an admin the roles to read and no way to change them", async () => {
    render(
      <MemoryRouter>
        <Roles session={session("admin")} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    await screen.findByText(/You can read them/);
    expect(screen.queryByRole("button", { name: /New role/ })).toBeNull();
  });

  // Regression: an analyst or auditor got the raw refusal of an endpoint the
  // page had no business calling for them.
  it("does not ask an analyst for roles it will refuse", async () => {
    render(
      <MemoryRouter>
        <Roles session={session("analyst")} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(
      (await screen.findAllByText(/visible to owners and admins/)).length,
    ).toBeGreaterThan(0);
    await waitFor(() => expect(m.rbacRoles).not.toHaveBeenCalled());
    expect(screen.queryByText("insufficient permissions")).toBeNull();
  });

  it("says who holds a role and how many lose it before a delete, then reports the delete as done", async () => {
    m.rbacRoles.mockResolvedValue([
      {
        name: "helper",
        description: "exports",
        permissions: ["patch.approve"],
        updated_at: "2026-11-29T00:00:00Z",
        holders: 1,
      },
    ]);
    m.rbacDeleteRole.mockResolvedValue(undefined);
    render(
      <MemoryRouter>
        <Roles session={session("owner")} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(await screen.findByText(/held by 1 person/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    const armed = screen.getByRole("button", {
      name: "Delete, 1 person loses it",
    });
    fireEvent.click(armed);
    await waitFor(() =>
      expect(m.rbacDeleteRole).toHaveBeenCalledWith("helper"),
    );
    const done = await screen.findByText(/Deleted helper\./);
    expect(done.closest("[class*='warning']")).toBeNull();
  });

  // D1: a held (202) grant was reported as applied with a green check.
  describe("when the change is held for a second person", () => {
    const power = {
      name: "power",
      description: "admin-level",
      permissions: ["patch.approve"],
      updated_at: "2026-11-29T00:00:00Z",
    };
    const held = {
      approval_id: "ap-1",
      status: "pending",
      action: "role.grant_admin",
    };

    it("says an assignment waits for approval, not that it applied", async () => {
      m.rbacRoles.mockResolvedValue([power]);
      m.users.mockResolvedValue([
        { id: "u-arjun", email: "arjun@acme.in", role: "analyst" },
      ]);
      m.rbacUserRoles.mockResolvedValue({
        user_id: "u-arjun",
        built_in: "analyst",
        roles: [],
        group_roles: [],
      });
      m.rbacSetUserRoles.mockResolvedValue(held);
      render(
        <MemoryRouter>
          <Roles session={session("owner")} onUnauthenticated={() => {}} />
        </MemoryRouter>,
      );

      const select = await screen.findByLabelText("Member");
      fireEvent.keyDown(select, { key: "ArrowDown" });
      const opt = await screen.findByRole("option", { name: /arjun@acme\.in/ });
      fireEvent.click(opt);
      const save = await screen.findByRole("button", {
        name: "Save assignment",
      });
      fireEvent.click(await screen.findByRole("button", { name: "power" }));
      fireEvent.click(save);

      await screen.findByText(/waits for another member of this workspace/);
      expect(m.rbacSetUserRoles).toHaveBeenCalledWith("u-arjun", ["power"]);
      expect(
        screen.queryByText(/now holds the selected custom roles/),
      ).toBeNull();
    });

    it("marks a held edit and a held assignment after a reload (M-5)", async () => {
      m.rbacRoles.mockResolvedValue([power]);
      m.rbacPending.mockResolvedValue([
        {
          approval_id: "a-1",
          route: "rbac.role_update",
          role_name: "power",
          expires_at: new Date(Date.now() + 3600_000).toISOString(),
        },
        {
          approval_id: "a-2",
          route: "rbac.user_roles",
          user_id: "u-arjun",
          roles: ["power"],
          expires_at: new Date(Date.now() + 3600_000).toISOString(),
        },
      ]);
      m.users.mockResolvedValue([
        { id: "u-arjun", email: "arjun@acme.in", role: "analyst" },
      ]);
      m.rbacUserRoles.mockResolvedValue({
        user_id: "u-arjun",
        built_in: "analyst",
        roles: [],
        group_roles: [],
      });
      render(
        <MemoryRouter>
          <Roles session={session("owner")} onUnauthenticated={() => {}} />
        </MemoryRouter>,
      );

      expect(await screen.findByText("Edit pending approval")).toBeTruthy();
      fireEvent.keyDown(screen.getByLabelText("Member"), { key: "ArrowDown" });
      const opt = await screen.findByRole("option", {
        name: /arjun@acme\.in.*pending approval/,
      });
      fireEvent.click(opt);
      const marker = await screen.findByText("power pending approval");
      expect(marker.closest("a")?.getAttribute("href")).toBe(
        "/change-approvals",
      );
    });

    it("says a role edit waits for approval, not that it was updated", async () => {
      m.rbacRoles.mockResolvedValue([power]);
      m.rbacUpdateRole.mockResolvedValue(held);
      render(
        <MemoryRouter>
          <Roles session={session("owner")} onUnauthenticated={() => {}} />
        </MemoryRouter>,
      );

      fireEvent.click(await screen.findByRole("button", { name: /Edit/ }));
      fireEvent.click(await screen.findByRole("button", { name: "Save" }));

      await screen.findByText(/waits for another member of this workspace/);
      expect(screen.queryByText(/Updated power/)).toBeNull();
    });
  });
});
