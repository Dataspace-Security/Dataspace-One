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

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      rbacRoles: vi.fn(),
      rbacPermissions: vi.fn(),
      rbacCreateRole: vi.fn(),
      rbacUpdateRole: vi.fn(),
      rbacUserRoles: vi.fn(),
      rbacSetUserRoles: vi.fn(),
      users: vi.fn(),
    },
  };
});

import { api } from "../lib/api";
import { Roles } from "./Roles";

const m = api as unknown as {
  rbacRoles: ReturnType<typeof vi.fn>;
  rbacPermissions: ReturnType<typeof vi.fn>;
  rbacCreateRole: ReturnType<typeof vi.fn>;
  rbacUpdateRole: ReturnType<typeof vi.fn>;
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
    render(<Roles session={session("owner")} onUnauthenticated={() => {}} />);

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
    render(<Roles session={session("admin")} onUnauthenticated={() => {}} />);
    await screen.findByText(/You can read them/);
    expect(screen.queryByRole("button", { name: /New role/ })).toBeNull();
  });

  // Regression: an analyst or auditor got the raw refusal of an endpoint the
  // page had no business calling for them.
  it("does not ask an analyst for roles it will refuse", async () => {
    render(<Roles session={session("analyst")} onUnauthenticated={() => {}} />);
    expect(
      (await screen.findAllByText(/visible to owners and admins/)).length,
    ).toBeGreaterThan(0);
    await waitFor(() => expect(m.rbacRoles).not.toHaveBeenCalled());
    expect(screen.queryByText("insufficient permissions")).toBeNull();
  });

  // D1: a held (202) grant was reported as applied with a green check.
  describe("when the change is held for a second person", () => {
    const power = {
      name: "power",
      description: "admin-level",
      permissions: ["patch.approve"],
      updated_at: "2026-11-29T00:00:00Z",
    };
    const held = { approval_id: "ap-1", status: "pending" };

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
      render(<Roles session={session("owner")} onUnauthenticated={() => {}} />);

      const select = (await screen.findByLabelText("Member")) as HTMLSelectElement;
      await screen.findByRole("option", { name: /arjun@acme.in/ });
      fireEvent.change(select, { target: { value: "u-arjun" } });
      const save = await screen.findByRole("button", { name: "Save assignment" });
      fireEvent.click(await screen.findByRole("button", { name: "power" }));
      fireEvent.click(save);

      await screen.findByText(/waits for a second Owner or Admin/);
      expect(m.rbacSetUserRoles).toHaveBeenCalledWith("u-arjun", ["power"]);
      expect(screen.queryByText(/now holds the selected custom roles/)).toBeNull();
    });

    it("says a role edit waits for approval, not that it was updated", async () => {
      m.rbacRoles.mockResolvedValue([power]);
      m.rbacUpdateRole.mockResolvedValue(held);
      render(<Roles session={session("owner")} onUnauthenticated={() => {}} />);

      fireEvent.click(await screen.findByRole("button", { name: /Edit/ }));
      fireEvent.click(await screen.findByRole("button", { name: "Save" }));

      await screen.findByText(/waits for a second Owner or Admin/);
      expect(screen.queryByText(/Updated power/)).toBeNull();
    });
  });
});
