// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

/*
 * SCIM groups after the restyle: the pasted key is the only credential, a
 * key the server refuses never signs the console out, and deleting a group
 * still takes two clicks.
 */

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      users: vi.fn(),
      rbacRoles: vi.fn(),
      scimGroups: vi.fn(),
      scimGroupsView: vi.fn(),
      scimCreateGroup: vi.fn(),
      scimDeleteGroup: vi.fn(),
      scimPatchGroup: vi.fn(),
    },
  };
});

import { ApiError, SCIM_GROUP_EXT, api } from "../lib/api";
import { ScimGroups } from "./ScimGroups";

type Mock = ReturnType<typeof vi.fn>;
const m = api as unknown as {
  users: Mock;
  rbacRoles: Mock;
  scimGroups: Mock;
  scimGroupsView: Mock;
  scimCreateGroup: Mock;
  scimDeleteGroup: Mock;
  scimPatchGroup: Mock;
};

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const view = (onUnauthenticated = vi.fn()) => {
  render(
    <MemoryRouter>
      <ScimGroups onUnauthenticated={onUnauthenticated} />
    </MemoryRouter>,
  );
  return onUnauthenticated;
};

const paste = (key: string) =>
  fireEvent.change(screen.getByLabelText("API key"), {
    target: { value: key },
  });

beforeEach(() => {
  m.users.mockResolvedValue([
    { id: "u1", email: "a@acme.in", role: "analyst" },
  ]);
  m.rbacRoles.mockResolvedValue([]);
  m.scimGroupsView.mockResolvedValue([]);
  m.scimGroups.mockResolvedValue([
    {
      id: "g1",
      displayName: "Auditors",
      members: [{ value: "u1" }],
      [SCIM_GROUP_EXT]: { role: "auditor", rbacRole: "" },
    },
  ]);
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("the SCIM groups page", () => {
  it("reads the groups with the session but offers no new group without a key (M-7)", async () => {
    m.scimGroupsView.mockResolvedValue([
      {
        id: "g1",
        displayName: "Auditors",
        members: [{ value: "u1" }],
        [SCIM_GROUP_EXT]: { role: "auditor", rbacRole: "" },
      },
    ]);
    view();
    expect(await screen.findByText("Auditors")).toBeTruthy();
    expect(screen.getByText("role: auditor")).toBeTruthy();
    expect(screen.getByText(/Read-only with your session/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Edit" })).toBeNull();
    const button = screen.getByRole("button", { name: /New group/ });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    expect(m.scimGroups).not.toHaveBeenCalled();
    expect(
      screen.getByRole("link", { name: "Developers" }).getAttribute("href"),
    ).toBe("/developers");
  });

  it("says a refused key is not recognised, without signing out", async () => {
    m.scimGroups.mockRejectedValue(new ApiError(401, "unauthorized"));
    const onUnauthenticated = view();
    paste("dsdlp_sat_bad");
    expect(await screen.findByText(/did not recognise that key/)).toBeTruthy();
    expect(onUnauthenticated).not.toHaveBeenCalled();
  });

  it("lists the groups and deletes one only after the second click", async () => {
    m.scimDeleteGroup.mockResolvedValue(undefined);
    view();
    paste("dsdlp_sat_good");
    expect(await screen.findByText("Auditors")).toBeTruthy();
    expect(screen.getByText("role: auditor")).toBeTruthy();
    expect(screen.getByText("1 member")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    expect(m.scimDeleteGroup).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "Keep" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(m.scimDeleteGroup).toHaveBeenCalledWith("g1", "dsdlp_sat_good"),
    );
    expect(
      await screen.findByText(
        "Group Auditors deleted. Its members keep their roles.",
      ),
    ).toBeTruthy();
  });

  it("creates a group with the chosen role and never offers owner", async () => {
    m.scimCreateGroup.mockResolvedValue({});
    view();
    paste("dsdlp_sat_good");
    await screen.findByText("Auditors");
    fireEvent.click(screen.getByRole("button", { name: /New group/ }));
    const role = screen.getByLabelText("Maps members to the built-in role");
    fireEvent.keyDown(role, { key: "ArrowDown" });
    expect(
      screen.getAllByRole("option").map((o) => o.textContent),
    ).toEqual([
      "No role — members keep their role",
      "Admin",
      "Analyst",
      "Auditor",
    ]);
    fireEvent.click(screen.getByRole("option", { name: "Analyst" }));
    fireEvent.change(screen.getByLabelText("Display name"), {
      target: { value: "Analysts" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create group" }));
    await waitFor(() =>
      expect(m.scimCreateGroup).toHaveBeenCalledWith(
        { displayName: "Analysts", role: "analyst", rbacRole: "" },
        "dsdlp_sat_good",
      ),
    );
  });

  it("says when an Admin mapping waits for a second person (Govern N5)", async () => {
    m.scimGroups.mockResolvedValue([
      {
        id: "g2",
        displayName: "DLP Admins",
        members: [],
        [SCIM_GROUP_EXT]: { pendingRole: "admin", pendingApprovalId: "ca-1" },
      },
    ]);
    m.scimCreateGroup.mockResolvedValue({
      id: "g3",
      displayName: "More Admins",
      [SCIM_GROUP_EXT]: { pendingRole: "admin", pendingApprovalId: "ca-2" },
    });
    view();
    paste("dsdlp_sat_good");
    expect(
      await screen.findByText("Admin mapping waiting for approval"),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /New group/ }));
    fireEvent.change(screen.getByLabelText("Display name"), {
      target: { value: "More Admins" },
    });
    fireEvent.change(
      screen.getByLabelText("Maps members to the built-in role"),
      { target: { value: "admin" } },
    );
    fireEvent.click(screen.getByRole("button", { name: "Create group" }));
    expect(
      await screen.findByText(
        /The Admin mapping waits for another member of this workspace/,
      ),
    ).toBeTruthy();
  });
});
