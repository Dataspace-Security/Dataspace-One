// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../lib/api";
import { OrganizationPage } from "./OrganizationPage";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("OrganizationPage", () => {
  it("creates an organisation when there is none", async () => {
    vi.spyOn(api, "organization").mockResolvedValue({
      organization: null,
      can_change: true,
      workspaces: [],
      attachable: [],
    });
    const create = vi
      .spyOn(api, "createOrganization")
      .mockResolvedValue({ id: "o", name: "Acme", created_at: "" });
    render(<OrganizationPage onUnauthenticated={() => {}} />);
    fireEvent.change(await screen.findByLabelText("Organisation name"), {
      target: { value: "Acme" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Create organisation" }),
    );
    await waitFor(() => expect(create).toHaveBeenCalledWith("Acme"));
  });

  it("shows no figures for a workspace the person is not in", async () => {
    vi.spyOn(api, "organization").mockResolvedValue({
      organization: { id: "o", name: "Acme Group", created_at: "" },
      can_change: false,
      workspaces: [
        {
          id: "a",
          slug: "acme-in",
          name: "Acme India",
          plan: "team",
          current: true,
          role: "admin",
          devices: 12,
          reporting: 10,
          open_incidents: 2,
        },
        {
          id: "b",
          slug: "acme-eu",
          name: "Acme EU",
          plan: "team",
          current: false,
        },
      ],
      attachable: [],
    });
    render(<OrganizationPage onUnauthenticated={() => {}} />);
    expect(await screen.findByText("Acme Group")).toBeTruthy();
    expect(screen.getByText("not a member")).toBeTruthy();
    expect(screen.getByText("12")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Take out" })).toBeNull();
  });
});
