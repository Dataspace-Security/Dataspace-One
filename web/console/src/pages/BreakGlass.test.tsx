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
    api: {
      ...actual.api,
      breakGlass: vi.fn(),
      breakGlassRequest: vi.fn(),
      breakGlassRevoke: vi.fn(),
      members: vi.fn(async () => []),
    },
  };
});

vi.mock("../lib/identity", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/identity")>("../lib/identity");
  return {
    ...actual,
    identityApi: { ...actual.identityApi, securityIdentity: vi.fn() },
  };
});

import { api } from "../lib/api";
import { identityApi } from "../lib/identity";
import { BreakGlass } from "./BreakGlass";

const m = vi.mocked(api);
const idm = vi.mocked(identityApi);

const session = (role: string) => ({
  user_id: "u-me",
  tenant_id: "t-1",
  email: `${role}@alpha.example`,
  role,
  may_view_evidence: false,
});

const page = (role: string) =>
  render(
    <MemoryRouter>
      <BreakGlass session={session(role)} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Break-glass", () => {
  it("does not promise an analyst an instant elevation it cannot know about", async () => {
    m.breakGlass.mockResolvedValue([]);
    page("analyst");
    expect(
      await screen.findByRole("button", { name: /Request emergency access/ }),
    ).toBeTruthy();
    expect(
      screen.queryByRole("button", { name: /Start emergency access/ }),
    ).toBeNull();
    expect(idm.securityIdentity).not.toHaveBeenCalled();
    // The exceptions and the role scope are said, as before.
    expect(
      screen.getByText(/minus the acts that\s+widen the grant/),
    ).toBeTruthy();
    expect(screen.getByText(/Your own grants\./)).toBeTruthy();
    expect(screen.getByText(/No one is elevated right now/)).toBeTruthy();
  });

  it("sends the minutes the selected chip shows", async () => {
    m.breakGlass.mockResolvedValue([]);
    idm.securityIdentity.mockResolvedValue({
      breakglass_two_person: false,
      breakglass_max_minutes: 60,
    } as never);
    m.breakGlassRequest.mockResolvedValue({
      id: "g-1",
      user_id: "u-me",
      user_email: "owner@alpha.example",
      reason: "x",
      requested_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 3600_000).toISOString(),
    });
    page("owner");
    const start = await screen.findByRole("button", {
      name: /Start emergency access/,
    });
    expect(screen.queryByRole("tab", { name: "2 hours" })).toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: "1 hour" }));
    expect(
      screen.getByRole("tab", { name: "1 hour" }).getAttribute("aria-selected"),
    ).toBe("true");
    fireEvent.change(screen.getByLabelText("Reason (required)"), {
      target: { value: "The policy engine is down and needs a restart" },
    });
    fireEvent.click(start);
    await waitFor(() =>
      expect(m.breakGlassRequest).toHaveBeenCalledWith(
        "The policy engine is down and needs a restart",
        60,
      ),
    );
  });

  it("links the Audit log without filters it would not apply", async () => {
    m.breakGlass.mockResolvedValue([]);
    page("auditor");
    await screen.findByText(/read-only: the auditor's view of it/);
    for (const a of screen.getAllByRole("link"))
      expect(a.getAttribute("href") ?? "").not.toMatch(/^\/audit\?/);
  });

  it("shows the server's message when grants cannot load", async () => {
    m.breakGlass.mockRejectedValue(new Error("the database is not reachable"));
    page("owner");
    expect(
      await screen.findByText("the database is not reachable"),
    ).toBeTruthy();
  });

  it("names everyone the server alerts: active owners and admins, not suspended owners", async () => {
    m.breakGlass.mockResolvedValue([]);
    m.members.mockResolvedValue([
      { id: "1", email: "olga@acme.in", role: "owner", disabled: false },
      { id: "2", email: "adam@acme.in", role: "admin", disabled: false },
      { id: "3", email: "sam@acme.in", role: "owner", disabled: true },
      { id: "4", email: "ana@acme.in", role: "analyst", disabled: false },
    ] as never);
    page("analyst");
    expect(await screen.findByText(/olga · Owner/)).toBeTruthy();
    expect(screen.getByText(/adam · Admin/)).toBeTruthy();
    expect(screen.queryByText(/sam ·/)).toBeNull();
    expect(screen.queryByText(/ana ·/)).toBeNull();
  });

  it("names who ended a grant early, not their account id", async () => {
    const past = new Date(Date.now() - 3600_000).toISOString();
    m.breakGlass.mockResolvedValue([
      {
        id: "g-1",
        user_id: "u-x",
        user_email: "ana@acme.in",
        reason: "Engine restart",
        requested_at: past,
        expires_at: past,
        revoked_at: past,
        revoked_by: "7c9e6679-7425-40de-944b-e07fc1f90ae7",
        end_reason: "revoked",
      },
    ] as never);
    m.members.mockResolvedValue([
      { id: "7c9e6679-7425-40de-944b-e07fc1f90ae7", email: "olga@acme.in", role: "owner", disabled: false },
    ] as never);
    const { container } = page("owner");
    const chip = await screen.findByText("Ended early");
    await waitFor(() =>
      expect(chip.closest("[title]")?.getAttribute("title")).toBe("ended early, by olga"),
    );
    expect(container.innerHTML).not.toContain("7c9e6679");
  });
});
