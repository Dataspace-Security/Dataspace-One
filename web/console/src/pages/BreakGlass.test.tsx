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
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      ...actual.api,
      breakGlass: vi.fn(),
      breakGlassList: vi.fn(),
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
import { fullTime } from "../lib/format";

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

// The page reads the list with may_request (BG-1); the tests set the grants
// on breakGlass and, where it matters, the answer on mayRequest.
let mayRequest: boolean | undefined;
beforeEach(() => {
  mayRequest = undefined;
  m.breakGlassList.mockImplementation(async () => ({
    grants: await m.breakGlass(),
    mayRequest,
  }));
});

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
    expect(screen.getByText(/^Your own grants$/)).toBeTruthy();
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
    // An owner whose custom role adds breakglass.request.
    mayRequest = true;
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
    ); // D11: the console's own time format, not the browser locale's.
    const until = (await m.breakGlassRequest.mock.results[0]!.value) as {
      expires_at: string;
    };
    expect(
      await screen.findByText(
        new RegExp(`Elevated until ${fullTime(until.expires_at)}\\.`),
      ),
    ).toBeTruthy();
  });

  it("links the Audit log without filters it would not apply", async () => {
    m.breakGlass.mockResolvedValue([]);
    page("auditor");
    await screen.findByText(/Every grant in the workspace, read-only/);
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
      {
        id: "7c9e6679-7425-40de-944b-e07fc1f90ae7",
        email: "olga@acme.in",
        role: "owner",
        disabled: false,
      },
    ] as never);
    const { container } = page("owner");
    const chip = await screen.findByText("Ended early");
    await waitFor(() =>
      expect(chip.closest("[title]")?.getAttribute("title")).toBe(
        "ended early, by olga",
      ),
    );
    expect(container.innerHTML).not.toContain("7c9e6679");
  });
});

describe("Break-glass History and the live banner", () => {
  const hourAgo = new Date(Date.now() - 3600_000).toISOString();
  const later = new Date(Date.now() + 3600_000).toISOString();
  const liveGrant = {
    id: "g-live",
    user_id: "u-x",
    user_email: "arjun@acme.in",
    reason: "Block USB during an incident",
    requested_at: hourAgo,
    expires_at: later,
  };
  const endedGrant = {
    id: "g-old",
    user_id: "u-x",
    user_email: "arjun@acme.in",
    reason: "Quarterly drill",
    requested_at: new Date(Date.now() - 100 * 3600_000).toISOString(),
    expires_at: new Date(Date.now() - 99 * 3600_000).toISOString(),
    end_reason: "expired",
  };

  it("names its columns and lists the running session first as Active", async () => {
    m.breakGlass.mockResolvedValue([endedGrant, liveGrant] as never);
    const { container } = page("owner");
    await screen.findByText("Active");
    const history = container.querySelector('section[aria-label="History"]')!;
    const heads = Array.from(history.querySelectorAll("th")).map(
      (th) => th.textContent,
    );
    expect(heads).toEqual([
      "Started",
      "Who",
      "Reason",
      "Length",
      "Status",
      "Audit log",
    ]);
    const rows = history.querySelectorAll("tbody tr");
    expect(rows[0]!.textContent).toContain("Active");
    expect(rows[1]!.textContent).toContain("Expired");
    expect(history.textContent).not.toMatch(/You may end any of them/);
    expect(screen.queryByRole("button", { name: /^View$/ })).toBeNull();
  });

  it("opens the End now confirm under the banner and puts the cursor in it", async () => {
    m.breakGlass.mockResolvedValue([liveGrant] as never);
    page("owner");
    fireEvent.click(await screen.findByRole("button", { name: "End now" }));
    const form = screen.getByRole("form", { name: /Confirm ending the grant/ });
    const banner = screen.getByRole("status");
    expect(banner.nextElementSibling).toBe(form);
    expect(document.activeElement).toBe(within(form).getByLabelText("Reason"));
  });

  it("keeps a focusable wrapper round the disabled request button, so its tooltip still shows", async () => {
    m.breakGlass.mockResolvedValue([] as never);
    page("analyst");
    const button = await screen.findByRole("button", {
      name: /emergency access/,
    });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    expect(button.parentElement?.getAttribute("tabindex")).toBe("0");
  });

  // BG-1: an owner or admin holds the set already; Start is not offered as
  // enabled, the reason and who can are said in people's words, and there
  // is still no way to skip the approvals.
  for (const role of ["owner", "admin"]) {
    it(`does not offer Start to an ${role} the server would refuse, and says who can`, async () => {
      m.breakGlass.mockResolvedValue([]);
      idm.securityIdentity.mockResolvedValue({
        breakglass_two_person: false,
      } as never);
      mayRequest = false;
      page(role);
      const start = await screen.findByRole("button", {
        name: /Start emergency access/,
      });
      expect((start as HTMLButtonElement).disabled).toBe(true);
      expect(
        (screen.getByLabelText("Reason (required)") as HTMLTextAreaElement)
          .disabled,
      ).toBe(true);
      const note = screen.getByTestId("bg-not-yours");
      expect(note.textContent).toMatch(/You already hold these permissions/);
      expect(note.textContent).toMatch(/for analysts/);
      expect(note.textContent).toMatch(/Settings › Roles/);
      expect(document.body.textContent).not.toMatch(/403/);
      expect(document.body.textContent).not.toMatch(
        /skip|bypass|without approval/i,
      );
    });
  }

  it("offers Start to whoever the server says may ask, even without the built-in role", async () => {
    m.breakGlass.mockResolvedValue([]);
    idm.securityIdentity.mockResolvedValue({
      breakglass_two_person: false,
    } as never);
    mayRequest = true;
    page("admin");
    await screen.findByRole("button", { name: /Start emergency access/ });
    expect(screen.queryByTestId("bg-not-yours")).toBeNull();
  });

  it("shows a refusal and a queued request beside the button, in people's words and the right tone", async () => {
    m.breakGlass.mockResolvedValue([]);
    mayRequest = true;
    m.breakGlassRequest.mockRejectedValueOnce(
      new Error("Insufficient permissions"),
    );
    page("analyst");
    const button = await screen.findByRole("button", {
      name: /emergency access/,
    });
    fireEvent.change(screen.getByLabelText("Reason (required)"), {
      target: { value: "The policy engine is down and needs a restart" },
    });
    fireEvent.click(button);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/Your role can.t start emergency access/);
    // In the form, next to the button, not at the top of the page.
    expect(
      within(
        screen.getByRole("region", { name: "Start emergency access" }),
      ).getByRole("alert"),
    ).toBe(alert);

    m.breakGlassRequest.mockResolvedValueOnce({
      queued: true,
      change_approval: {
        id: "ap-1",
        expires_at: new Date(Date.now() + 86_400_000).toISOString(),
      },
    } as never);
    fireEvent.click(button);
    const queued = await screen.findByText(
      /^Queued: your elevation takes effect only/,
    );
    expect(queued.closest("[class*='bg-tone-warning-bg']")).toBeTruthy();
  });
});
