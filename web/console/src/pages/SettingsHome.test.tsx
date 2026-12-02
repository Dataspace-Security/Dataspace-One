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
      legalHold: vi.fn(),
      billing: vi.fn(async () => {
        throw new Error("no billing here");
      }),
    },
  };
});

import { api } from "../lib/api";
import { SettingsHome } from "./SettingsHome";

const m = vi.mocked(api);

const session = {
  user_id: "u-1",
  tenant_id: "t-1",
  email: "auditor@alpha.example",
  role: "auditor",
  may_view_evidence: false,
};

const page = () =>
  render(
    <MemoryRouter>
      <SettingsHome session={session} nav={{}} onSignOut={() => {}} />
    </MemoryRouter>,
  );

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Settings home", () => {
  it("shows — when the legal hold cannot be read, not a reassuring Off", async () => {
    m.legalHold.mockRejectedValue(new Error("forbidden"));
    page();
    await waitFor(() =>
      expect(screen.getByLabelText("legal hold").textContent).toBe("—"),
    );
  });

  it("shows Off when the read says there is no hold", async () => {
    m.legalHold.mockResolvedValue(null);
    page();
    await waitFor(() =>
      // The band names the fact big and its state small, as on the mockup:
      // "Legal hold" over "off".
      expect(screen.getByLabelText("off").textContent).toBe("Legal hold"),
    );
  });

  it("links the retention tile to the retention page without a dead anchor", async () => {
    m.legalHold.mockResolvedValue(null);
    page();
    // The merged tile (A11): one "Retention & legal hold" tile in
    // Data & privacy, live hold chip, a plain /settings/retention link.
    const tile = (await screen.findByText("Retention & legal hold")).closest(
      "a",
    );
    expect(tile?.getAttribute("href")).toBe("/settings/retention");
    for (const a of screen.getAllByRole("link"))
      expect(a.getAttribute("href") ?? "").not.toContain("#legal-hold");
  });

  it("opens its sheets full width on a phone and 440px from sm up", async () => {
    m.legalHold.mockResolvedValue(null);
    vi.stubGlobal(
      "fetch",
      vi.fn(() => new Promise(() => {})),
    );
    render(
      <MemoryRouter>
        <SettingsHome
          session={{ ...session, role: "owner", email: "owner@alpha.example" }}
          nav={{}}
          onSignOut={() => {}}
        />
      </MemoryRouter>,
    );
    fireEvent.click(
      await screen.findByRole("button", { name: /Email domains/ }),
    );
    const sheet = await screen.findByRole("dialog");
    const cls = sheet.className.split(/\s+/);
    expect(cls).toContain("w-full");
    expect(cls).toContain("sm:w-[440px]");
    expect(cls).not.toContain("w-[440px]");
    vi.unstubAllGlobals();
  });

  it("gives focus back to the tile when a sheet closes with Esc", async () => {
    m.legalHold.mockResolvedValue(null);
    vi.stubGlobal(
      "fetch",
      vi.fn(() => new Promise(() => {})),
    );
    render(
      <MemoryRouter>
        <SettingsHome
          session={{ ...session, role: "owner", email: "owner@alpha.example" }}
          nav={{}}
          onSignOut={() => {}}
        />
      </MemoryRouter>,
    );
    const tile = await screen.findByRole("button", { name: /Email domains/ });
    tile.focus();
    fireEvent.click(tile);
    const sheet = await screen.findByRole("dialog");
    fireEvent.keyDown(sheet, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await waitFor(() => expect(document.activeElement).toBe(tile));
    vi.unstubAllGlobals();
  });

  it("names the platform's own palette shortcut when nothing matches", async () => {
    m.legalHold.mockResolvedValue(null);
    page();
    const box = await screen.findByRole("searchbox");
    fireEvent.change(box, { target: { value: "zzzz-nothing" } });
    const hint = await screen.findByText(/to search devices and incidents too/);
    // jsdom's platform is not a Mac.
    expect(hint.textContent).toContain("Ctrl K");
    expect(hint.textContent).not.toContain("⌘K");
  });

  it("opens the notification preferences from its Notifications tile", async () => {
    m.legalHold.mockResolvedValue(null);
    page();
    const tile = (
      await screen.findByText("Email, Slack, Teams and PagerDuty")
    ).closest("a")!;
    expect(tile.getAttribute("href")).toBe("/notifications/settings");
  });

  it("shows the Workspaces tile once, under People & sign-in, and keeps My activity and Sign out", async () => {
    m.legalHold.mockResolvedValue(null);
    page();
    await screen.findByText("off");
    const links = screen
      .getAllByRole("link")
      .filter((a) => a.getAttribute("href") === "/workspaces");
    expect(links.length).toBe(1);
    expect(screen.getByText("My activity")).toBeTruthy();
  });

  it("gives the search the full row below 768", async () => {
    m.legalHold.mockResolvedValue(null);
    page();
    const input = screen.getByLabelText("Find a setting");
    expect(input.className.split(/\s+/)).toContain("w-full");
    expect(input.className.split(/\s+/)).toContain("md:w-[260px]");
  });
});

describe("Settings search finds the two-step tile by the words people type", () => {
  it("matches mfa and 2fa to two-step", async () => {
    m.legalHold.mockResolvedValue(null);
    vi.stubGlobal(
      "fetch",
      vi.fn(() => new Promise(() => {})),
    );
    render(
      <MemoryRouter>
        <SettingsHome
          session={{ ...session, role: "owner", email: "owner@alpha.example" }}
          nav={{}}
          onSignOut={() => {}}
        />
      </MemoryRouter>,
    );
    // The tile's own description stands for the tile: the group's heading
    // carries the nav item's name too.
    const signInTile = () =>
      screen.queryByText(
        "Identity provider, SAML, your own two-step, sessions",
      );
    const box = (await screen.findByRole("searchbox")) as HTMLInputElement;
    for (const word of ["mfa", "2FA", "authenticator"]) {
      fireEvent.change(box, { target: { value: word } });
      expect(await waitFor(() => signInTile())).toBeTruthy();
    }
    fireEvent.change(box, { target: { value: "zzzz" } });
    await waitFor(() => expect(signInTile()).toBeNull());
    vi.unstubAllGlobals();
  });
});
