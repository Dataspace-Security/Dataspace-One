// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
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

  it("links Legal hold to the retention page without a dead anchor", async () => {
    m.legalHold.mockResolvedValue(null);
    page();
    await screen.findByText("Legal hold");
    for (const a of screen.getAllByRole("link"))
      expect(a.getAttribute("href") ?? "").not.toContain("#legal-hold");
  });
});
