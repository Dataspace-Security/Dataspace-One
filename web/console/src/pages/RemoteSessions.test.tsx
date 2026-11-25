// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/remote", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/remote")>("../lib/remote");
  return {
    ...actual,
    remoteApi: { ...actual.remoteApi, list: vi.fn(), settings: vi.fn() },
  };
});
vi.mock("../lib/itOps", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/itOps")>("../lib/itOps");
  return {
    ...actual,
    itOpsApi: { ...actual.itOpsApi, capabilities: vi.fn() },
  };
});

import { ApiError } from "../lib/api";
import { remoteApi } from "../lib/remote";
import { itOpsApi } from "../lib/itOps";
import { RemoteSessions } from "./RemoteSessions";

function session(role: string) {
  return {
    user_id: "u",
    tenant_id: "t",
    email: "x@example.com",
    role,
    may_view_evidence: true,
  };
}

function renderAs(role: string) {
  render(
    <MemoryRouter initialEntries={["/remote"]}>
      <RemoteSessions session={session(role)} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );
}

const capabilityOff = new ApiError(
  409,
  "Remote connect is switched off for this workspace.",
  "capability_off",
);

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Remote sessions with the capability off", () => {
  it("shows the empty state and a link to Security controls on 409 capability_off", async () => {
    vi.mocked(remoteApi.list).mockRejectedValue(capabilityOff);
    vi.mocked(remoteApi.settings).mockRejectedValue(capabilityOff);
    vi.mocked(itOpsApi.capabilities).mockRejectedValue(new Error("no"));
    renderAs("owner");
    expect(
      await screen.findByText(
        "Remote connect is switched off for this workspace",
      ),
    ).toBeTruthy();
    const link = screen.getByRole("link", {
      name: "Settings › Security controls",
    });
    expect(link.getAttribute("href")).toBe("/settings/security");
    expect(screen.getByText(/you switch on the Remote connect capability/)).toBeTruthy();
    // The refusal is the empty state, not an error box.
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByText(/No remote sessions yet/)).toBeNull();
  });

  it("tells everyone else that only the owner can switch it on", async () => {
    vi.mocked(remoteApi.list).mockRejectedValue(capabilityOff);
    vi.mocked(remoteApi.settings).mockRejectedValue(capabilityOff);
    vi.mocked(itOpsApi.capabilities).mockRejectedValue(new Error("no"));
    renderAs("analyst");
    expect(await screen.findByText(/Only the owner can\./)).toBeTruthy();
    expect(screen.queryByText(/you switch on/)).toBeNull();
  });

  it("shows the same state when the capability reads off, with the history still listed", async () => {
    vi.mocked(remoteApi.list).mockResolvedValue([]);
    vi.mocked(remoteApi.settings).mockResolvedValue({
      enabled: true,
      unattended_enabled: false,
      recording_enabled: false,
      recording_retention_days: 30,
      available: true,
      turn: true,
      can: [],
      owner: true,
    });
    vi.mocked(itOpsApi.capabilities).mockResolvedValue({
      can_change: true,
      capabilities: [
        {
          name: "remote_connect",
          label: "Remote connect",
          description: "",
          enabled: false,
          options: {},
          permissions: [],
          held: [],
        },
      ],
    });
    renderAs("owner");
    expect(
      await screen.findByText(
        "Remote connect is switched off for this workspace",
      ),
    ).toBeTruthy();
  });

  it("lists sessions as before when both switches are on", async () => {
    vi.mocked(remoteApi.list).mockResolvedValue([]);
    vi.mocked(remoteApi.settings).mockRejectedValue(new Error("x"));
    vi.mocked(itOpsApi.capabilities).mockRejectedValue(new Error("x"));
    renderAs("owner");
    expect(await screen.findByText("No remote sessions yet.")).toBeTruthy();
    expect(
      screen.queryByText("Remote connect is switched off for this workspace"),
    ).toBeNull();
  });
});
