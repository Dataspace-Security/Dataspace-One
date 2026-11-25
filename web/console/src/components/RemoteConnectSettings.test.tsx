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
import { TooltipProvider } from "@/components/ui/tooltip";

vi.mock("../lib/remote", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/remote")>("../lib/remote");
  return {
    ...actual,
    remoteApi: {
      ...actual.remoteApi,
      settings: vi.fn(),
      saveSettings: vi.fn(),
    },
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

import {
  remoteApi,
  remoteConnectState,
  type RemoteSettings,
} from "../lib/remote";
import { itOpsApi } from "../lib/itOps";
import {
  CAPABILITY_FIRST,
  RemoteConnectSettings,
} from "./RemoteConnectSettings";

const owner = {
  user_id: "u",
  tenant_id: "t",
  email: "o@example.com",
  role: "owner",
  may_view_evidence: true,
};

function settings(enabled: boolean): RemoteSettings {
  return {
    enabled,
    unattended_enabled: false,
    recording_enabled: false,
    recording_retention_days: 30,
    available: true,
    turn: true,
    can: [],
    owner: true,
  };
}

function capability(enabled: boolean) {
  return {
    can_change: true,
    capabilities: [
      {
        name: "remote_connect",
        label: "Remote connect",
        description: "",
        enabled,
        options: {},
        permissions: [],
        held: [],
      },
    ],
  };
}

function setup(cardOn: boolean, capOn: boolean) {
  vi.mocked(remoteApi.settings).mockResolvedValue(settings(cardOn));
  vi.mocked(itOpsApi.capabilities).mockResolvedValue(capability(capOn));
  render(
    <TooltipProvider>
      <MemoryRouter>
        <RemoteConnectSettings session={owner} />
      </MemoryRouter>
    </TooltipProvider>,
  );
}

// Radix measures an open tooltip; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("remoteConnectState", () => {
  it("needs both switches to be on", () => {
    expect(remoteConnectState(false, true)).toBe("off");
    expect(remoteConnectState(false, false)).toBe("off");
    expect(remoteConnectState(true, true)).toBe("on");
    expect(remoteConnectState(true, false)).toBe("capability_off");
    // Unread capability: the card decides, nothing is invented.
    expect(remoteConnectState(true, undefined)).toBe("on");
  });
});

describe("Remote connect card", () => {
  it("says Off when the card is off", async () => {
    setup(false, true);
    const chip = await screen.findByTestId("remote-connect-state");
    expect(chip.textContent).toBe("Off");
    expect(chip.dataset.tone).toBe("neutral");
    const sw = screen.getByRole("switch", {
      name: "Allow remote connect in this workspace",
    }) as HTMLInputElement;
    await waitFor(() => expect(itOpsApi.capabilities).toHaveBeenCalled());
    expect(sw.disabled).toBe(false);
  });

  it("says On when the card and the capability are both on", async () => {
    setup(true, true);
    await waitFor(() =>
      expect(screen.getByTestId("remote-connect-state").textContent).toBe(
        "On",
      ),
    );
    expect(screen.getByTestId("remote-connect-state").dataset.tone).toBe(
      "success",
    );
  });

  it("warns when the card is on but the capability is off, and still lets it be turned off", async () => {
    setup(true, false);
    await waitFor(() =>
      expect(screen.getByTestId("remote-connect-state").textContent).toBe(
        "Card on, capability off: sessions will not start",
      ),
    );
    expect(screen.getByTestId("remote-connect-state").dataset.tone).toBe(
      "warning",
    );
    const sw = screen.getByRole("switch", {
      name: "Allow remote connect in this workspace",
    }) as HTMLInputElement;
    expect(sw.disabled).toBe(false);
  });

  it("will not turn on while the capability is off, and says why", async () => {
    setup(false, false);
    const wrap = await screen.findByTestId("remote-connect-switch-wrap");
    const sw = screen.getByRole("switch", {
      name: "Allow remote connect in this workspace",
    }) as HTMLInputElement;
    expect(sw.disabled).toBe(true);
    fireEvent.focus(wrap);
    expect(
      (await screen.findAllByText(CAPABILITY_FIRST)).length,
    ).toBeGreaterThan(0);
    expect(remoteApi.saveSettings).not.toHaveBeenCalled();
  });
});
