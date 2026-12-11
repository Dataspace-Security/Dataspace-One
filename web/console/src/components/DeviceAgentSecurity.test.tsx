// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";

vi.mock("../lib/agentSecurity", async () => {
  const actual = await vi.importActual<typeof import("../lib/agentSecurity")>(
    "../lib/agentSecurity",
  );
  return {
    ...actual,
    agentSecurityApi: {
      deviceTamper: vi.fn(),
      revealCode: vi.fn(),
      acknowledge: vi.fn(),
    },
  };
});
vi.mock("../lib/agentUpdate", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/agentUpdate")>(
      "../lib/agentUpdate",
    );
  return {
    ...actual,
    agentUpdateApi: {
      device: vi.fn(),
      deviceNow: vi.fn(),
      setDeviceMode: vi.fn(),
      restartAgent: vi.fn(),
    },
  };
});

import { agentSecurityApi } from "../lib/agentSecurity";
import { agentUpdateApi } from "../lib/agentUpdate";
import { DeviceAgentSecurity } from "./DeviceAgentSecurity";

const sec = vi.mocked(agentSecurityApi);
const upd = vi.mocked(agentUpdateApi);

const tamper = {
  tamper_protection: true,
  current_generation: 2,
  reported: true,
  state: {
    settings_seq: 3,
    code_generation: 2,
    tamper_protected: false,
    tamper_detected: false,
  },
  reports: [],
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("the device's agent and tamper protection", () => {
  it("shows the version, an older package agent waiting on its package manager, and the protection", async () => {
    upd.device.mockResolvedValue({
      agent_version: "1.1.0",
      ring: 0,
      ring_name: "pilot",
      state: "managed",
      target: "1.2.0",
      offered: "1.2.0",
    });
    sec.deviceTamper.mockResolvedValue(tamper);
    render(<DeviceAgentSecurity deviceId="d-1" os="linux" />);

    expect(
      await screen.findByText("waiting for its package manager (older agent)"),
    ).toBeTruthy();
    expect(
      screen.getByText(/install 1.2.0 on it once with its package manager/),
    ).toBeTruthy();
    expect(await screen.findByText("Protected")).toBeTruthy();
    // Without the kill-switch permission there is no code to show.
    expect(screen.queryByText("Show uninstall code")).toBeNull();
    // Nor, without the rollout permission, any update control.
    expect(screen.queryByText(/^Update to/)).toBeNull();
  });

  it("updates a package-installed device in one click and shows its progress", async () => {
    upd.device.mockResolvedValue({
      agent_version: "0.2.12",
      ring: 4,
      ring_name: "general",
      mode: "follow",
      latest: "0.2.13",
      auto_update: false,
    });
    upd.deviceNow.mockResolvedValue({ version: "0.2.13" });
    sec.deviceTamper.mockResolvedValue(tamper);
    render(<DeviceAgentSecurity deviceId="d-1" os="linux" canUpdate />);

    expect(
      await screen.findByText(
        /0.2.13 is available. Automatic agent updates are off/,
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/package repository/)).toBeNull();
    upd.device.mockResolvedValue({
      agent_version: "0.2.12",
      ring: 4,
      ring_name: "general",
      mode: "follow",
      latest: "0.2.13",
      direct_offer: "0.2.13",
      state: "installing",
      target: "0.2.13",
    });
    fireEvent.click(screen.getByText("Update to 0.2.13"));
    // A confirmation pop-up first; nothing is sent until it is confirmed.
    expect(
      await screen.findByText("Update this device to 0.2.13?"),
    ).toBeTruthy();
    expect(upd.deviceNow).not.toHaveBeenCalled();
    // The pop-up's own button (the last of the two with this name).
    fireEvent.click(
      screen.getAllByRole("button", { name: "Update to 0.2.13" }).at(-1)!,
    );
    await waitFor(() => expect(upd.deviceNow).toHaveBeenCalledWith("d-1"));
    expect(await screen.findByText(/^Updating to 0.2.13/)).toBeTruthy();
    expect(await screen.findByText("installing")).toBeTruthy();
    expect(screen.getByText(/It is offered 0.2.13: installing/)).toBeTruthy();
    // Offered already: no second Update button.
    expect(screen.queryByText("Update to 0.2.13")).toBeNull();
  });

  it("sets the device's own update mode", async () => {
    upd.device.mockResolvedValue({
      agent_version: "0.2.13",
      ring: 2,
      ring_name: "early",
      mode: "follow",
      latest: "0.2.13",
      auto_update: true,
    });
    upd.setDeviceMode.mockResolvedValue({ mode: "hold" });
    sec.deviceTamper.mockResolvedValue(tamper);
    render(<DeviceAgentSecurity deviceId="d-1" os="windows" canUpdate />);

    expect(await screen.findByText(/^Up to date/)).toBeTruthy();
    fireEvent.click(screen.getByText("Hold"));
    await waitFor(() =>
      expect(upd.setDeviceMode).toHaveBeenCalledWith("d-1", "hold"),
    );
    expect(await screen.findByText(/^Held: this device stays/)).toBeTruthy();
  });

  it("restarts only the agent, after saying the computer does not restart", async () => {
    upd.device.mockResolvedValue({
      agent_version: "0.2.13",
      ring: 4,
      ring_name: "general",
      mode: "follow",
      latest: "0.2.13",
      auto_update: true,
    });
    upd.restartAgent.mockResolvedValue({
      command_id: "c-1",
      status: "pending",
    });
    sec.deviceTamper.mockResolvedValue(tamper);
    render(<DeviceAgentSecurity deviceId="d-1" os="linux" canUpdate />);

    fireEvent.click(
      await screen.findByRole("button", { name: "Restart agent" }),
    );
    expect(
      await screen.findByText(/The computer\s+does not restart/),
    ).toBeTruthy();
    expect(upd.restartAgent).not.toHaveBeenCalled();
    fireEvent.click(
      screen.getAllByRole("button", { name: "Restart agent" }).at(-1)!,
    );
    await waitFor(() => expect(upd.restartAgent).toHaveBeenCalledWith("d-1"));
    expect(
      await screen.findByText(
        /^Restarting the agent at the device's next check-in/,
      ),
    ).toBeTruthy();
  });

  it("leaves tamper state out for a role that may not read it", async () => {
    upd.device.mockResolvedValue({
      agent_version: "1.1.0",
      ring: 4,
      ring_name: "general",
    });
    render(
      <DeviceAgentSecurity deviceId="d-1" os="linux" canReadTamper={false} />,
    );
    expect(await screen.findByText("Agent")).toBeTruthy();
    expect(sec.deviceTamper).not.toHaveBeenCalled();
    expect(screen.queryByText("Tamper protection")).toBeNull();
    expect(screen.queryByText(/Could not read/)).toBeNull();
  });

  it("asks for a reason, then shows the code once, copyable", async () => {
    upd.device.mockResolvedValue({
      agent_version: "1.1.0",
      ring: 4,
      ring_name: "general",
    });
    sec.deviceTamper.mockResolvedValue(tamper);
    sec.revealCode.mockResolvedValue({
      code: "ABCD-EFGH-JKMN-PQRS",
      generation: 2,
      current_generation: 2,
      device_generation: 2,
    });
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
    render(<DeviceAgentSecurity deviceId="d-1" os="windows" canReveal />);

    fireEvent.click(await screen.findByText("Show uninstall code"));
    expect(sec.revealCode).not.toHaveBeenCalled();
    const show = screen.getByText("Show code") as HTMLButtonElement;
    expect(show.disabled).toBe(true);
    fireEvent.change(
      screen.getByLabelText("Reason (recorded in the audit log)"),
      {
        target: { value: "retiring the laptop for repair" },
      },
    );
    fireEvent.click(show);

    await waitFor(() =>
      expect(screen.getByTestId("uninstall-code").textContent).toBe(
        "ABCD-EFGH-JKMN-PQRS",
      ),
    );
    expect(sec.revealCode).toHaveBeenCalledWith(
      "d-1",
      "retiring the laptop for repair",
    );
    fireEvent.click(screen.getByText("Copy"));
    await waitFor(() =>
      expect(writeText).toHaveBeenCalledWith("ABCD-EFGH-JKMN-PQRS"),
    );
    fireEvent.click(screen.getByText("Done"));
    expect(screen.queryByTestId("uninstall-code")).toBeNull();
  });

  it("offers no code before the workspace has one, and lists open reports", async () => {
    upd.device.mockResolvedValue({
      agent_version: "1.1.0",
      ring: 4,
      ring_name: "general",
    });
    sec.deviceTamper.mockResolvedValue({
      ...tamper,
      tamper_protection: false,
      current_generation: 0,
      state: {
        ...tamper.state,
        tamper_detected: true,
        tamper_reason: "config.json edited",
      },
      reports: [
        {
          id: "r-1",
          device_id: "d-1",
          hostname: "fin-lt-07",
          kind: "config_tampered",
          occurred_at: "2026-11-24T08:00:00Z",
          received_at: "2026-11-24T08:00:01Z",
        },
      ],
    });
    sec.acknowledge.mockResolvedValue({ acknowledged: 1 });
    render(<DeviceAgentSecurity deviceId="d-1" os="linux" canReveal />);

    expect(await screen.findByText("Tampering detected")).toBeTruthy();
    expect(screen.getByText("Settings file changed")).toBeTruthy();
    expect(screen.queryByText("Show uninstall code")).toBeNull();
    fireEvent.click(screen.getByText("Mark these reports as dealt with"));
    await waitFor(() => expect(sec.acknowledge).toHaveBeenCalledWith("d-1"));
  });
});
