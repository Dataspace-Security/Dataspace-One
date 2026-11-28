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
  return { ...actual, agentUpdateApi: { device: vi.fn() } };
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
  it("shows the version, an install its package manager updates, and the protection", async () => {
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

    expect(await screen.findByText("updated by package manager")).toBeTruthy();
    expect(
      screen.getByText(/takes it from your package repository/),
    ).toBeTruthy();
    expect(await screen.findByText("Protected")).toBeTruthy();
    // Without the kill-switch permission there is no code to show.
    expect(screen.queryByText("Show uninstall code")).toBeNull();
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
