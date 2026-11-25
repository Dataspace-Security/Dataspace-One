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

vi.mock("../lib/agentSecurity", async () => {
  const actual = await vi.importActual<typeof import("../lib/agentSecurity")>(
    "../lib/agentSecurity",
  );
  return {
    ...actual,
    agentSecurityApi: {
      get: vi.fn(),
      setProtection: vi.fn(),
      rotate: vi.fn(),
      summary: vi.fn(),
      acknowledge: vi.fn(),
    },
  };
});

import { agentSecurityApi, type AgentSecurity } from "../lib/agentSecurity";
import { SecurityControls } from "./SecurityControls";

const m = vi.mocked(agentSecurityApi);

const session = (role: string) => ({
  user_id: "u-1",
  tenant_id: "t-1",
  email: `${role}@alpha.example`,
  role,
  may_view_evidence: false,
});

const settings = (s: Partial<AgentSecurity> = {}): AgentSecurity => ({
  configured: false,
  tamper_protection: false,
  version: 0,
  code_generation: 0,
  progress: { devices: 12, renewed: 0, codes_current: 0, settings_current: 0 },
  approval_mode: "direct",
  available: true,
  ...s,
});

const page = (role: string) =>
  render(
    <MemoryRouter>
      <SecurityControls session={session(role)} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Security controls", () => {
  it("starts off, and turning protection on names what happens and asks once", async () => {
    m.get.mockResolvedValue(settings());
    m.summary.mockResolvedValue({
      devices_tampered: 0,
      open_reports: 0,
      recent: [],
    });
    m.setProtection.mockResolvedValue(
      settings({
        configured: true,
        tamper_protection: true,
        code_generation: 1,
      }),
    );
    page("admin");

    const sw = (await screen.findByRole("switch")) as HTMLInputElement;
    expect(sw.checked).toBe(false);
    for (const os of ["Windows", "macOS", "Linux"])
      expect(screen.getByText(os)).toBeTruthy();

    fireEvent.click(sw);
    expect(m.setProtection).not.toHaveBeenCalled();
    expect(screen.getByText(/needs that device's uninstall code/)).toBeTruthy();
    fireEvent.click(screen.getByText("Turn on"));
    await waitFor(() => expect(m.setProtection).toHaveBeenCalledWith(true));
    expect(await screen.findByText(/Tamper protection is on/)).toBeTruthy();
  });

  it("lets only the owner rotate, says what rotating does, and shows progress", async () => {
    m.get.mockResolvedValue(
      settings({
        configured: true,
        tamper_protection: true,
        code_generation: 2,
        secrets_rotated_at: "2026-11-24T08:00:00Z",
        progress: {
          rotated_at: "2026-11-24T08:00:00Z",
          devices: 12,
          renewed: 9,
          codes_current: 10,
          settings_current: 12,
        },
      }),
    );
    m.summary.mockResolvedValue({
      devices_tampered: 0,
      open_reports: 0,
      recent: [],
    });
    m.rotate.mockResolvedValue(settings());

    page("admin");
    expect(
      await screen.findByText("Only the workspace owner can rotate."),
    ).toBeTruthy();
    expect(screen.getByText("9/12")).toBeTruthy();
    expect(screen.getByText("12/12")).toBeTruthy();
    cleanup();

    page("owner");
    const open = await screen.findByText("Rotate all agent secrets", {
      selector: "button",
    });
    // On the page it is the danger outline; the filled red is the confirm's.
    expect(open.getAttribute("data-variant")).toBe("destructive-outline");
    expect(open.className).not.toMatch(/(^|\s)bg-destructive(\s|$)/);
    fireEvent.click(open);
    expect(
      screen.getByText(/codes already handed out stop working/),
    ).toBeTruthy();
    expect(m.rotate).not.toHaveBeenCalled();
    expect(screen.getByText("Rotate now").className).toMatch(
      /(^|\s)bg-destructive(\s|$)/,
    );
    fireEvent.click(screen.getByText("Rotate now"));
    await waitFor(() => expect(m.rotate).toHaveBeenCalledWith(""));
  });

  it("asks for a reason and reports a request when a second person must approve", async () => {
    m.get.mockResolvedValue(settings({ approval_mode: "two_person" }));
    m.summary.mockResolvedValue({
      devices_tampered: 0,
      open_reports: 0,
      recent: [],
    });
    m.rotate.mockResolvedValue({ approval_id: "ca-1", status: "pending" });
    page("owner");

    fireEvent.click(
      await screen.findByText("Rotate all agent secrets", {
        selector: "button",
      }),
    );
    const ask = screen.getByText("Ask for approval") as HTMLButtonElement;
    expect(ask.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Reason (required)"), {
      target: { value: "Former admin left on Friday" },
    });
    expect(ask.disabled).toBe(false);
    fireEvent.click(ask);
    await waitFor(() =>
      expect(m.rotate).toHaveBeenCalledWith("Former admin left on Friday"),
    );
    expect(
      await screen.findByText(/until a second person approves it/),
    ).toBeTruthy();
  });

  it("lists open tamper reports, and an auditor reads without acting", async () => {
    m.get.mockResolvedValue(
      settings({ configured: true, tamper_protection: true }),
    );
    m.summary.mockResolvedValue({
      devices_tampered: 1,
      open_reports: 1,
      recent: [
        {
          id: "r-1",
          device_id: "d-1",
          hostname: "fin-lt-07",
          kind: "uninstall_refused",
          detail: "a wrong uninstall code was given",
          occurred_at: "2026-11-24T08:00:00Z",
          received_at: "2026-11-24T08:00:01Z",
        },
      ],
    });
    m.acknowledge.mockResolvedValue({ acknowledged: 1 });

    page("auditor");
    expect(await screen.findByText("fin-lt-07")).toBeTruthy();
    expect(screen.getByText("Uninstall refused")).toBeTruthy();
    expect(screen.queryByText("Dealt with")).toBeNull();
    expect((screen.getByRole("switch") as HTMLInputElement).disabled).toBe(
      true,
    );
    cleanup();

    page("admin");
    fireEvent.click(await screen.findByText("Dealt with"));
    await waitFor(() => expect(m.acknowledge).toHaveBeenCalledWith("d-1"));
  });
});
