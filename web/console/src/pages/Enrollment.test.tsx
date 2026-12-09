// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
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
      enrollmentTokens: vi.fn(),
      deviceGroups: vi.fn(),
      authMethods: vi.fn(),
      createEnrollmentToken: vi.fn(),
      revokeEnrollmentToken: vi.fn(),
      createDeviceGroup: vi.fn(),
      devices: vi.fn(),
      home: vi.fn(),
    },
  };
});

vi.mock("../lib/api-p10", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p10")>("../lib/api-p10");
  return {
    ...actual,
    agentInstallers: vi.fn(() => Promise.reject(new Error("not hosted"))),
  };
});

import { api, type EnrollmentToken } from "../lib/api";
import { agentInstallers } from "../lib/api-p10";
import { Enrollment } from "./Enrollment";
import { JOIN_POLL_MS, NON_ADMIN_REASON } from "../components/OneDeviceEnrol";

const m = api as unknown as Record<string, ReturnType<typeof vi.fn>>;

const code =
  "dsone1.aHR0cHM6Ly9kbHAuYmFuay5leGFtcGxlOjg0NDN8ZHNkbHBfZW50X0FCQzEyMw";
const origin = "https://one.example.com";
const minted = {
  id: "tok-1",
  token: "dsdlp_ent_ABC123",
  label: "One device · Linux",
  max_uses: 1,
  expires_at: "2030-01-01T00:00:00Z",
  enrolment_code: code,
  installer_url: origin,
};

const admin = {
  user_id: "u",
  tenant_id: "t",
  email: "admin@acme.in",
  role: "admin",
  may_view_evidence: false,
};

function token(over: Partial<EnrollmentToken>): EnrollmentToken {
  return {
    id: "x",
    label: "Finance laptops",
    max_uses: 50,
    uses: 12,
    expires_at: "2030-01-01T00:00:00Z",
    usable: true,
    ...over,
  };
}

function renderPage(role = "admin", url = "/devices/add") {
  return render(
    <MemoryRouter initialEntries={[url]}>
      <Enrollment
        session={{ ...admin, role } as never}
        onUnauthenticated={() => {}}
      />
    </MemoryRouter>,
  );
}

let writeText: ReturnType<typeof vi.fn>;

beforeEach(() => {
  m.enrollmentTokens!.mockResolvedValue([]);
  m.deviceGroups!.mockResolvedValue([]);
  m.authMethods!.mockResolvedValue({ agent_distribution_enabled: true });
  m.createEnrollmentToken!.mockResolvedValue(minted);
  m.devices!.mockResolvedValue([]);
  m.home!.mockResolvedValue({
    counts: { live: 9, offline: 2, protected: 8, quarantined: 1 },
  });
  writeText = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText },
    configurable: true,
  });
  // The server's agent list: every system published.
  vi.stubGlobal(
    "fetch",
    vi.fn().mockResolvedValue({
      ok: true,
      text: async () =>
        [
          "aa  dssone-agent-windows-amd64.exe",
          "bb  dssone-agent-darwin-arm64",
          "cc  dssone-agent-linux-amd64",
        ].join("\n"),
    }),
  );
  // Radix measures the Switch thumb.
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

function osTile(name: string) {
  return screen.getByRole("radio", { name: new RegExp(`^${name}`) });
}

function commandText(container: HTMLElement): string {
  return (
    container.querySelector(
      "[data-slot=step-card] ~ [data-slot=step-card] [data-slot=code-block] code",
    )?.textContent ?? ""
  );
}

describe("Add devices: one device", () => {
  it("mints nothing on page load", async () => {
    renderPage();
    await screen.findByText("Choose the system");
    await waitFor(() => expect(m.authMethods).toHaveBeenCalled());
    expect(m.createEnrollmentToken).not.toHaveBeenCalled();
  });

  it("switches the command and the hint with the system", async () => {
    const { container } = renderPage();
    await screen.findByText("Choose the system");

    fireEvent.click(osTile("Windows"));
    expect(osTile("Windows").getAttribute("aria-checked")).toBe("true");
    expect(commandText(container)).toContain("install/windows.ps1");
    expect(
      screen.getByText("Or run this as administrator, in PowerShell:"),
    ).toBeTruthy();

    fireEvent.click(osTile("macOS"));
    expect(commandText(container)).toContain("install/unix.sh");
    expect(screen.getByText("Or run this in Terminal:")).toBeTruthy();

    fireEvent.click(osTile("Linux"));
    expect(commandText(container)).toContain("install/unix.sh");
    expect(
      screen.getByText("Or run this in a terminal, with sudo:"),
    ).toBeTruthy();
    // Until it is copied, the code is a placeholder.
    expect(commandText(container)).toContain("dsone1.…");
  });

  it("offers only the stamped installer, no command, when the server hosts one", async () => {
    vi.mocked(agentInstallers).mockResolvedValueOnce({
      schema: 1,
      version: "1.0.0",
      installers: [
        {
          file: "DSSOneSetup-x64.exe",
          kind: "exe",
          os: "windows",
          arch: "amd64",
          version: "1.0.0",
          size: 1,
          sha256: "b",
          signature: { signed: false },
        },
      ],
    } as never);
    renderPage();
    await screen.findByText("Choose the system");
    fireEvent.click(osTile("Windows"));
    expect(
      await screen.findByRole("button", { name: "Copy download link" }),
    ).toBeTruthy();
    expect(screen.queryByText(/For IT staff|Or run this/)).toBeNull();
    expect(screen.queryByText(/windows\.ps1/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Copy command" })).toBeNull();
  });

  it("mints exactly one single-use code on Copy, and copies the real command", async () => {
    const { container } = renderPage();
    await screen.findByText("Choose the system");
    fireEvent.click(osTile("Linux"));

    const copy = screen.getByRole("button", { name: /Copy command/ });
    await act(async () => {
      fireEvent.click(copy);
      fireEvent.click(copy);
    });
    await waitFor(() => expect(writeText).toHaveBeenCalled());

    expect(m.createEnrollmentToken).toHaveBeenCalledTimes(1);
    expect(m.createEnrollmentToken).toHaveBeenCalledWith(
      expect.objectContaining({ max_uses: 1, expires_in_days: 1 }),
    );
    expect(writeText).toHaveBeenLastCalledWith(
      `curl -fsSL ${origin}/install/unix.sh | sudo sh -s -- '${code}'`,
    );
    // The block now shows the command with the code in it.
    expect(commandText(container)).toContain(code);
    // A second copy, after the first finished, reuses the same code.
    await act(async () => {
      fireEvent.click(
        screen.getByRole("button", { name: /Copy command|Copied/ }),
      );
    });
    expect(m.createEnrollmentToken).toHaveBeenCalledTimes(1);
  });

  it("moves to joined when the code's use count goes up", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    const enrolled = new Date().toISOString();
    m.enrollmentTokens!.mockResolvedValue([]);
    renderPage();
    await screen.findByText("Choose the system");
    fireEvent.click(osTile("Linux"));
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: /Copy command/ }));
    });
    await screen.findByText(/Waiting for the device to check in/);

    // First poll: not used yet.
    m.enrollmentTokens!.mockResolvedValue([
      token({ id: "tok-1", max_uses: 1, uses: 0 }),
    ]);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(JOIN_POLL_MS);
    });
    expect(screen.queryByText(/joined/)).toBeNull();
    expect(m.devices).not.toHaveBeenCalled();

    // Then the device uses it.
    m.enrollmentTokens!.mockResolvedValue([
      token({ id: "tok-1", max_uses: 1, uses: 1, usable: false }),
    ]);
    m.devices!.mockResolvedValue([
      {
        ID: "dev-1",
        Hostname: "FIN-LT-042",
        OS: "linux",
        OSVersion: "6.8.0",
        Mode: "monitor",
        EnrolledAt: enrolled,
        DeviceGroupID: null,
      },
    ]);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(JOIN_POLL_MS);
    });
    await screen.findByText("FIN-LT-042 joined");
    const status = document.querySelector("[data-slot=live-status]")!;
    expect(status.getAttribute("data-state")).toBe("done");
    // The device's real mode, from the server.
    expect(within(status as HTMLElement).getByText("Monitoring")).toBeTruthy();
    expect(
      within(status as HTMLElement)
        .getByRole("link", { name: "Open device" })
        .getAttribute("href"),
    ).toBe("/devices?device=dev-1");
  });

  it("shows the downloads-off card with the manual enrol command", async () => {
    m.authMethods!.mockResolvedValue({ agent_distribution_enabled: false });
    m.createEnrollmentToken!.mockResolvedValue({
      ...minted,
      installer_url: undefined,
    });
    const { container } = renderPage();
    await screen.findByText(
      "Agent downloads are not enabled on this deployment.",
    );
    const card = container.querySelector("[data-slot=notice-card]")!;
    expect(card.querySelector("[data-tone=orange]")).toBeTruthy();
    expect(card.textContent).toContain("dssone-agent install dsone1.…");
    // No download command anywhere.
    expect(container.textContent).not.toContain("install/unix.sh");
    expect(
      screen.queryByRole("button", { name: /Download installer/ }),
    ).toBeNull();

    await act(async () => {
      fireEvent.click(
        screen.getByRole("button", { name: "Copy Enroll command" }),
      );
    });
    await waitFor(() =>
      expect(writeText).toHaveBeenCalledWith(`dssone-agent install ${code}`),
    );
    expect(m.createEnrollmentToken).toHaveBeenCalledTimes(1);
  });

  it("reads as a guide for a non-admin, with Copy disabled and the reason given", async () => {
    renderPage("analyst");
    await screen.findByText("Choose the system");
    expect(
      (
        screen.getByRole("button", {
          name: /Copy command/,
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
    expect(
      (
        screen.getByRole("button", {
          name: /Download installer/,
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
    expect(
      (
        screen.getByRole("button", {
          name: /^Copy .* command$/,
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
    expect(screen.queryByRole("button", { name: "Change" })).toBeNull();
    // The steps are all there.
    expect(screen.getByText("Install it")).toBeTruthy();
    expect(screen.getByText("Device joins")).toBeTruthy();

    // The reason is the tooltip on the focusable wrapper.
    const wrapper = screen.getByRole("button", {
      name: /Copy command/,
    }).parentElement!;
    await act(async () => {
      fireEvent.focus(wrapper);
    });
    expect(
      (await screen.findAllByText(NON_ADMIN_REASON)).length,
    ).toBeGreaterThan(0);
    expect(m.createEnrollmentToken).not.toHaveBeenCalled();
  });

  it("marks a system this server has no agent for as unavailable", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        text: async () => "cc  dssone-agent-linux-amd64\n",
      }),
    );
    renderPage();
    await waitFor(() =>
      expect((osTile("macOS") as HTMLButtonElement).disabled).toBe(true),
    );
    expect(osTile("macOS").textContent).toContain(
      "Not available on this server",
    );
    expect(osTile("Linux").textContent).toContain("x64");
    expect(osTile("Linux").textContent).not.toContain("arm64");
  });
});

describe("Add devices: many devices and the token list", () => {
  it("keeps the path in the URL", async () => {
    renderPage("admin", "/devices/add?mode=fleet");
    expect(
      await screen.findByRole("heading", { name: "New fleet token" }),
    ).toBeTruthy();
    expect(
      screen
        .getByRole("button", { name: /Many devices/ })
        .getAttribute("aria-pressed"),
    ).toBe("true");
  });

  it("shows the token once and a tab per management tool after Create", async () => {
    // This server's agent list names the MSI, so Intune wraps it.
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        text: async () =>
          [
            "aa  dssone-agent-windows-amd64.exe",
            "bb  dssone-agent-darwin-arm64",
            "cc  dssone-agent-linux-amd64",
            "dd  DataspaceOneAgent-x64.msi",
          ].join("\n"),
      }),
    );
    m.createEnrollmentToken!.mockResolvedValue({
      ...minted,
      label: "Finance laptops",
      max_uses: 50,
      extension_update_url: `${origin}/downloads/extension/update.xml`,
    });
    renderPage("admin", "/devices/add?mode=fleet");
    fireEvent.change(await screen.findByLabelText("Label"), {
      target: { value: "Finance laptops" },
    });
    await act(async () => {
      fireEvent.submit(screen.getByRole("form", { name: "New fleet token" }));
    });
    await screen.findByText("Copy this now — it will not be shown again.");
    expect(m.createEnrollmentToken).toHaveBeenCalledWith(
      expect.objectContaining({ label: "Finance laptops", max_uses: 50 }),
    );
    for (const tab of [
      "Intune",
      "Configuration Manager / GPO",
      "Jamf",
      "Linux",
      "Golden image",
    ]) {
      expect(screen.getByRole("tab", { name: tab })).toBeTruthy();
    }
    // Intune's tab: the msiexec line, with the extension note.
    const panel = screen.getByRole("tabpanel");
    expect(panel.textContent).toContain(
      `msiexec /i DataspaceOneAgent-x64.msi TOKEN=${code}`,
    );
    expect(panel.textContent).toContain("EXTENSION_UPDATE_URL also installs");
  });

  it("offers the windows.ps1 line, not a missing MSI, when the server has no MSI", async () => {
    renderPage("admin", "/devices/add?mode=fleet");
    fireEvent.change(await screen.findByLabelText("Label"), {
      target: { value: "Finance laptops" },
    });
    await act(async () => {
      fireEvent.submit(screen.getByRole("form", { name: "New fleet token" }));
    });
    await screen.findByText("Copy this now — it will not be shown again.");
    const panel = screen.getByRole("tabpanel");
    expect(panel.textContent).toContain("doesn't host the Windows MSI");
    expect(panel.textContent).toContain("/install/windows.ps1");
    expect(panel.textContent).not.toContain("DataspaceOneAgent-x64.msi");
  });

  it("counts the token label and refuses one past 80 characters instead of cutting it", async () => {
    renderPage("admin", "/devices/add?mode=fleet");
    const input = await screen.findByLabelText("Label");
    fireEvent.change(input, { target: { value: "x".repeat(81) } });
    expect(screen.getByText("Too long: 81 of 80 characters")).toBeTruthy();
    expect((input as HTMLInputElement).value).toHaveLength(81);
    const create = screen.getByRole("button", {
      name: /Create/,
    }) as HTMLButtonElement;
    expect(create.disabled).toBe(true);
    fireEvent.change(input, { target: { value: "Finance laptops" } });
    expect(screen.getByText("15 of 80 characters")).toBeTruthy();
    expect(create.disabled).toBe(false);
  });

  it("gives each token status its chip tone, and hides single-use codes", async () => {
    m.enrollmentTokens!.mockResolvedValue([
      token({ id: "a", label: "Active one" }),
      token({ id: "b", label: "Golden", max_uses: 0, uses: 88 }),
      token({ id: "c", label: "Pilot", max_uses: 5, uses: 5, usable: false }),
      token({
        id: "d",
        label: "Old",
        usable: false,
        expires_at: "2020-01-01T00:00:00Z",
      }),
      token({
        id: "e",
        label: "Leaked",
        usable: false,
        revoked_at: "2026-01-01T00:00:00Z",
      }),
      token({ id: "f", label: "One device · Windows", max_uses: 1, uses: 0 }),
    ]);
    renderPage();
    // Only tokens that can still enroll are listed at first.
    await screen.findByText("Active one");
    expect(screen.queryByText("Pilot")).toBeNull();
    expect(screen.getByRole("radio", { name: "In use (2)" })).toBeTruthy();
    fireEvent.click(screen.getByRole("radio", { name: "All (5)" }));
    const tone = async (label: string) => {
      const row = (await screen.findByText(label)).closest("tr")!;
      return row.querySelector("[data-slot=status-chip]")!;
    };
    const expected: [string, string, string][] = [
      ["Active one", "Active", "success"],
      ["Golden", "Unlimited", "info"],
      ["Pilot", "Spent", "neutral"],
      ["Old", "Expired", "neutral"],
      ["Leaked", "Revoked", "danger"],
    ];
    for (const [label, text, t] of expected) {
      const chip = await tone(label);
      expect(chip.textContent).toBe(text);
      expect(chip.getAttribute("data-tone")).toBe(t);
    }
    expect(
      within((await screen.findByText("Active one")).closest("tr")!).getByText(
        "12 / 50 used",
      ),
    ).toBeTruthy();
    expect(screen.getByText("88 / ∞ used")).toBeTruthy();
    expect(
      within(screen.getByText("Leaked").closest("tr")!).getByText(/^revoked /),
    ).toBeTruthy();
    expect(
      within(screen.getByText("Pilot").closest("tr")!).getByText(
        "all uses taken",
      ),
    ).toBeTruthy();
    fireEvent.click(
      screen.getByRole("radio", { name: "Revoked, spent or expired (3)" }),
    );
    expect(screen.queryByText("Active one")).toBeNull();
    expect(screen.getByText("Leaked")).toBeTruthy();
    fireEvent.click(screen.getByRole("radio", { name: "All (5)" }));

    // The single-use code is behind the switch.
    expect(screen.queryByText("One device · Windows")).toBeNull();
    fireEvent.click(screen.getByRole("switch"));
    expect(await screen.findByText("One device · Windows")).toBeTruthy();
  });
});

describe("Add devices: header stat band", () => {
  it("counts usable tokens and says what this server serves, and reads no device list on arrival", async () => {
    m.enrollmentTokens!.mockResolvedValue([
      token({ id: "a", label: "A", usable: true }),
      token({ id: "b", label: "B", usable: true, max_uses: 1 }),
      token({
        id: "c",
        label: "C",
        usable: false,
        revoked_at: "2026-01-01T00:00:00Z",
      }),
    ]);
    renderPage();
    const band = await screen.findByTestId("add-devices-stat-band");
    await waitFor(() =>
      expect(within(band).getByText("active tokens")).toBeTruthy(),
    );
    await waitFor(() =>
      expect(
        within(band).getByText("Windows, macOS, Linux ready"),
      ).toBeTruthy(),
    );
    expect(within(band).getByText("3 OS")).toBeTruthy();
    expect(within(band).getByText("On")).toBeTruthy();
    expect(within(band).getByText("agent downloads")).toBeTruthy();
    // The fleet's size is the Overview's figure, live plus offline.
    expect(within(band).getByText("enrolled")).toBeTruthy();
    expect(within(band).getByText("11")).toBeTruthy();
    expect(m.devices).not.toHaveBeenCalled();
  });

  it("says Off, not a locked button, when this server serves no agent", async () => {
    m.authMethods!.mockResolvedValue({ agent_distribution_enabled: false });
    renderPage();
    const band = await screen.findByTestId("add-devices-stat-band");
    await waitFor(() => expect(within(band).getByText("Off")).toBeTruthy());
    expect(within(band).queryByText(/OS$/)).toBeNull();
  });
});
