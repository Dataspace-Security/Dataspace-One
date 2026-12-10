// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

Element.prototype.scrollIntoView = vi.fn();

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
      revealCode: vi.fn(),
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
      ...actual.agentUpdateApi,
      // Pending unless a test says otherwise: the card shows its skeleton.
      status: vi.fn(() => new Promise(() => {})),
    },
  };
});

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      ...actual.api,
      devices: vi.fn(async () => [{ ID: "d-1", Hostname: "fin-lt-07" }]),
      auditLog: vi.fn(async () => ({ entries: [], nextBefore: undefined })),
    },
  };
});

import { agentSecurityApi, type AgentSecurity } from "../lib/agentSecurity";
import { agentUpdateApi } from "../lib/agentUpdate";
import { api } from "../lib/api";
import { holdsUninstallCode, SecurityControls } from "./SecurityControls";
import { auditP8Api } from "../lib/api-p8";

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
    // On the page it is the danger outline; the red tint is the confirm's.
    expect(open.getAttribute("data-variant")).toBe("destructive-outline");
    expect(open.className).not.toMatch(/(^|\s)bg-intent-danger(\s|$)/);
    fireEvent.click(open);
    expect(
      screen.getByText(/codes already handed out stop working/),
    ).toBeTruthy();
    expect(m.rotate).not.toHaveBeenCalled();
    expect(screen.getByText("Rotate now").className).toMatch(
      /(^|\s)bg-intent-danger(\s|$)/,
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

  it("keeps the honesty notes and says what the switch does not stop", async () => {
    m.get.mockResolvedValue(settings());
    m.summary.mockResolvedValue({
      devices_tampered: 0,
      open_reports: 0,
      recent: [],
    });
    page("admin");
    expect(await screen.findByText(/No kernel component/)).toBeTruthy();
    expect(
      screen.getByText(
        /Windows service hardening has not yet been run on a real fleet/,
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/local admins included/)).toBeNull();
    expect(screen.queryByText(/Each code works once/)).toBeNull();
    // The Audit log does not read URL filters, so the link carries none.
    for (const a of screen.getAllByRole("link"))
      expect(a.getAttribute("href") ?? "").not.toMatch(/^\/audit\?/);
  });

  it("says only rotation needs a second approver when the workspace asks for one", async () => {
    m.get.mockResolvedValue(settings({ approval_mode: "two_person" }));
    m.summary.mockResolvedValue({
      devices_tampered: 0,
      open_reports: 0,
      recent: [],
    });
    page("owner");
    expect(
      await screen.findByText(
        "Rotating every agent secret needs a second approver.",
      ),
    ).toBeTruthy();
    expect(
      screen.queryByText(/Changes on this page need a second approver/),
    ).toBeNull();
  });

  it("shows the server's message when the page cannot load", async () => {
    m.get.mockRejectedValue(new Error("the database is not reachable"));
    m.summary.mockResolvedValue({
      devices_tampered: 0,
      open_reports: 0,
      recent: [],
    });
    page("admin");
    expect(
      await screen.findByText("the database is not reachable"),
    ).toBeTruthy();
  });

  it("shows the server's note with a revealed code", async () => {
    m.get.mockResolvedValue(
      settings({
        configured: true,
        tamper_protection: true,
        code_generation: 2,
      }),
    );
    m.summary.mockResolvedValue({
      devices_tampered: 0,
      open_reports: 0,
      recent: [],
    });
    m.revealCode.mockResolvedValue({
      code: "ABCD-EFGH",
      generation: 1,
      current_generation: 2,
      device_generation: 1,
      note: "This device has not checked in since secrets were rotated, so it still expects its previous code.",
    });
    page("admin");
    fireEvent.click(await screen.findByText("Get a code…"));
    await waitFor(() =>
      expect(
        screen.getByLabelText("Device").hasAttribute("disabled"),
      ).toBe(false),
    );
    fireEvent.keyDown(screen.getByLabelText("Device"), { key: "ArrowDown" });
    fireEvent.click(await screen.findByRole("option", { name: "fin-lt-07" }));
    fireEvent.change(screen.getByLabelText(/Reason \(required/), {
      target: { value: "Reimaging the laptop" },
    });
    fireEvent.click(screen.getByText("Show code"));
    expect(await screen.findByText("ABCD-EFGH")).toBeTruthy();
    expect(screen.getByText(/still expects its previous code/)).toBeTruthy();
    expect(m.revealCode).toHaveBeenCalledWith("d-1", "Reimaging the laptop");
  });

  it("offers only agents still in the fleet in the code's device picker", async () => {
    m.get.mockResolvedValue(
      settings({
        configured: true,
        tamper_protection: true,
        code_generation: 2,
      }),
    );
    m.summary.mockResolvedValue({
      devices_tampered: 0,
      open_reports: 0,
      recent: [],
    });
    vi.mocked(api.devices).mockResolvedValueOnce([
      {
        ID: "d-1",
        Hostname: "fin-lt-07",
        OS: "windows",
        AgentVersion: "1.4.0",
      },
      {
        ID: "d-2",
        Hostname: "old-lt-01",
        OS: "windows",
        AgentVersion: "1.3.0",
        RetiredAt: "2026-11-01T00:00:00Z",
      },
      {
        ID: "d-3",
        Hostname: "Outlook add-in",
        OS: "m365",
        AgentVersion: "outlook-addin",
      },
    ] as never);
    page("admin");
    fireEvent.click(await screen.findByText("Get a code…"));
    await waitFor(() =>
      expect(
        screen.getByLabelText("Device").hasAttribute("disabled"),
      ).toBe(false),
    );
    fireEvent.keyDown(screen.getByLabelText("Device"), { key: "ArrowDown" });
    await screen.findByRole("option", { name: "fin-lt-07" });
    const names = screen.getAllByRole("option").map((o) => o.textContent);
    expect(names).toEqual(["fin-lt-07"]);
  });
});

describe("the uninstall-code dialog", () => {
  const ready = () => {
    m.get.mockResolvedValue(
      settings({
        configured: true,
        tamper_protection: true,
        code_generation: 2,
      }),
    );
    m.summary.mockResolvedValue({
      devices_tampered: 0,
      open_reports: 0,
      recent: [],
    });
  };

  it("lets a single device be chosen, and reveals that one", async () => {
    ready();
    m.revealCode.mockResolvedValue({
      code: "ONE-CODE",
      generation: 2,
      current_generation: 2,
      device_generation: 2,
    } as never);
    page("admin");
    fireEvent.click(await screen.findByText("Get a code…"));
    const select = screen.getByLabelText("Device");
    await waitFor(() => {
      expect(select.hasAttribute("disabled")).toBe(false);
    });
    // Nothing is chosen until it is picked, so the pick always fires.
    expect(select.textContent).toContain("Choose a device…");
    fireEvent.change(screen.getByLabelText(/Reason \(required/), {
      target: { value: "Reimage" },
    });
    expect(
      (screen.getByText("Show code").closest("button") as HTMLButtonElement)
        .disabled,
    ).toBe(true);
    fireEvent.keyDown(select, { key: "ArrowDown" });
    fireEvent.click(screen.getByRole("option", { name: "fin-lt-07" }));
    fireEvent.click(screen.getByText("Show code"));
    expect(await screen.findByText("ONE-CODE")).toBeTruthy();
    expect(m.revealCode).toHaveBeenCalledWith("d-1", "Reimage");
  });

  it("never reveals a device the filter has hidden", async () => {
    ready();
    vi.mocked(api.devices).mockResolvedValueOnce([
      { ID: "d-a", Hostname: "alpha-lt", OS: "windows", AgentVersion: "1.4.0" },
      { ID: "d-b", Hostname: "beta-lt", OS: "windows", AgentVersion: "1.4.0" },
    ] as never);
    page("admin");
    fireEvent.click(await screen.findByText("Get a code…"));
    await waitFor(() =>
      expect(
        screen.getByLabelText("Device").hasAttribute("disabled"),
      ).toBe(false),
    );
    fireEvent.keyDown(screen.getByLabelText("Device"), { key: "ArrowDown" });
    fireEvent.click(await screen.findByRole("option", { name: "alpha-lt" }));
    fireEvent.change(screen.getByLabelText(/Reason \(required/), {
      target: { value: "Reimage" },
    });
    // Filtering alpha out leaves the select on its placeholder, not on beta.
    fireEvent.change(screen.getByPlaceholderText("Filter by name…"), {
      target: { value: "beta" },
    });
    expect(screen.getByLabelText("Device").textContent).toContain(
      "Choose a device…",
    );
    expect(
      (screen.getByText("Show code").closest("button") as HTMLButtonElement)
        .disabled,
    ).toBe(true);
    expect(m.revealCode).not.toHaveBeenCalled();
  });

  it("says a failed reveal in the dialog", async () => {
    ready();
    m.revealCode.mockRejectedValue(new Error("device has no code yet"));
    page("admin");
    fireEvent.click(await screen.findByText("Get a code…"));
    await waitFor(() =>
      expect(
        screen.getByLabelText("Device").hasAttribute("disabled"),
      ).toBe(false),
    );
    fireEvent.keyDown(screen.getByLabelText("Device"), { key: "ArrowDown" });
    fireEvent.click(await screen.findByRole("option", { name: "fin-lt-07" }));
    fireEvent.change(screen.getByLabelText(/Reason \(required/), {
      target: { value: "Reimage" },
    });
    fireEvent.click(screen.getByText("Show code"));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("device has no code yet");
    expect(screen.getByRole("dialog").contains(alert)).toBe(true);
  });
});

describe("holdsUninstallCode", () => {
  it("is an agent still in the fleet: not retired, not the Outlook add-in", () => {
    expect(holdsUninstallCode({ OS: "windows", AgentVersion: "1.4.0" })).toBe(
      true,
    );
    expect(holdsUninstallCode({ OS: "linux", AgentVersion: "0.0.0-dev" })).toBe(
      true,
    );
    expect(
      holdsUninstallCode({
        OS: "windows",
        AgentVersion: "1.4.0",
        RetiredAt: "2026-11-01T00:00:00Z",
      }),
    ).toBe(false);
    expect(
      holdsUninstallCode({ OS: "m365", AgentVersion: "outlook-addin" }),
    ).toBe(false);
  });
});

describe("Agent updates", () => {
  it("says a failed read with the server's message and Try again, not a skeleton forever", async () => {
    m.get.mockResolvedValue(settings({ configured: true }));
    m.summary.mockResolvedValue({
      devices_tampered: 0,
      open_reports: 0,
      recent: [],
    });
    vi.mocked(agentUpdateApi.status).mockRejectedValue(
      new Error("update service unavailable"),
    );
    page("admin");
    expect(await screen.findByText(/update service unavailable/)).toBeTruthy();
    expect(
      (await screen.findAllByRole("button", { name: /Try again/ })).length,
    ).toBeGreaterThan(0);
  });
});

describe("Security controls: Recent changes after a change here", () => {
  it("reads the Audit log again right after a rotation (Govern live test)", async () => {
    m.get.mockResolvedValue(settings({ configured: true }));
    m.summary.mockResolvedValue({
      devices_tampered: 0,
      open_reports: 0,
      recent: [],
    });
    m.rotate.mockResolvedValue(settings());
    const list = vi.spyOn(auditP8Api, "list").mockResolvedValue({
      entries: [],
      nextBefore: undefined,
      nextAfter: undefined,
    });
    page("owner");
    await screen.findByRole("region", { name: "Recent changes" });
    await waitFor(() => expect(list).toHaveBeenCalledTimes(1));
    fireEvent.click(
      await screen.findByText("Rotate all agent secrets", {
        selector: "button",
      }),
    );
    fireEvent.click(screen.getByText("Rotate now"));
    await waitFor(() => expect(m.rotate).toHaveBeenCalled());
    await waitFor(() => expect(list).toHaveBeenCalledTimes(2));
  });
});

describe("Security controls: Recent changes", () => {
  it("reads every action this page can change in one request, and words a capability change", async () => {
    m.get.mockResolvedValue(settings());
    m.summary.mockResolvedValue({
      devices_tampered: 0,
      open_reports: 0,
      recent: [],
    });
    const list = vi.spyOn(auditP8Api, "list").mockResolvedValue({
      entries: [
        {
          seq: 9,
          occurred_at: new Date().toISOString(),
          actor: "samiran@acme.in",
          action: "capability.enable",
          target_type: "capability",
          target_id: "remote_connect",
          row_hash: "h",
        },
      ],
      nextBefore: undefined,
      nextAfter: undefined,
    });
    page("owner");
    const card = await screen.findByRole("region", { name: "Recent changes" });
    await waitFor(() =>
      expect(card.textContent).toMatch(/turned on Remote connect/),
    );
    expect(list).toHaveBeenCalledTimes(1);
    const asked = list.mock.calls[0]![0]!.actions!;
    for (const a of [
      "capability.enable",
      "capability.disable",
      "capability.options",
      "remote.settings.update",
      "agent_update.halt",
      "identity.settings",
      "signin.recovery_code_rotated",
      "mfa.reset",
      "agent.tamper_protection",
      "agent.security_policy",
    ])
      expect(asked).toContain(a);
    expect(list.mock.calls[0]![1]).toEqual({ limit: 6 });
    expect(vi.mocked(api.auditLog)).not.toHaveBeenCalled();
    list.mockRestore();
  });

  it("words a codes-only rotation as codes only, and keeps the actor's email as written", async () => {
    m.get.mockResolvedValue(settings());
    m.summary.mockResolvedValue({
      devices_tampered: 0,
      open_reports: 0,
      recent: [],
    });
    const at = new Date().toISOString();
    const list = vi.spyOn(auditP8Api, "list").mockResolvedValue({
      entries: [
        {
          seq: 11,
          occurred_at: at,
          actor: "samiran@acme.in",
          action: "agent.secrets.rotate",
          target_type: "tenant",
          target_id: "t",
          detail: { scope: "codes", code_generation: 2 },
          row_hash: "h",
        },
        {
          seq: 10,
          occurred_at: at,
          actor: "samiran@acme.in",
          action: "agent.secrets.rotate",
          target_type: "tenant",
          target_id: "t",
          detail: { scope: "all" },
          row_hash: "g",
        },
      ],
      nextBefore: undefined,
      nextAfter: undefined,
    });
    page("owner");
    const card = await screen.findByRole("region", { name: "Recent changes" });
    await waitFor(() =>
      expect(card.textContent).toMatch(
        /rotated the uninstall codes \(certificates were not touched\)/,
      ),
    );
    const items = within(card).getAllByRole("listitem");
    expect(items[0]!.textContent).not.toMatch(/every agent secret/);
    expect(items[1]!.textContent).toMatch(/rotated every agent secret/);
    expect(card.textContent).toMatch(/samiran@acme\.in rotated/);
    expect(card.textContent).not.toMatch(/Samiran@acme/);
    list.mockRestore();
  });

  // D8: tamper on and off read the same.
  it("says whether tamper protection was turned on or off", async () => {
    m.get.mockResolvedValue(settings());
    m.summary.mockResolvedValue({
      devices_tampered: 0,
      open_reports: 0,
      recent: [],
    });
    const at = new Date().toISOString();
    const list = vi.spyOn(auditP8Api, "list").mockResolvedValue({
      entries: [
        {
          seq: 21,
          occurred_at: at,
          actor: "samiran@acme.in",
          action: "agent.tamper_protection",
          target_type: "tenant",
          target_id: "t",
          detail: { from: true, to: false },
          row_hash: "b",
        },
        {
          seq: 20,
          occurred_at: at,
          actor: "samiran@acme.in",
          action: "agent.tamper_protection",
          target_type: "tenant",
          target_id: "t",
          detail: { from: false, to: true },
          row_hash: "a",
        },
      ],
      nextBefore: undefined,
      nextAfter: undefined,
    });
    page("owner");
    const card = await screen.findByRole("region", { name: "Recent changes" });
    await waitFor(() =>
      expect(within(card).getAllByRole("listitem")).toHaveLength(2),
    );
    const items = within(card).getAllByRole("listitem");
    expect(items[0]!.textContent).toMatch(
      /turned off tamper protection for the whole workspace/,
    );
    expect(items[1]!.textContent).toMatch(
      /turned on tamper protection for the whole workspace/,
    );
    list.mockRestore();
  });
});
