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
    // deviceControlApi.rules and .reorder go through request.
    request: vi.fn(),
    api: {
      deviceGroups: vi.fn(),
      setPolicyStage: vi.fn(),
      devices: vi.fn(),
      bundlePending: vi.fn(),
    },
    policyApi: {
      create: vi.fn(),
      setEnabled: vi.fn(),
      update: vi.fn(),
      remove: vi.fn(),
    },
  };
});

import { api, policyApi, request } from "../lib/api";
import { DeviceControl } from "./DeviceControl";

const m = {
  request: request as unknown as ReturnType<typeof vi.fn>,
  deviceGroups: api.deviceGroups as unknown as ReturnType<typeof vi.fn>,
  setPolicyStage: api.setPolicyStage as unknown as ReturnType<typeof vi.fn>,
  create: policyApi.create as unknown as ReturnType<typeof vi.fn>,
  setEnabled: policyApi.setEnabled as unknown as ReturnType<typeof vi.fn>,
};

const session = {
  user_id: "u",
  tenant_id: "t",
  email: "admin@acme.in",
  role: "admin",
  may_view_evidence: false,
};

const blockAll = {
  policy_id: "block-1",
  name: "Block all USB storage",
  enabled: true,
  stage: "enforce",
  eval_order: 1000,
  version: 1,
  rule: { match: { kind: "any_removable" }, action: "block" },
  updated_at: "",
};

const GROUP = "11111111-1111-4111-8111-111111111111";

beforeEach(() => {
  m.request.mockImplementation((path: string) =>
    path === "/api/v1/device-control/rules"
      ? Promise.resolve({ rules: [blockAll] })
      : Promise.resolve({ policy_ids: [] }),
  );
  m.deviceGroups.mockResolvedValue([
    { ID: GROUP, TenantID: "t", Name: "Finance", CreatedAt: "" },
  ]);
  m.create.mockResolvedValue({ ID: "new-1" });
  m.setPolicyStage.mockResolvedValue({ stage: "enforce", previous: "enforce" });
  m.setEnabled.mockResolvedValue({});
  (api.bundlePending as unknown as ReturnType<typeof vi.fn>).mockResolvedValue({
    policies: { "block-1": { state: "live", live_version: 3, in_bundle: 1 } },
    own_bundle_groups: [],
  });
  (api.devices as unknown as ReturnType<typeof vi.fn>).mockResolvedValue([
    { OS: "windows", AgentVersion: "1.4.2", DeviceGroupID: GROUP },
    { OS: "windows", AgentVersion: "1.10.0", DeviceGroupID: null },
    { OS: "linux", AgentVersion: "1.9.0", DeviceGroupID: null },
    { OS: "linux", AgentVersion: "1.9.0", RetiredAt: "2026-01-01T00:00:00Z" },
  ]);
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function open(query: string) {
  render(
    <MemoryRouter initialEntries={[`/device-control?${query}`]}>
      <DeviceControl session={session} />
    </MemoryRouter>,
  );
}

const select = (label: string) => screen.getByLabelText(label);

const chooseOption = (label: string, optionName: string) => {
  fireEvent.keyDown(select(label), { key: "ArrowDown" });
  fireEvent.click(screen.getByRole("option", { name: optionName }));
};

describe("Allow this USB device, opened from an event", () => {
  it("defaults to the computer's group and the deciding rule's stage", async () => {
    open(`allow_serial=S1&vid=0781&pid=5583&group=${GROUP}&policy=block-1`);
    await screen.findByText("New device rule");
    expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe(
      "Allow USB device S1 (0781:5583)",
    );
    expect(select("Applies to").textContent).toContain("Finance");
    expect(
      screen.getByText("Set to the group of the computer in the event."),
    ).toBeTruthy();
    expect(select("Stage").textContent).toContain("Enforce");
    expect(
      screen.getByText(
        'The stage of "Block all USB storage", the device rule that decided the event.',
      ),
    ).toBeTruthy();
    expect(screen.getByRole("note").textContent).toBe(
      "Takes effect after the next publish.",
    );
  });

  it("falls back to all devices and Simulate, and says so", async () => {
    open("allow_serial=S1&group=22222222-2222-4222-8222-222222222222");
    await screen.findByText("New device rule");
    expect(select("Applies to").textContent).toContain("All devices");
    expect(
      screen.getByText(
        "All devices: the computer in the event is in no device group.",
      ),
    ).toBeTruthy();
    expect(select("Stage").textContent).toContain("Simulate");
    expect(
      screen.getByText("Simulate: no device rule decided the event."),
    ).toBeTruthy();
    expect(screen.getByRole("note").textContent).toMatch(
      /^Takes effect after the next publish\. In Simulate it records/,
    );
  });

  it("offers an expiry only for an Allow, and sends none otherwise", async () => {
    open(`allow_serial=S1&group=${GROUP}&policy=block-1`);
    await screen.findByText("New device rule");
    chooseOption("Expires", "7 days");
    chooseOption("Action", "Block");
    expect(screen.queryByLabelText("Expires")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));
    await waitFor(() => expect(m.create).toHaveBeenCalled());
    const rule = m.create.mock.calls[0]![0].document.device_control;
    expect(rule.action).toBe("block");
    expect(rule.expires_at).toBeUndefined();
  });

  it("clears the expiry when the action leaves Allow, so switching back starts with none", async () => {
    open(`allow_serial=S1&group=${GROUP}&policy=block-1`);
    await screen.findByText("New device rule");
    chooseOption("Expires", "30 days");
    chooseOption("Action", "Block");
    expect(screen.queryByLabelText("Expires")).toBeNull();
    chooseOption("Action", "Allow");
    expect(select("Expires").textContent).toContain("No expiry");
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));
    await waitFor(() => expect(m.create).toHaveBeenCalled());
    const rule = m.create.mock.calls[0]![0].document.device_control;
    expect(rule.action).toBe("allow");
    expect(rule.expires_at).toBeUndefined();
  });

  it("offers No expiry, 1, 7 and 30 days, and saves the chosen expiry in the chosen stage", async () => {
    open(`allow_serial=S1&group=${GROUP}&policy=block-1`);
    await screen.findByText("New device rule");
    const expiry = select("Expires");
    expect(expiry.textContent).toContain("No expiry");
    fireEvent.keyDown(expiry, { key: "ArrowDown" });
    expect(screen.getAllByRole("option").map((o) => o.textContent)).toEqual([
      "No expiry",
      "1 day",
      "7 days",
      "30 days",
    ]);
    fireEvent.click(screen.getByRole("option", { name: "7 days" }));
    const before = Date.now();
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));
    await waitFor(() => expect(m.setEnabled).toHaveBeenCalled());

    const body = m.create.mock.calls[0]![0];
    const rule = body.document.device_control;
    expect(rule.device_group).toBe(GROUP);
    const until = new Date(rule.expires_at).getTime();
    const week = 7 * 24 * 60 * 60 * 1000;
    expect(until).toBeGreaterThanOrEqual(before + week);
    expect(until).toBeLessThanOrEqual(Date.now() + week);
    expect(m.setPolicyStage).toHaveBeenCalledWith(
      "new-1",
      "enforce",
      "device control",
    );
    expect(
      await screen.findByText(
        /in Enforce\. Takes effect after the next publish\./,
      ),
    ).toBeTruthy();
  });
});

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const allowStick = {
  policy_id: "allow-1",
  name: "Allow Sanjay's stick",
  enabled: true,
  stage: "simulate",
  eval_order: 900,
  version: 1,
  rule: {
    match: { kind: "serial", serial: "S-123" },
    action: "allow",
    expires_at: new Date(Date.now() + 5 * 24 * 60 * 60 * 1000).toISOString(),
  },
  updated_at: "",
};

describe("the rules list", () => {
  beforeEach(() => {
    m.request.mockImplementation((path: string) =>
      path === "/api/v1/device-control/rules"
        ? Promise.resolve({ rules: [allowStick, blockAll] })
        : Promise.resolve({ policy_ids: [] }),
    );
  });

  async function openMenu(name: string) {
    await act(async () => {
      fireEvent.pointerDown(
        screen.getAllByRole("button", { name: `Actions for ${name}` })[0]!,
        { button: 0 },
      );
    });
  }

  it("lists Allow rules for one device on the allow-list, with the expiry", async () => {
    render(
      <MemoryRouter>
        <DeviceControl session={session} />
      </MemoryRouter>,
    );
    const table = await screen.findByRole("table", { name: "Allowed devices" });
    expect(within(table).getByText("Allow Sanjay's stick")).toBeTruthy();
    expect(within(table).getByText("S-123")).toBeTruthy();
    expect(within(table).getByText("Soon")).toBeTruthy();
    expect(within(table).queryByText("Block all USB storage")).toBeNull();
  });

  it("changes a rule's stage from its menu, with no extra confirm", async () => {
    render(
      <MemoryRouter>
        <DeviceControl session={session} />
      </MemoryRouter>,
    );
    await screen.findAllByText("Block all USB storage");
    await openMenu("Block all USB storage");
    fireEvent.click(
      await screen.findByRole("menuitem", { name: "Switch to Notify" }),
    );
    await waitFor(() =>
      expect(m.setPolicyStage).toHaveBeenCalledWith(
        "block-1",
        "notify",
        "device control",
      ),
    );
    expect(
      await screen.findByText(
        "Stage changed. It reaches devices at the next publish.",
      ),
    ).toBeTruthy();
  });

  it("moves a rule up through the reorder call", async () => {
    render(
      <MemoryRouter>
        <DeviceControl session={session} />
      </MemoryRouter>,
    );
    await screen.findAllByText("Block all USB storage");
    await openMenu("Block all USB storage");
    expect(
      (
        await screen.findByRole("menuitem", {
          name: "Move Block all USB storage down",
        })
      ).getAttribute("aria-disabled"),
    ).toBe("true");
    fireEvent.click(
      screen.getByRole("menuitem", { name: "Move Block all USB storage up" }),
    );
    await waitFor(() =>
      expect(m.request).toHaveBeenCalledWith("/api/v1/device-control/order", {
        method: "POST",
        body: JSON.stringify({ policy_ids: ["block-1", "allow-1"] }),
      }),
    );
  });

  it("deletes a rule only after the confirm", async () => {
    const remove = policyApi.remove as unknown as ReturnType<typeof vi.fn>;
    remove.mockResolvedValue({});
    render(
      <MemoryRouter>
        <DeviceControl session={session} />
      </MemoryRouter>,
    );
    await screen.findAllByText("Block all USB storage");
    await openMenu("Block all USB storage");
    fireEvent.click(await screen.findByRole("menuitem", { name: /Delete/ }));
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog.textContent).toMatch(
      /Devices keep enforcing this rule until the next publish/,
    );
    expect(remove).not.toHaveBeenCalled();
    fireEvent.click(
      within(dialog).getByRole("button", { name: /Delete rule/ }),
    );
    await waitFor(() => expect(remove).toHaveBeenCalledWith("block-1"));
    expect(
      await screen.findByText(
        'Deleted "Block all USB storage". Devices keep enforcing this rule until the next publish removes it from the live bundle.',
      ),
    ).toBeTruthy();
  });

  it("does not claim devices enforce a rule the live bundle never carried (L2)", async () => {
    (
      api.bundlePending as unknown as ReturnType<typeof vi.fn>
    ).mockResolvedValue({
      policies: { "block-1": { state: "unpublished" } },
      own_bundle_groups: [],
    });
    render(
      <MemoryRouter>
        <DeviceControl session={session} />
      </MemoryRouter>,
    );
    await screen.findAllByText("Block all USB storage");
    await waitFor(() => expect(api.bundlePending).toHaveBeenCalled());
    await openMenu("Block all USB storage");
    fireEvent.click(await screen.findByRole("menuitem", { name: /Delete/ }));
    const dialog = await screen.findByRole("alertdialog");
    await waitFor(() =>
      expect(dialog.textContent).toMatch(
        /The live bundle does not carry this rule, so no device is enforcing it/,
      ),
    );
    expect(dialog.textContent).not.toMatch(/keep enforcing/);
  });

  it("on an empty save, marks the fields, says how many need fixing and focuses the first (L9)", async () => {
    render(
      <MemoryRouter>
        <DeviceControl session={session} />
      </MemoryRouter>,
    );
    await screen.findAllByText("Block all USB storage");
    fireEvent.click(screen.getByRole("button", { name: /New rule/ }));
    fireEvent.click(await screen.findByRole("button", { name: "Add rule" }));
    expect(await screen.findByText("Give the rule a name.")).toBeTruthy();
    expect(
      screen.getByText(/needs? fixing before the rule can be saved/),
    ).toBeTruthy();
    expect(window.document.activeElement?.id).toBe("dc-name");
    expect(m.create).not.toHaveBeenCalled();
  });

  it("says why Export is off when there are no rules (L9)", async () => {
    m.request.mockImplementation((path: string) =>
      path === "/api/v1/device-control/rules"
        ? Promise.resolve({ rules: [] })
        : Promise.resolve({ policy_ids: [] }),
    );
    render(
      <MemoryRouter>
        <DeviceControl session={session} />
      </MemoryRouter>,
    );
    const exp = await screen.findByRole("button", { name: /Export/ });
    await waitFor(() => expect((exp as HTMLButtonElement).disabled).toBe(true));
    const wrapper = exp.parentElement!;
    expect(wrapper.getAttribute("tabindex")).toBe("0");
  });

  it("shows no rule actions to a read-only role", async () => {
    render(
      <MemoryRouter>
        <DeviceControl session={{ ...session, role: "analyst" }} />
      </MemoryRouter>,
    );
    await screen.findAllByText("Block all USB storage");
    expect(
      screen.queryByRole("button", {
        name: "Actions for Block all USB storage",
      }),
    ).toBeNull();
    expect(screen.queryByRole("button", { name: /New rule/ })).toBeNull();
  });

  it("duplicates a rule into the new-rule form, saved only when the form is", async () => {
    render(
      <MemoryRouter>
        <DeviceControl session={session} />
      </MemoryRouter>,
    );
    await screen.findAllByText("Block all USB storage");
    await openMenu("Block all USB storage");
    fireEvent.click(await screen.findByRole("menuitem", { name: /Duplicate/ }));
    await screen.findByText("New device rule");
    expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe(
      "Block all USB storage (copy)",
    );
    expect(select("Action").textContent).toContain("Block");
    expect(select("Stage").textContent).toContain("Enforce");
    expect(m.create).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));
    await waitFor(() => expect(m.create).toHaveBeenCalled());
    expect(m.create.mock.calls[0]![0]).toMatchObject({
      name: "Block all USB storage (copy)",
      enabled: false,
    });
  });

  it("says where each rule applies, with the device count and the systems that carry it out", async () => {
    render(
      <MemoryRouter>
        <DeviceControl session={session} />
      </MemoryRouter>,
    );
    const rules = await screen.findByRole("table", {
      name: "Device rules, in the order they are checked",
    });
    // Three devices in the fleet (the retired one is not counted).
    await waitFor(() =>
      expect(within(rules).getAllByText("· 3").length).toBeGreaterThan(0),
    );
    expect(
      within(rules).getAllByText("Linux only · Windows records only").length,
    ).toBeGreaterThan(0);
    // The OS cards: devices per system and the newest agent.
    expect(screen.getByText("2 devices · agent 1.10.0")).toBeTruthy();
    expect(screen.getByText("1 device · agent 1.9.0")).toBeTruthy();
    expect(screen.getAllByText("Can block some").length).toBeGreaterThan(0);
  });

  it("narrows the allow-list by Type and Allowed for, and shows the end date as a date", async () => {
    const model = {
      ...allowStick,
      policy_id: "allow-2",
      name: "Allow SanDisk model",
      rule: {
        match: { kind: "vid_pid", vid: "0781", pid: "5581" },
        action: "allow",
        device_group: GROUP,
      },
    };
    m.request.mockImplementation((path: string) =>
      path === "/api/v1/device-control/rules"
        ? Promise.resolve({ rules: [allowStick, model, blockAll] })
        : Promise.resolve({ policy_ids: [] }),
    );
    render(
      <MemoryRouter>
        <DeviceControl session={session} />
      </MemoryRouter>,
    );
    const table = await screen.findByRole("table", { name: "Allowed devices" });
    const end = new Date(allowStick.rule.expires_at);
    expect(
      within(table).getByText(
        end.toLocaleDateString("en-GB", {
          day: "numeric",
          month: "short",
          year: "numeric",
        }),
      ),
    ).toBeTruthy();

    await act(async () => {
      fireEvent.pointerDown(screen.getByRole("button", { name: /^Type/ }), {
        button: 0,
        pointerType: "mouse",
      });
    });
    fireEvent.click(
      await screen.findByRole("menuitemradio", { name: /One model/ }),
    );
    await waitFor(() =>
      expect(within(table).queryByText("Allow Sanjay's stick")).toBeNull(),
    );
    expect(within(table).getByText("Allow SanDisk model")).toBeTruthy();
    fireEvent.click(screen.getAllByRole("button", { name: "Reset" })[0]!);

    await act(async () => {
      fireEvent.pointerDown(
        screen.getByRole("button", { name: /^Allowed for/ }),
        { button: 0, pointerType: "mouse" },
      );
    });
    fireEvent.click(
      await screen.findByRole("menuitemradio", { name: /All devices/ }),
    );
    await waitFor(() =>
      expect(within(table).queryByText("Allow SanDisk model")).toBeNull(),
    );
    expect(within(table).getByText("Allow Sanjay's stick")).toBeTruthy();
  });
});

describe("Seen in the fleet", () => {
  const seenRow = {
    vid: "0781",
    pid: "5583",
    serial: "4C530001",
    class: "mass_storage",
    device_id: "dev-8",
    hostname: "ACME-BLR-008",
    user_ref: "ravi.k",
    last_seen: new Date(Date.now() - 30 * 3600 * 1000).toISOString(),
    events: 7,
    events_7d: 7,
    blocked_7d: 0,
    would_block_7d: 6,
    copies_7d: 6,
    top_label: "aadhaar",
  };
  beforeEach(() => {
    m.request.mockImplementation((path: string) =>
      path === "/api/v1/device-control/rules"
        ? Promise.resolve({ rules: [blockAll] })
        : path.startsWith("/api/v1/device-control/seen")
          ? Promise.resolve({ days: 30, since: "", devices: [seenRow] })
          : Promise.resolve({ policy_ids: [] }),
    );
  });

  it("lists each device on its computer, linked to Device 360, and opens an Allow for it", async () => {
    open("");
    const link = (
      await screen.findAllByRole("link", { name: "ACME-BLR-008" })
    )[0]!;
    expect(link.getAttribute("href")).toBe("/devices/dev-8");
    expect(screen.getAllByText("Would block ×6").length).toBeGreaterThan(0);
    expect(screen.getByText("blocked or flagged · 7 d")).toBeTruthy();
    fireEvent.click(
      screen.getAllByRole("button", { name: "Allow this device…" })[0]!,
    );
    await screen.findByText("New device rule");
    expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe(
      "Allow USB device 4C530001 (0781:5583)",
    );
    expect(select("Applies to").textContent).toContain("One computer…");
    expect(select("Computer").textContent).toContain(
      "A computer not in the fleet",
    );
    // The stage of the rule that restricts USB storage.
    expect(select("Stage").textContent).toContain("Enforce");
  });

  it("says Allowed · recorded, not Not allowed, while no rule restricts a device (D-1)", async () => {
    m.request.mockImplementation((path: string) =>
      path === "/api/v1/device-control/rules"
        ? Promise.resolve({ rules: [] })
        : path.startsWith("/api/v1/device-control/seen")
          ? Promise.resolve({ days: 30, since: "", devices: [seenRow] })
          : Promise.resolve({ policy_ids: [] }),
    );
    open("");
    await screen.findAllByRole("link", { name: "ACME-BLR-008" });
    expect(screen.getAllByText("Allowed · recorded").length).toBeGreaterThan(0);
    expect(screen.queryByText("Not allowed")).toBeNull();
  });

  it("names the restricting rule that decides for a device when rules exist (D-1)", async () => {
    m.request.mockImplementation((path: string) =>
      path === "/api/v1/device-control/rules"
        ? Promise.resolve({ rules: [blockAll] })
        : path.startsWith("/api/v1/device-control/seen")
          ? Promise.resolve({
              days: 30,
              since: "",
              devices: [
                {
                  ...seenRow,
                  restricted_rule_id: blockAll.policy_id,
                  restricted_action: "block",
                  restricted_enforcing: true,
                },
                {
                  ...seenRow,
                  device_id: "dev-9",
                  hostname: "ACME-BLR-009",
                  restricted_rule_id: blockAll.policy_id,
                  restricted_action: "read_only",
                  restricted_enforcing: false,
                },
              ],
            })
          : Promise.resolve({ policy_ids: [] }),
    );
    open("");
    await screen.findAllByRole("link", { name: "ACME-BLR-008" });
    expect(screen.getAllByText("Blocked").length).toBeGreaterThan(0);
    expect(
      screen.getAllByText("Allowed · would be read-only").length,
    ).toBeGreaterThan(0);
    expect(screen.queryByText("Not allowed")).toBeNull();
  });
});
